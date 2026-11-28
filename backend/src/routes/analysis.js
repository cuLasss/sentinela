/**
 * Rotas da analise de incidente: upload, cenario de demonstracao, consulta do
 * caso, evidencia crua, chave BYOK, chat e relatorio auditado.
 */

import busboy from 'busboy';
import * as an from '../pipeline/analysis.js';
import { streamAnalysis, DEFAULT_PROVIDER, PROVIDERS } from '../ai/analyst.js';
import { isLocalProvider } from '../ai/providers.js';
import { REVIEWER_INSTRUCTIONS, REPORT_QUESTION, REPORT_HEADERS } from '../ai/prompt-analise.js';
import { docx, printableHtml } from '../report/export.js';
import { generateAuditedReport, drainReportStage } from '../ai/report-engine.js';
import { listScenarios, scenarioPaths } from '../demo/scenarios.js';
import { VERDICT_LABEL } from '../pipeline/context.js';
import { buildRuleReport } from '../report/deterministic.js';
import { auditReport, tamperForAudit } from '../ai/report-quality.js';
import { openSse } from './sse.js';

const ok = (res, data) => res.json({ ok: true, ...data });
const fail = (res, code, message) => res.status(code).json({ ok: false, error: message });

export const PUBLIC_DEMO = process.env.SENTINELA_PUBLIC_DEMO === '1';
const MAX_UPLOAD_MB = Number(process.env.SENTINELA_MAX_UPLOAD_MB ?? (PUBLIC_DEMO ? 50 : 4096));
const MAX_RUNS = Math.max(1, Number(process.env.SENTINELA_MAX_RUNS ?? 2));
const MAX_ANALYSES = Number(process.env.SENTINELA_MAX_ANALYSES ?? (PUBLIC_DEMO ? 100 : 500));
// na demonstracao publica, um visitante nao ocupa a maquina de todos: passando
// da cota, a analise parada mais antiga DELE sai (ninguem fica travado)
export const MAX_PER_CLIENT = Number(process.env.SENTINELA_MAX_POR_CLIENTE ?? (PUBLIC_DEMO ? 12 : Infinity));
// disco para arquivos enviados (e zips extraidos), somando todo mundo
const MAX_DISK = Number(process.env.SENTINELA_MAX_DISCO_MB ?? (PUBLIC_DEMO ? 4096 : Infinity)) * 1024 ** 2;
const IDLE_FOR_OTHERS_MS = 5 * 60_000;

/**
 * SSE com batimento: proxies (Cloudflare incluso) derrubam conexao ociosa por
 * volta de 100 s. Entre o fim do Analista e o primeiro token do Revisor pode
 * haver silencio; o comentario ": ping" a cada 15 s mantem o canal vivo.
 */
function sse(res) {
  return openSse(res).send;
}

// Fila de processamento: no maximo MAX_RUNS analises lendo arquivo ao mesmo
// tempo. A demonstracao roda o pipeline inteiro a cada clique; dez cliques
// simultaneos nao podem derrubar a maquina.
let running = 0;
const waiting = [];
function enqueue(a) {
  a.status = 'queued';
  waiting.push(a);
  pump();
}
function pump() {
  while (running < MAX_RUNS && waiting.length) {
    const a = waiting.shift();
    running += 1;
    an.run(a).finally(() => {
      running -= 1;
      pump();
    });
  }
  waiting.forEach((a, i) => (a.queue_position = i + 1));
}

function withAnalysis(handler) {
  return async (req, res) => {
    let a;
    try {
      a = an.get(req.params.id);
    } catch (err) {
      return fail(res, 404, err.message);
    }
    try {
      await handler(a, req, res);
    } catch (err) {
      if (res.headersSent) {
        res.write(`data: ${JSON.stringify({ type: 'error', message: err.message })}\n\n`);
        res.end();
      } else fail(res, 400, err.message);
    }
  };
}

/**
 * Lugar livre na maquina e na cota de quem pede (demonstracao publica). Cheio
 * nao e recusa: sai a analise parada mais antiga do proprio visitante; da
 * maquina, so a de quem nao mexe nela ha 5 minutos. Recusa so quando tudo que
 * esta aberto esta trabalhando agora.
 */
export function capacityError(owner) {
  if (owner && an.countByOwner(owner) >= MAX_PER_CLIENT && !an.evictOldest({ owner }))
    return { code: 429, message: `Você já tem ${MAX_PER_CLIENT} análises trabalhando ao mesmo tempo. Espere uma terminar e tente de novo.` };
  if (an.count() >= MAX_ANALYSES && !an.evictOldest({ idleMs: IDLE_FOR_OTHERS_MS }))
    return { code: 503, message: 'Muitas análises rodando agora. Tente de novo em um minuto.' };
  while (an.diskBytes() > MAX_DISK) if (!an.evictOldest({ idleMs: IDLE_FOR_OTHERS_MS, withFiles: true })) return { code: 503, message: 'Muitos arquivos enviados agora. Tente de novo em alguns minutos.' };
  return null;
}
const capacityGuard = (req, res) => {
  const err = capacityError(req.clientId);
  if (err) {
    fail(res, err.code, err.message);
    return false;
  }
  return true;
};

export function mountAnalysisRoutes(app) {
  app.get('/api/config', (req, res) =>
    ok(res, { public_demo: PUBLIC_DEMO, max_upload_mb: MAX_UPLOAD_MB, local_folders: an.localFoldersEnabled() && !PUBLIC_DEMO, report_headers: REPORT_HEADERS, acesso: req.acesso ?? { exige: false, liberado: true } }),
  );

  app.get('/api/scenarios', (_req, res) => ok(res, { scenarios: listScenarios() }));

  /** As regras da Guarda, com o YAML de cada uma: deteccao auditavel, nao caixa-preta. */
  app.get('/api/rules', (_req, res) => {
    try {
      ok(res, { rules: an.listRules() });
    } catch (err) {
      fail(res, 500, `regras invalidas: ${err.message}`);
    }
  });

  /** Cenario de demonstracao: pipeline real, sobre logs sinteticos do repositorio. */
  app.post('/api/analysis/demo', async (req, res) => {
    if (!capacityGuard(req, res)) return;
    try {
      const { scenario, paths } = scenarioPaths(String(req.body?.scenario ?? 'servidor-web-comprometido'));
      const a = an.create({ name: scenario.title, origin: 'demo', owner: req.clientId });
      for (const p of paths) await an.addServerFile(a, p, { owned: false });
      enqueue(a);
      ok(res, { analysis: an.describe(a) });
    } catch (err) {
      fail(res, 400, err.message);
    }
  });

  /**
   * Upload multipart em streaming: cada arquivo vai direto pro disco.
   * Uma resposta so, aconteca o que acontecer: corpo cortado (o busboy emite
   * "error" e depois "close"), cliente que desiste no meio (a analise sai na
   * hora, sem prender a vaga por 30 min) ou arquivo que falha ao gravar.
   */
  app.post('/api/analysis', (req, res) => {
    if (!capacityGuard(req, res)) return;
    const a = an.create({ name: String(req.query.name ?? '').slice(0, 80) || undefined, origin: 'upload', owner: req.clientId });
    let bb;
    try {
      bb = busboy({ headers: req.headers, limits: { fileSize: MAX_UPLOAD_MB * 1024 ** 2, files: 50, fields: 5 } });
    } catch (err) {
      an.remove(a.id);
      return fail(res, 400, `upload inválido: ${err.message}`);
    }
    let settled = false;
    const finishWith = (fn) => {
      if (settled) return;
      settled = true;
      fn();
    };
    const pending = [];
    let tooBig = false;
    bb.on('file', (_field, stream, info) => {
      // o erro do fluxo precisa de ouvinte JA: o addFile ainda espera o mkdir
      // antes de ligar o dele, e um erro sem ouvinte derruba o processo
      stream.on('error', (err) => {
        a.error ??= `upload interrompido: ${err.message}`;
      });
      stream.on('limit', () => {
        tooBig = true;
      });
      pending.push(
        an.addFile(a, { filename: info.filename ?? 'arquivo.log', stream, maxBytes: MAX_UPLOAD_MB * 1024 ** 2 }).catch((err) => {
          a.error ??= err.message;
          stream.resume();
        }),
      );
    });
    bb.on('field', (k, v) => {
      if (k === 'name' && v) a.name = String(v).slice(0, 80);
    });
    bb.on('error', (err) => {
      finishWith(() => {
        Promise.allSettled(pending).then(() => an.remove(a.id));
        fail(res, 400, `upload inválido: ${err.message}`);
      });
    });
    bb.on('close', async () => {
      try {
        await Promise.allSettled(pending);
        if (settled) return;
        if (tooBig || a.error) {
          await an.remove(a.id);
          return finishWith(() => fail(res, 413, tooBig ? `Arquivo acima do limite de ${MAX_UPLOAD_MB} MB. Compacte em .zip ou envie um recorte.` : a.error));
        }
        if (!a.files.length) {
          await an.remove(a.id);
          return finishWith(() => fail(res, 400, 'nenhum arquivo recebido'));
        }
        finishWith(() => {
          enqueue(a);
          ok(res, { analysis: an.describe(a) });
        });
      } catch (err) {
        finishWith(() => fail(res, 500, err.message));
      }
    });
    // quem desistiu no meio: para de ler e apaga o que ja chegou
    res.on('close', () => {
      if (settled) return;
      settled = true;
      req.unpipe(bb);
      bb.destroy?.();
      Promise.allSettled(pending).then(() => an.remove(a.id));
    });
    req.pipe(bb);
  });

  /** Pasta que ja esta no servidor — so com SENTINELA_LOCAL_ROOTS e fora da demo publica. */
  app.post('/api/analysis/local', async (req, res) => {
    if (PUBLIC_DEMO) return fail(res, 403, 'Análise de pasta do servidor não está disponível na demonstração pública.');
    const { dir, name, exclude, limit } = req.body ?? {};
    if (!dir) return fail(res, 400, 'dir obrigatório');
    const a = an.create({ name: name || String(dir).replace(/[\\/]+$/, '').split(/[\\/]/).pop() || dir, origin: 'pasta' });
    try {
      const k = await an.addLocalDir(a, dir, { exclude: Array.isArray(exclude) ? exclude : [], limit: Number(limit) || 0 });
      if (!k) {
        await an.remove(a.id);
        return fail(res, 400, 'nenhum .log/.txt/.csv/.zip na pasta');
      }
      enqueue(a);
      ok(res, { analysis: an.describe(a) });
    } catch (err) {
      await an.remove(a.id);
      fail(res, 400, err.message);
    }
  });

  app.get('/api/analysis/:id', withAnalysis((a, _req, res) => ok(res, { analysis: { ...an.describe(a), queue_position: a.status === 'queued' ? a.queue_position ?? null : null } })));

  /** O caso inteiro, pronto para a tela: triagem, alertas, atores, logins, linha do tempo. */
  app.get('/api/analysis/:id/overview', withAnalysis((a, _req, res) => ok(res, { overview: an.overview(a) })));

  app.get('/api/analysis/:id/context', withAnalysis((a, _req, res) => {
    if (!a.context) throw new Error('Análise ainda não está pronta');
    const { rendered, ...context } = a.context;
    ok(res, { context });
  }));

  /** O texto exato que vai pro modelo — transparência total sobre o que a IA vê. */
  app.get('/api/analysis/:id/prompt', withAnalysis((a, _req, res) => {
    if (!a.prompt) throw new Error('Análise ainda não está pronta');
    ok(res, { prompt: a.prompt });
  }));

  /** Evidência clicável: ?event=ev_00012  ou  ?file=...&line=776 */
  app.get('/api/analysis/:id/raw', withAnalysis(async (a, req, res) => {
    const q = req.query;
    ok(res, await an.rawLines(a, { event_id: q.event || null, file: q.file || null, line_no: q.line ? Number(q.line) : null, around: q.around ? Number(q.around) : 6 }));
  }));

  app.post('/api/analysis/:id/key', withAnalysis((a, req, res) => {
    const key = String(req.body?.apiKey ?? '').trim();
    const provider = req.body?.provider ?? DEFAULT_PROVIDER;
    if (!PROVIDERS[provider]) throw new Error(`Provedor desconhecido: ${provider}`);
    // provedor local (Ollama) nao exige chave
    if (!key && !PROVIDERS[provider].keyOptional) throw new Error('apiKey vazia');
    if (PUBLIC_DEMO && req.body?.baseURL) throw new Error('Endereço personalizado de provedor não é aceito na demonstração pública.');
    if (PUBLIC_DEMO && isLocalProvider(PROVIDERS[provider])) throw new Error('Modelo local (Ollama) roda na sua máquina: use o Sentinela instalado. Aqui na demonstração, escolha um provedor com chave.');
    a.apiKey = key || 'local';
    a.providerConfig = {
      provider,
      model: String(req.body?.model || PROVIDERS[provider].defaultModel).slice(0, 120),
      baseURL: req.body?.baseURL || PROVIDERS[provider].baseURL,
    };
    const budget = PROVIDERS[provider].contextBudget ?? null;
    if (a.result && budget && (a.budget_tokens ?? Infinity) !== budget) an.rebuildContext(a, { budgetTokens: budget });
    ok(res, { hasApiKey: true, provider: a.providerConfig, tokens_estimate: a.prompt?.tokens_estimate ?? null, budget_tokens: a.budget_tokens ?? null });
  }));

  app.delete('/api/analysis/:id/key', withAnalysis((a, _req, res) => {
    a.apiKey = null;
    a.providerConfig = null;
    ok(res, { hasApiKey: false });
  }));

  /** Chat sobre o caso (SSE): mesmo contexto auditável do relatório. */
  app.post('/api/analysis/:id/chat', withAnalysis(async (a, req, res) => {
    const question = String(req.body?.question ?? '').trim().slice(0, 4000);
    if (!question) throw new Error('pergunta vazia');
    if (!a.apiKey) throw new Error('Conecte uma chave de IA para conversar sobre o caso.');
    if (!a.prompt) throw new Error('Análise ainda não está pronta');

    const send = sse(res);
    const controller = new AbortController();
    res.on('close', () => controller.abort());
    try {
      send({ type: 'context_ready', tokens_estimate: a.prompt.tokens_estimate });
      await drainReportStage(
        streamAnalysis({
          apiKey: a.apiKey,
          providerConfig: a.providerConfig ?? { provider: DEFAULT_PROVIDER },
          bundle: { prompt: a.prompt },
          history: Array.isArray(req.body?.history) ? req.body.history.slice(-12) : [],
          question,
          signal: controller.signal,
        }),
        send,
        'chat',
      );
    } catch (err) {
      send({ type: 'error', message: err.message });
    } finally {
      res.end();
    }
  }));

  /**
   * Relatorio em dois estagios: Analista escreve, Revisor audita, e a auditoria
   * deterministica confere cabecalhos, event_id e fontes citadas.
   */
  app.post('/api/analysis/:id/report', withAnalysis(async (a, req, res) => {
    if (!a.prompt) throw new Error('Análise ainda não está pronta');
    // auto: com chave, IA (Analista → Revisor); sem chave, regras. "regras" forca o modo sem IA.
    const mode = String(req.query.mode ?? req.body?.mode ?? 'auto');
    const review = req.query.review !== '0' && req.body?.review !== false;
    const useAi = mode !== 'regras' && Boolean(a.apiKey);

    const send = sse(res);
    const controller = new AbortController();
    res.on('close', () => controller.abort());

    /** Relatorio por regras: mesmos cabecalhos, mesma auditoria, nenhuma chamada externa. */
    const ruleReport = (fallbackReason = null) => {
      send({ type: 'stage', stage: 'regras', headers: REPORT_HEADERS });
      const { markdown } = buildRuleReport(a.context);
      for (const part of markdown.split(/\n(?=## )/)) send({ type: 'text', stage: 'regras', text: `${part}\n` });
      const quality = auditReport(markdown, a.context);
      a.report = {
        mode: 'regras',
        final: markdown,
        quality,
        fallback_reason: fallbackReason,
        review_applied: false,
        created_at: new Date().toISOString(),
        provider: null,
      };
      send({ type: 'report_done', mode: 'regras', fallback_reason: fallbackReason, quality });
    };

    try {
      if (!useAi) {
        ruleReport();
        return;
      }
      try {
        a.report = await generateAuditedReport({
          apiKey: a.apiKey,
          providerConfig: a.providerConfig ?? { provider: DEFAULT_PROVIDER },
          analystBundle: { prompt: a.prompt },
          reviewerBundle: { prompt: { ...a.prompt, system: REVIEWER_INSTRUCTIONS } },
          analystQuestion: REPORT_QUESTION,
          reviewerQuestion: (draft) => `Relatório do analista para revisar:\n\n${draft}`,
          context: a.context,
          review,
          signal: controller.signal,
          send,
          headers: REPORT_HEADERS,
        });
      } catch (err) {
        if (controller.signal.aborted) return;
        // modo degradado: a IA caiu no meio (cota, rede, chave) — o operador
        // nao fica sem resposta
        send({ type: 'fallback', message: `A IA não respondeu (${err.message}). Gerando o relatório pelas regras do Sentinela.` });
        ruleReport(`IA indisponível: ${err.message}`);
        return;
      }
      a.report.mode = 'ia';
      // a auditoria e a ultima palavra: relatorio com citacao inventada ou
      // formato quebrado nao chega ao operador como se fosse valido
      if (a.report.quality?.grade === 'rejeitado') {
        const why = a.report.quality.errors.join('; ');
        send({ type: 'fallback', message: `O relatório da IA foi rejeitado pela auditoria (${why}). Mostrando o relatório pelas regras.` });
        ruleReport(`relatório da IA rejeitado pela auditoria: ${why}`);
        return;
      }
      send({ type: 'report_done', mode: 'ia', reviewed: a.report.review_applied, review_fallback: a.report.review_fallback, quality: a.report.quality });
    } catch (err) {
      send({ type: 'error', message: err.message });
    } finally {
      res.end();
    }
  }));

  app.get('/api/analysis/:id/report', withAnalysis((a, _req, res) => {
    if (!a.report) throw new Error('Nenhum relatório gerado ainda');
    ok(res, { report: a.report });
  }));

  /** Cabecalho comum aos formatos de exportacao: procedencia do relatorio. */
  const subtitulo = (a) => {
    const f = a.context?.funnel;
    const as = a.context?.assessment;
    return [
      a.report?.created_at ? `Gerado em ${new Date(a.report.created_at).toLocaleString('pt-BR', { timeZone: 'UTC' })} UTC` : null,
      a.report?.mode === 'regras' ? 'gerado pelas regras do Sentinela (sem IA)' : a.report?.provider ? `${a.report.provider.provider}/${a.report.provider.model}` : null,
      a.report?.review_applied ? 'revisado' : a.report?.mode === 'regras' ? null : 'rascunho do analista',
      a.report?.quality?.grade ? `auditoria ${a.report.quality.grade.replace('_', ' ')}` : null,
      as ? `${VERDICT_LABEL[as.verdict]} · severidade ${as.severity}` : null,
      f ? `${f.lines.toLocaleString('pt-BR')} linhas analisadas` : null,
      a.context?.window ? `janela ${a.context.window.from} a ${a.context.window.to}` : null,
    ]
      .filter(Boolean)
      .join(' · ');
  };

  app.get('/api/analysis/:id/report.docx', withAnalysis((a, _req, res) => {
    if (!a.report) throw new Error('Nenhum relatório gerado ainda');
    const buf = docx({ titulo: `Relatório de incidente — ${a.name}`, subtitulo: subtitulo(a), markdown: a.report.final });
    res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document');
    res.setHeader('Content-Disposition', `attachment; filename="sentinela-${a.id}.docx"`);
    res.send(buf);
  }));

  /** "Testar a auditoria": a mesma auditoria contra uma copia com UMA citacao inventada. */
  app.post('/api/analysis/:id/report/teste-auditoria', withAnalysis((a, _req, res) => {
    if (!a.report?.final) throw new Error('Gere o relatório antes de testar a auditoria.');
    const teste = tamperForAudit(a.report.final, a.context);
    if (!teste) throw new Error('Este relatório não cita nenhuma linha para trocar.');
    ok(res, { teste: { ...teste, original_grade: a.report.quality?.grade ?? null } });
  }));

  app.get('/api/analysis/:id/report.print', withAnalysis((a, _req, res) => {
    if (!a.report) throw new Error('Nenhum relatório gerado ainda');
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(printableHtml({ titulo: `Relatório de incidente — ${a.name}`, subtitulo: subtitulo(a), markdown: a.report.final }));
  }));

  app.get('/api/analysis/:id/report.md', withAnalysis((a, _req, res) => {
    if (!a.report) throw new Error('Nenhum relatório gerado ainda');
    const q = a.report.quality;
    const head = [
      `# Relatório de incidente — ${a.name}`,
      '',
      subtitulo(a),
      `Auditoria da saída: ${q?.grade ?? 'não executada'} · ${q?.sections?.found ?? 0}/${REPORT_HEADERS.length} seções · ${q?.evidence?.valid ?? 0}/${q?.evidence?.cited ?? 0} event_id válidos`,
      '',
      '---',
      '',
    ].join('\n');
    res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="sentinela-${a.id}.md"`);
    res.send(head + a.report.final);
  }));

  app.post('/api/analysis/:id/watch', withAnalysis(async (a, req, res) => {
    if (PUBLIC_DEMO) throw new Error('Monitoramento de pasta não está disponível na demonstração pública.');
    ok(res, { watch: await an.startWatch(a, { intervalMs: req.body?.intervalMs }) });
  }));
  app.delete('/api/analysis/:id/watch', withAnalysis((a, _req, res) => ok(res, { stopped: an.stopWatch(a.id) })));

  app.delete('/api/analysis/:id', async (req, res) => {
    ok(res, { removed: await an.remove(req.params.id) });
  });
}
