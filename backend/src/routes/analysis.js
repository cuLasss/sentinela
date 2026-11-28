/**
 * Rotas da analise por arquivo (SDD §10). Montadas ao lado das rotas de sessao
 * SSH que ja existiam — as duas portas convergem no mesmo contrato a partir da
 * etapa 2, entao o chat e o mesmo streamAnalysis() com outro prompt.
 */

import busboy from 'busboy';
import * as an from '../trace/analysis.js';
import * as cache from '../trace/cache.js';
import { sugerirPerguntas } from '../ai/sugestoes.js';
import { streamAnalysis, DEFAULT_PROVIDER, PROVIDERS } from '../ai/analyst.js';
import { REVIEWER_INSTRUCTIONS, REPORT_QUESTION, REPORT_HEADERS } from '../ai/prompt-trace.js';
import { docx, printableHtml } from '../report/export.js';
import { generateAuditedReport, drainReportStage } from '../ai/report-engine.js';

const ok = (res, data) => res.json({ ok: true, ...data });
const fail = (res, code, message) => res.status(code).json({ ok: false, error: message });

function sse(res) {
  res.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache, no-transform',
    Connection: 'keep-alive',
    'X-Accel-Buffering': 'no',
  });
  return (obj) => res.write(`data: ${JSON.stringify(obj)}\n\n`);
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

export function mountAnalysisRoutes(app) {
  app.get('/api/analysis', (_req, res) => ok(res, { analyses: an.list() }));

  /**
   * Porta A — upload multipart em streaming. Cada arquivo vai direto pro disco;
   * nada fica em memoria. Responde assim que o ultimo byte chega e dispara o
   * pipeline em segundo plano; o front acompanha por GET /api/analysis/:id.
   */
  app.post('/api/analysis', (req, res) => {
    const a = an.create({ name: req.query.name });
    let bb;
    try {
      bb = busboy({ headers: req.headers, limits: { fileSize: 4 * 1024 ** 3, files: 2000 } });
    } catch (err) {
      return fail(res, 400, `upload invalido: ${err.message}`);
    }
    const pending = [];
    bb.on('file', (_field, stream, info) => {
      pending.push(
        an.addFile(a, { filename: info.filename ?? 'arquivo.txt', stream }).catch((err) => {
          a.error = err.message;
          stream.resume();
        }),
      );
    });
    bb.on('field', (k, v) => {
      if (k === 'name' && v) a.name = v;
    });
    bb.on('error', (err) => fail(res, 400, err.message));
    bb.on('close', async () => {
      await Promise.all(pending);
      if (!a.files.length) return fail(res, 400, 'nenhum arquivo recebido');
      an.run(a); // nao espera: progresso via polling
      ok(res, { analysis: an.describe(a) });
    });
    req.pipe(bb);
  });

  /** Porta B (local) — analisa uma pasta que ja esta no servidor. */
  app.post('/api/analysis/local', async (req, res) => {
    const { dir, name, exclude, limit } = req.body ?? {};
    if (!dir) return fail(res, 400, 'dir obrigatorio');
    // nome = ultimo segmento da pasta; o caminho inteiro nao cabe na barra lateral
    const a = an.create({ name: name || String(dir).replace(/[\\/]+$/, '').split(/[\\/]/).pop() || dir });
    try {
      const n = await an.addLocalDir(a, dir, { exclude: Array.isArray(exclude) ? exclude : [], limit: Number(limit) || 0 });
      if (!n) {
        await an.remove(a.id);
        return fail(res, 400, 'nenhum .txt/.log/.csv na pasta');
      }
      an.run(a);
      ok(res, { analysis: an.describe(a) });
    } catch (err) {
      await an.remove(a.id);
      fail(res, 400, err.message);
    }
  });

  /** Lotes ja analisados e guardados em disco — abrir e instantaneo. */
  app.get('/api/cache', async (_req, res) => {
    try {
      ok(res, { lotes: await cache.listar() });
    } catch (err) {
      fail(res, 500, err.message);
    }
  });

  app.delete('/api/cache/:chave', async (req, res) => {
    ok(res, { removido: await cache.apagar(req.params.chave) });
  });

  /**
   * Reabre um lote do cache. Reanalisa a pasta (que e barato: `run` acha o
   * cache pela assinatura), entao se algum arquivo mudou desde entao a analise
   * sai atualizada em vez de sair errada.
   */
  app.post('/api/cache/:chave/abrir', async (req, res) => {
    try {
      const lote = (await cache.listar()).find((l) => l.chave === req.params.chave);
      if (!lote) return fail(res, 404, 'lote nao esta em cache');
      const a = an.create({ name: lote.nome });
      const achou = await an.addLocalDir(a, lote.dir).catch(() => 0);
      if (!achou) {
        await an.remove(a.id);
        return fail(res, 404, `a pasta do lote sumiu ou ficou ilegivel: ${lote.dir}`);
      }
      await an.run(a);
      ok(res, { analysis: an.describe(a) });
    } catch (err) {
      fail(res, 400, err.message);
    }
  });

  app.get('/api/analysis/:id', withAnalysis((a, _req, res) => ok(res, { analysis: an.describe(a) })));

  app.get('/api/analysis/:id/funnel', withAnalysis((a, _req, res) => {
    if (!a.context) throw new Error(`Analise ainda nao esta pronta (status: ${a.status})`);
    ok(res, { funnel: { ...a.context.funnel, producao: a.context.producao }, failure_modes: a.context.failure_modes, anomalies: a.context.anomalies, topology: a.context.topology, sugestoes: sugerirPerguntas(a.context), window: a.context.window, gaps: a.context.gaps, budget: a.context.budget });
  }));

  app.get('/api/analysis/:id/sessions', withAnalysis((a, req, res) => {
    ok(res, an.sessions(a, { verdict: req.query.verdict || null, limit: Number(req.query.limit ?? 500), offset: Number(req.query.offset ?? 0) }));
  }));

  app.get('/api/analysis/:id/sessions/:sid', withAnalysis((a, req, res) => ok(res, { session: an.session(a, req.params.sid) })));

  app.get('/api/analysis/:id/groups', withAnalysis((a, _req, res) => {
    if (!a.context) throw new Error('Analise ainda nao esta pronta');
    ok(res, { groups: a.context.groups });
  }));

  app.get('/api/analysis/:id/context', withAnalysis((a, _req, res) => {
    if (!a.context) throw new Error('Analise ainda nao esta pronta');
    ok(res, { context: a.context });
  }));

  /** O texto exato que vai pro modelo. Pra debugar prompt e pra mostrar no pitch. */
  app.get('/api/analysis/:id/prompt', withAnalysis((a, _req, res) => {
    if (!a.prompt) throw new Error('Analise ainda nao esta pronta');
    ok(res, { prompt: a.prompt });
  }));

  /** Evidencia clicavel: ?event=ev_00012  ou  ?file=...&line=776 */
  app.get('/api/analysis/:id/raw', withAnalysis(async (a, req, res) => {
    const q = req.query;
    ok(res, await an.rawLines(a, { event_id: q.event || null, file: q.file || null, line_no: q.line ? Number(q.line) : null, around: q.around ? Number(q.around) : 6 }));
  }));

  app.post('/api/analysis/:id/key', withAnalysis((a, req, res) => {
    const key = String(req.body?.apiKey ?? '').trim();
    if (!key) throw new Error('apiKey vazia');
    const provider = req.body?.provider ?? DEFAULT_PROVIDER;
    if (!PROVIDERS[provider]) throw new Error(`Provedor desconhecido: ${provider}`);
    a.apiKey = key;
    a.providerConfig = {
      provider,
      model: req.body?.model || PROVIDERS[provider].defaultModel,
      baseURL: req.body?.baseURL || PROVIDERS[provider].baseURL,
    };
    // provedor com cota curta (Gemini gratis) ganha contexto menor: re-renderiza
    const budget = PROVIDERS[provider].contextBudget ?? null;
    if (a.result && budget && (a.budget_tokens ?? Infinity) !== budget) an.rebuildContext(a, { budgetTokens: budget });
    ok(res, { hasApiKey: true, provider: a.providerConfig, tokens_estimate: a.prompt?.tokens_estimate ?? null, budget_tokens: a.budget_tokens ?? null });
  }));

  /** Porta B ao vivo: monitora a pasta e re-analisa quando o gerador escreve. */
  app.post('/api/analysis/:id/watch', withAnalysis(async (a, req, res) => {
    ok(res, { watch: await an.startWatch(a, { intervalMs: req.body?.intervalMs }) });
  }));
  app.delete('/api/analysis/:id/watch', withAnalysis((a, _req, res) => {
    ok(res, { stopped: an.stopWatch(a.id) });
  }));

  app.delete('/api/analysis/:id/key', withAnalysis((a, _req, res) => {
    a.apiKey = null;
    ok(res, { hasApiKey: false });
  }));

  /** Chat no escopo do contexto (SSE). O mesmo streamAnalysis do coletor SSH, com o prompt industrial. */
  app.post('/api/analysis/:id/chat', withAnalysis(async (a, req, res) => {
    const question = String(req.body?.question ?? '').trim();
    if (!question) throw new Error('question vazia');
    if (!a.apiKey) throw new Error('Configure sua chave de API antes de conversar.');
    if (!a.prompt) throw new Error('Analise ainda nao esta pronta');

    const send = sse(res);
    const controller = new AbortController();
    res.on('close', () => controller.abort());
    try {
      send({ type: 'context_ready', tokens_estimate: a.prompt.tokens_estimate, funnel: a.context.funnel });
      await drainReportStage(
        streamAnalysis({
          apiKey: a.apiKey,
          providerConfig: a.providerConfig ?? { provider: DEFAULT_PROVIDER },
          bundle: { prompt: a.prompt },
          history: Array.isArray(req.body?.history) ? req.body.history : [],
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
   * Relatorio em dois estagios (SDD §8): Analista escreve, Revisor audita.
   * Os dois streams chegam no mesmo SSE, marcados por `stage`.
   * ?review=0 pula o revisor (util quando a cota do provedor esta curta).
   */
  app.post('/api/analysis/:id/report', withAnalysis(async (a, req, res) => {
    if (!a.apiKey) throw new Error('Configure sua chave de API antes de gerar o relatorio.');
    if (!a.prompt) throw new Error('Analise ainda nao esta pronta');
    const review = req.query.review !== '0' && req.body?.review !== false;

    const send = sse(res);
    const controller = new AbortController();
    res.on('close', () => controller.abort());

    try {
      a.report = await generateAuditedReport({
        apiKey: a.apiKey,
        providerConfig: a.providerConfig ?? { provider: DEFAULT_PROVIDER },
        analystBundle: { prompt: a.prompt },
        reviewerBundle: { prompt: { ...a.prompt, system: REVIEWER_INSTRUCTIONS } },
        analystQuestion: REPORT_QUESTION,
        reviewerQuestion: (draft) => `Relatorio do analista para revisar:\n\n${draft}`,
        context: a.context,
        review,
        signal: controller.signal,
        send,
        headers: REPORT_HEADERS,
      });
      const saved = await an.persistReport(a).catch(() => null);
      send({
        type: 'report_done',
        reviewed: a.report.review_applied,
        review_fallback: a.report.review_fallback,
        quality: a.report.quality,
        saved_as: saved,
      });
    } catch (err) {
      send({ type: 'error', message: err.message });
    } finally {
      res.end();
    }
  }));

  /** Relatorios salvos em disco (rede de seguranca do pitch). */
  app.get('/api/reports', async (_req, res) => {
    try {
      ok(res, { reports: await an.listReports() });
    } catch (err) {
      fail(res, 500, err.message);
    }
  });
  app.post('/api/analysis/:id/report/import', withAnalysis(async (a, req, res) => {
    ok(res, { report: await an.importReport(a, req.body ?? {}) });
  }));

  app.get('/api/analysis/:id/report', withAnalysis((a, _req, res) => {
    if (!a.report) throw new Error('Nenhum relatorio gerado ainda');
    ok(res, { report: a.report });
  }));

  /** Cabecalho comum aos tres formatos: procedencia do relatorio. */
  const subtitulo = (a) => {
    const f = a.context?.funnel;
    return [
      a.report?.created_at ? `Gerado em ${new Date(a.report.created_at).toLocaleString('pt-BR')}` : null,
      a.report?.provider ? `${a.report.provider.provider}/${a.report.provider.model}` : null,
      a.report?.review_applied ? 'revisado' : a.report?.imported ? 'importado' : a.report?.review_fallback ? 'revisao rejeitada; rascunho preservado' : 'rascunho',
      a.report?.quality?.grade ? `auditoria ${a.report.quality.grade.replace('_', ' ')}` : null,
      f ? `${f.lines} linhas → ${f.sessions} sessões → ${f.by_verdict?.falha} com falha` : null,
      a.context?.window ? `Janela ${a.context.window.from} a ${a.context.window.to}` : null,
    ].filter(Boolean).join(' · ');
  };

  /** Word (.docx OOXML de verdade — ver src/report/export.js). */
  app.get('/api/analysis/:id/report.docx', withAnalysis((a, _req, res) => {
    if (!a.report) throw new Error('Nenhum relatorio gerado ainda');
    const buf = docx({ titulo: `Relatório de causa raiz — ${a.name}`, subtitulo: subtitulo(a), markdown: a.report.final });
    res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document');
    res.setHeader('Content-Disposition', `attachment; filename="relatorio-${a.id}.docx"`);
    res.send(buf);
  }));

  /** Pagina imprimivel: o navegador do operador vira o gerador de PDF. */
  app.get('/api/analysis/:id/report.print', withAnalysis((a, _req, res) => {
    if (!a.report) throw new Error('Nenhum relatorio gerado ainda');
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(printableHtml({ titulo: `Relatório de causa raiz — ${a.name}`, subtitulo: subtitulo(a), markdown: a.report.final }));
  }));

  /** Export Markdown (M10). */
  app.get('/api/analysis/:id/report.md', withAnalysis((a, _req, res) => {
    if (!a.report) throw new Error('Nenhum relatorio gerado ainda');
    const f = a.context.funnel;
    const head = [
      `# Relatorio de causa raiz — ${a.name}`,
      '',
      `Gerado em ${a.report.created_at} · ${a.report.provider?.provider ?? 'n/d'} / ${a.report.provider?.model ?? 'n/d'}${a.report.review_applied ? ' · revisado' : ''}`,
      `Janela: ${a.context.window.from} a ${a.context.window.to}`,
      `Funil: ${f.lines} linhas → ${f.sessions} sessoes → ${f.by_verdict.falha} com falha`,
      `Auditoria da saida: ${a.report.quality?.grade ?? 'nao executada'} · ${a.report.quality?.sections?.found ?? 0}/${REPORT_HEADERS.length} secoes · ${a.report.quality?.evidence?.valid ?? 0}/${a.report.quality?.evidence?.cited ?? 0} event_id validos`,
      '',
      '---',
      '',
    ].join('\n');
    res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="relatorio-${a.id}.md"`);
    res.send(head + a.report.final);
  }));

  app.delete('/api/analysis/:id', async (req, res) => {
    ok(res, { removed: await an.remove(req.params.id) });
  });
}
