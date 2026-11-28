/**
 * LINK DO RESULTADO — uma rodada do laboratorio que cabe num link.
 *
 * O resultado viaja DENTRO do link (depois do #, que o navegador nem manda ao
 * servidor ao abrir a pagina): o servidor nao guarda nada, nao ha banco, nao ha
 * id para adivinhar. Para ninguem fabricar um "o Sentinela confirmou que o
 * servidor X foi invadido" com o nosso nome, o conteudo vai assinado
 * (HMAC-SHA256 com uma chave derivada do segredo desta instalacao): a pagina
 * so mostra o que este servidor assinou, e qualquer letra trocada derruba o link.
 */

import { createHmac, timingSafeEqual } from 'node:crypto';
import { deflateRawSync, inflateRawSync } from 'node:zlib';
import { appSecret } from '../security/secret.js';
import { STAGE_LABEL } from '../security/normalize.js';

const VERSION = 1;
const MAX_TOKEN = 12_000; // caracteres
const MAX_JSON = 48_000; // bytes depois de descomprimir
const MAX_NOTICES = 14;

let key = null;
const shareKey = () => (key ??= createHmac('sha256', appSecret()).update('sentinela:link-de-resultado:v1').digest());
const mac = (body) => createHmac('sha256', shareKey()).update(body).digest();
const fail = (status, message) => Object.assign(new Error(message), { status });

export function signResult(summary) {
  const body = deflateRawSync(Buffer.from(JSON.stringify({ v: VERSION, ...summary }), 'utf8'), { level: 9 }).toString('base64url');
  return `${body}.${mac(body).toString('base64url')}`;
}

export function openResult(token) {
  const t = String(token ?? '').trim();
  if (!t) throw fail(400, 'Link vazio.');
  if (t.length > MAX_TOKEN) throw fail(400, 'Link grande demais para ser um resultado do Sentinela.');
  const parts = t.split('.');
  if (parts.length !== 2 || !/^[\w-]+$/.test(parts[0]) || !/^[\w-]+$/.test(parts[1])) throw fail(400, 'Este link está incompleto ou foi cortado ao copiar.');
  const [body, sig] = parts;
  // compara o TEXTO canonico da assinatura (43 letras), nao os bytes decodificados:
  // a ultima letra do base64url tem bits sobrando, e "I" e "J" decodificariam igual
  const got = Buffer.from(sig);
  const want = Buffer.from(mac(body).toString('base64url'));
  // a assinatura e conferida ANTES de descomprimir: conteudo forjado nem chega a ser lido
  if (got.length !== want.length || !timingSafeEqual(got, want)) throw fail(403, 'Este resultado não foi gerado por este Sentinela: a assinatura não confere. Alguém pode ter alterado o link.');
  let data;
  try {
    data = JSON.parse(inflateRawSync(Buffer.from(body, 'base64url'), { maxOutputLength: MAX_JSON }).toString('utf8'));
  } catch {
    throw fail(400, 'Não foi possível ler este resultado.');
  }
  if (data?.v !== VERSION) throw fail(400, 'Este link é de uma versão do Sentinela que não existe mais.');
  return data;
}

const clip = (s, n) => {
  const str = String(s ?? '');
  return str.length > n ? `${str.slice(0, n - 1)}…` : str;
};

/** O que vai no link: o placar da rodada e cada aviso com a sua prova. Nada de log cru. */
export function labSummary(lab) {
  const ctx = lab.a.context;
  if (lab.state !== 'fim' || lab.reason !== 'concluido' || !ctx) throw fail(409, 'O link fica disponível quando a simulação termina.');
  const counters = lab.finalCounters ?? {};
  const c = ctx.cases?.[0] ?? null;
  const notices = lab.notices.filter((m) => m.kind !== 'resumo');
  return {
    cenario: { id: lab.scenarioId, titulo: lab.scenario.title },
    em: new Date(lab.endedAt).toISOString(),
    duracao_ms: lab.endedAt - lab.started,
    janela: ctx.window,
    linhas: lab.lines,
    eventos_seguranca: counters.eventos_seguranca ?? 0,
    alertas: counters.alertas ?? 0,
    casos: counters.casos ?? 0,
    ips: ctx.funnel?.actors_total ?? 0,
    primeiro_aviso_ms: lab.firstNoticeLatency,
    veredito: { tipo: ctx.assessment.verdict, severidade: ctx.assessment.severity, porque: clip(ctx.assessment.why?.[0], 300) },
    caso: c ? { titulo: clip(c.title, 160), severidade: c.severity, fases: c.stages.map((s) => STAGE_LABEL[s] ?? s), ips: c.entities.ips.slice(0, 4), contas: c.entities.users.slice(0, 4) } : null,
    avisos: notices.slice(0, MAX_NOTICES).map((m) => ({
      tipo: m.kind,
      severidade: m.severity,
      titulo: clip(m.title, 160),
      texto: clip(m.body, 320),
      hora_log: m.ts_log,
      latencia_ms: m.latency_ms ?? null,
      prova: (m.proof ?? []).slice(0, 3).map((p) => ({ id: p.id, ref: p.ref })),
    })),
    avisos_total: notices.length,
  };
}
