/**
 * MEMORIA DE CASOS — incidentes ja analisados, guardados no MongoDB e
 * devolvidos como contexto para a proxima analise (SDD §17).
 *
 * O SDD 2.1 cortou "RAG com base historica" porque nao havia base. A base
 * nasce aqui: cada relatorio gerado — e, melhor, VALIDADO por alguem do time —
 * vira um caso com a impressao digital do lote: assinaturas de erro com a fatia
 * de cada uma, modos de falha, passos do ciclo que falharam, estacao. Uma
 * analise nova compara a sua impressao com as dos casos salvos, e os mais
 * parecidos entram no prompt como <casos_anteriores>: precedente, nao evidencia.
 *
 * Sem embedding, de proposito. A similaridade e calculada em codigo sobre as
 * assinaturas (Jaccard ponderado pela fatia): deterministica, explicavel
 * ("casou em 'Error Writing to the read/write device' ×2660 la, ×247 aqui") e
 * funciona sem chave de IA. Com 20 casos ou 2.000, o custo e uma consulta.
 *
 * Modo degradado: sem MONGODB_URI, ou com o Atlas fora do ar, a analise roda
 * igual — o bloco so nao entra, e /api/memory diz por que. Falha de conexao
 * entra em backoff de 60 s para nao segurar cada analise em 5 s de timeout.
 */

import { MongoClient } from 'mongodb';
import { randomBytes } from 'node:crypto';
import { coreError } from '../trace/context.js';

const COLL = 'casos';
// v2 incorpora a deteccao de ciclo fantasma/handshake. Casos anteriores podem
// continuar visiveis para auditoria, mas nao entram no prompt sem nova revisao.
export const CASE_SCHEMA_VERSION = 2;
const dbName = () => process.env.MONGODB_DB || 'sentinela';
const eligibleQuery = () => ({
  schema_version: CASE_SCHEMA_VERSION,
  'validation.status': { $ne: 'rejeitado' },
  // Sementes sao material de demonstracao/importacao. So um caso salvo e
  // validado pelo fluxo humano do app pode orientar automaticamente outra RCA.
  tags: { $ne: 'semente' },
});

// PT-BR + trechos de codigo: ~3,5 chars por token (mesma estimativa do contextualizador)
const tokens = (s) => Math.ceil(s.length / 3.5);
const shortMethod = (m) => (m ? m.split('.').slice(-2).join('.') : '');
// mensagem de erro do driver pode carregar a URI inteira; a senha nunca sai daqui
const scrub = (msg) => String(msg ?? '').replace(/\/\/[^@\s/]+@/g, '//***@');

// ──────────────────────────────── conexao ────────────────────────────────────

let client = null;
let connecting = null;
let lastError = null;
let downUntil = 0;

export const configured = () => Boolean(process.env.MONGODB_URI);

/** Alvo sem credencial, para status e log. */
export function describeTarget() {
  const uri = process.env.MONGODB_URI;
  if (!uri) return null;
  try {
    const u = new URL(uri);
    return `${u.protocol}//${u.host}`;
  } catch {
    return 'uri invalida';
  }
}

async function collection() {
  if (!configured()) throw new Error('MONGODB_URI nao configurada');
  if (Date.now() < downUntil) throw new Error(`banco indisponivel (${lastError}); nova tentativa em ate 60 s`);
  if (!client) {
    connecting ??= (async () => {
      const c = new MongoClient(process.env.MONGODB_URI, {
        serverSelectionTimeoutMS: 5000,
        connectTimeoutMS: 8000,
        appName: 'sentinela',
      });
      try {
        await c.connect();
        await c.db(dbName()).collection(COLL).createIndexes([
          { key: { case_id: 1 }, unique: true },
          { key: { created_at: -1 } },
          { key: { 'fingerprint.station': 1 } },
          { key: { 'validation.status': 1 } },
        ]);
        client = c;
        lastError = null;
      } catch (err) {
        lastError = scrub(err.message);
        downUntil = Date.now() + 60_000;
        await c.close().catch(() => {});
        throw new Error(lastError);
      } finally {
        connecting = null;
      }
    })();
    await connecting;
  }
  return client.db(dbName()).collection(COLL);
}

export async function close() {
  const c = client;
  client = null;
  if (c) await c.close().catch(() => {});
}

export async function status() {
  const base = { configured: configured(), target: describeTarget(), db: dbName(), collection: COLL, schema_version: CASE_SCHEMA_VERSION };
  if (!configured()) return { ...base, enabled: false, reason: 'MONGODB_URI nao configurada', cases: 0, validated: 0, eligible: 0 };
  try {
    const c = await collection();
    const [cases, validated, eligible] = await Promise.all([
      c.countDocuments(),
      c.countDocuments({ 'validation.status': 'validado' }),
      c.countDocuments(eligibleQuery()),
    ]);
    return { ...base, enabled: true, reason: null, cases, validated, eligible };
  } catch (err) {
    return { ...base, enabled: false, reason: scrub(err.message), cases: 0, validated: 0, eligible: 0 };
  }
}

// ─────────────────────────── impressao digital ───────────────────────────────

/**
 * O que permite comparar dois incidentes sem LLM: as assinaturas de erro e
 * warning com a FATIA de cada uma (nao a contagem — um lote de 2 dias e um de
 * 2 horas tem o mesmo perfil se a proporcao bate), os modos de falha, os passos
 * do ciclo com erro explicito, as anomalias por periodo e a estacao.
 */
export function fingerprint(a) {
  const ctx = a.context;
  const res = a.result;
  if (!ctx || !res) return null;
  const groups = res.groups ?? [];
  const sigs = (sev) => {
    const list = groups.filter((g) => g.severity === sev);
    const total = list.reduce((s, g) => s + g.count, 0) || 1;
    // FUNDE assinaturas que colapsam no mesmo miolo. `coreError` existe
    // justamente para isso: a MESMA falha vista direto e via proxy WCF sao dois
    // grupos ("The Tag is not present" ×143 e ×15) e um so fato. Sem fundir, a
    // chave repetida some no Map da similaridade — parte da fatia era descartada
    // e o casamento aparecia duas vezes na mesma lista.
    const merged = new Map();
    for (const g of list) {
      const sig = sev === 'err' ? coreError(g.signature) : g.signature.slice(0, 120);
      const prev = merged.get(sig);
      if (prev) prev.count += g.count;
      else merged.set(sig, { sig, count: g.count, method: shortMethod(g.method) });
    }
    return [...merged.values()]
      .sort((x, y) => y.count - x.count)
      .slice(0, 25)
      .map((g) => ({ ...g, share: Number((g.count / total).toFixed(4)) }));
  };
  return {
    format: a.format ?? null,
    station: a.environment?.station ?? null,
    host: a.environment?.host ?? null,
    err: sigs('err'),
    warn: sigs('warning'),
    modes: (ctx.failure_modes ?? []).map((m) => ({ key: m.key, count: m.count })),
    steps: Object.keys(ctx.funnel?.failed_steps ?? {}),
    anomalies: (ctx.anomalies ?? []).map((x) => x.signature),
  };
}

const jaccard = (A, B) => {
  const a = new Set(A);
  const b = new Set(B);
  if (!a.size && !b.size) return 0;
  let i = 0;
  for (const x of a) if (b.has(x)) i += 1;
  return i / (a.size + b.size - i);
};

/** Jaccard ponderado pela fatia: sum(min) / sum(max) sobre a uniao das assinaturas. */
const weighted = (A = [], B = []) => {
  const m = new Map();
  for (const x of A) m.set(x.sig, [x.share, 0]);
  for (const y of B) {
    const e = m.get(y.sig);
    if (e) e[1] = y.share;
    else m.set(y.sig, [0, y.share]);
  }
  let mn = 0;
  let mx = 0;
  for (const [, [p, q]] of m) {
    mn += Math.min(p, q);
    mx += Math.max(p, q);
  }
  return mx ? mn / mx : 0;
};

/**
 * Similaridade 0..1 entre duas impressoes. Pesos: o perfil de ERROS manda
 * (50%), depois os modos de falha (20%), passos com erro, estacao e perfil de
 * warnings (10% cada). `matched` explica o casamento — vai para a UI e para o
 * prompt, porque "82% parecido" sem dizer em que nao convence ninguem.
 */
export function similarity(fa, fb) {
  if (!fa || !fb) return { score: 0, parts: null, matched: [] };
  const parts = {
    err: weighted(fa.err, fb.err),
    modes: jaccard((fa.modes ?? []).map((m) => m.key), (fb.modes ?? []).map((m) => m.key)),
    steps: jaccard(fa.steps ?? [], fb.steps ?? []),
    station: fa.station && fb.station && fa.station === fb.station ? 1 : 0,
    warn: weighted(fa.warn, fb.warn),
  };
  const score = 0.5 * parts.err + 0.2 * parts.modes + 0.1 * parts.steps + 0.1 * parts.station + 0.1 * parts.warn;
  const there = new Map((fb.err ?? []).map((x) => [x.sig, x]));
  const matched = (fa.err ?? [])
    .filter((x) => there.has(x.sig))
    .slice(0, 4)
    .map((x) => ({ sig: x.sig, here: x.count, there: there.get(x.sig).count }));
  return { score: Number(score.toFixed(3)), parts, matched };
}

// ───────────────────────── resumo do relatorio ───────────────────────────────

const fold = (s) =>
  String(s ?? '')
    .normalize('NFD')
    .replace(/[̀-ͯ]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9 ]+/g, ' ')
    .trim();

/** Secoes "## " do relatorio, chaveadas pelo titulo sem acento/caixa. */
export function sections(md) {
  const heads = [];
  const re = /^##\s+(.+?)\s*$/gm;
  let m;
  while ((m = re.exec(md ?? ''))) heads.push({ title: m[1], start: m.index, end: m.index + m[0].length });
  const out = {};
  for (let i = 0; i < heads.length; i++) {
    out[fold(heads[i].title)] = md.slice(heads[i].end, heads[i + 1]?.start ?? md.length).trim();
  }
  return out;
}

const pick = (secs, name) => {
  const k = fold(name);
  const hit = Object.keys(secs).find((x) => x.startsWith(k) || k.startsWith(x));
  return hit ? secs[hit] : '';
};

const clip = (s, n) => {
  const t = String(s ?? '').replace(/[ \t]+\n/g, '\n').trim();
  return t.length > n ? `${t.slice(0, n - 1).trimEnd()}…` : t;
};

/** O que de um relatorio vale guardar em resumo: severidade, causa raiz, recomendacoes, confianca. */
export function summarize(md) {
  const secs = sections(md);
  const resumo = pick(secs, 'Resumo executivo');
  const sev = /severidade do incidente:\s*\**\s*(cr[ií]tica|alta|m[eé]dia|baixa)/i.exec(resumo)?.[1];
  return {
    severidade: sev ? fold(sev) : null,
    resumo: clip(resumo, 700),
    causa_raiz: clip(pick(secs, 'Causa raiz'), 1400),
    recomendacoes: clip(pick(secs, 'Recomendacoes'), 900),
    confianca: clip(pick(secs, 'Confianca e lacunas'), 500),
  };
}

// ───────────────────────────────── casos ─────────────────────────────────────

const STATUS = new Set(['validado', 'pendente', 'rejeitado']);

const normTags = (tags) =>
  [...new Set((Array.isArray(tags) ? tags : String(tags ?? '').split(',')).map((t) => String(t).trim().toLowerCase()).filter(Boolean))].slice(0, 20);

/** Monta o documento do caso a partir de uma analise pronta com relatorio. */
export function caseFromAnalysis(a, { validated = false, by = null, notes = '', tags = [], root_cause = null } = {}) {
  if (!a.report?.final) throw new Error('A analise ainda nao tem relatorio — gere (ou importe) o relatorio antes de salvar o caso.');
  const fp = fingerprint(a);
  if (!fp) throw new Error('Analise sem contexto');
  const f = a.context.funnel;
  const now = new Date().toISOString();
  return {
    schema_version: CASE_SCHEMA_VERSION,
    case_id: `caso_${randomBytes(3).toString('hex')}`,
    created_at: now,
    updated_at: now,
    source: {
      analysis_id: a.id,
      name: a.name,
      format: a.format ?? null,
      files: a.files.length,
      bytes: a.files.reduce((s, x) => s + x.bytes, 0),
      window: a.context.window,
      host: fp.host,
      station: fp.station,
    },
    funnel: { lines: f.lines, sessions: f.sessions, by_verdict: f.by_verdict, by_severity: f.by_severity, failed_steps: f.failed_steps },
    fingerprint: fp,
    report: {
      final: a.report.final,
      analyst: a.report.analyst ?? null,
      chars: a.report.final.length,
      reviewed: (a.report.review_applied ?? Boolean(a.report.reviewed)) && !a.report.imported,
      imported: Boolean(a.report.imported),
      provider: a.report.provider ?? null,
      created_at: a.report.created_at ?? now,
    },
    summary: summarize(a.report.final),
    validation: {
      status: validated ? 'validado' : 'pendente',
      by: by ? String(by).slice(0, 80) : null,
      at: validated ? now : null,
      notes: String(notes ?? '').slice(0, 2000),
      root_cause: root_cause ? String(root_cause).slice(0, 1000) : null,
    },
    tags: normTags(tags),
  };
}

/** Visao publica: sem o relatorio inteiro (a lista e leve; o caso completo tem rota propria). */
const publicCase = (d, extra = {}) =>
  d && {
    id: d.case_id,
    schema_version: d.schema_version ?? 1,
    created_at: d.created_at,
    updated_at: d.updated_at,
    source: d.source,
    funnel: d.funnel,
    fingerprint: { station: d.fingerprint?.station ?? null, modes: d.fingerprint?.modes ?? [], steps: d.fingerprint?.steps ?? [], err: (d.fingerprint?.err ?? []).slice(0, 8) },
    summary: d.summary,
    validation: d.validation,
    tags: d.tags ?? [],
    report: { chars: d.report?.chars ?? null, reviewed: d.report?.reviewed ?? false, imported: d.report?.imported ?? false, provider: d.report?.provider ?? null },
    ...extra,
  };

export async function save(doc) {
  const c = await collection();
  await c.insertOne(doc);
  return publicCase(doc);
}

export async function list({ limit = 50, status = null } = {}) {
  const c = await collection();
  const q = status ? { 'validation.status': status } : {};
  const docs = await c.find(q).sort({ created_at: -1 }).limit(Math.min(500, Math.max(1, limit))).project({ 'report.final': 0, 'report.analyst': 0 }).toArray();
  return docs.map((d) => publicCase(d));
}

export async function get(id, { full = false } = {}) {
  const c = await collection();
  const d = await c.findOne({ case_id: id }, full ? {} : { projection: { 'report.final': 0, 'report.analyst': 0 } });
  if (!d) throw new Error(`Caso ${id} nao encontrado`);
  return publicCase(d, full ? { report: { ...publicCase(d).report, final: d.report.final, analyst: d.report.analyst } } : {});
}

/** Validacao humana: e o que faz a memoria valer mais que um relatorio guardado. */
export async function validate(id, { status, by, notes, root_cause, tags } = {}) {
  if (status && !STATUS.has(status)) throw new Error(`status invalido: ${status} (validado | pendente | rejeitado)`);
  const now = new Date().toISOString();
  const $set = { updated_at: now };
  if (status) {
    $set['validation.status'] = status;
    $set['validation.at'] = status === 'pendente' ? null : now;
  }
  if (by !== undefined) $set['validation.by'] = by ? String(by).slice(0, 80) : null;
  if (notes !== undefined) $set['validation.notes'] = String(notes ?? '').slice(0, 2000);
  if (root_cause !== undefined) $set['validation.root_cause'] = root_cause ? String(root_cause).slice(0, 1000) : null;
  if (tags !== undefined) $set.tags = normTags(tags);
  const c = await collection();
  const d = await c.findOneAndUpdate({ case_id: id }, { $set }, { returnDocument: 'after', projection: { 'report.final': 0, 'report.analyst': 0 } });
  if (!d) throw new Error(`Caso ${id} nao encontrado`);
  return publicCase(d);
}

export async function remove(id) {
  const c = await collection();
  const r = await c.deleteOne({ case_id: id });
  return r.deletedCount === 1;
}

/**
 * Os casos mais parecidos com uma impressao digital. Le os candidatos sem o
 * relatorio (projecao) e pontua em codigo; caso validado ganha +0,1 para
 * desempatar — e o que o time confirmou vale mais que o que o modelo escreveu.
 * Caso rejeitado nunca volta.
 */
export async function similar(fp, { limit = 3, minScore = 0.2 } = {}) {
  if (!fp) return [];
  const c = await collection();
  const docs = await c
    .find(eligibleQuery())
    .project({ 'report.final': 0, 'report.analyst': 0 })
    .limit(1000)
    .toArray();
  return docs
    .map((d) => ({ d, sim: similarity(fp, d.fingerprint) }))
    .filter((x) => x.sim.score >= minScore)
    .sort((x, y) => y.sim.score + (y.d.validation?.status === 'validado' ? 0.1 : 0) - (x.sim.score + (x.d.validation?.status === 'validado' ? 0.1 : 0)))
    .slice(0, limit)
    .map(({ d, sim }) => publicCase(d, { similarity: sim.score, parts: sim.parts, matched: sim.matched }));
}

// ───────────────────────── renderizacao para o modelo ────────────────────────

// ev_ de outro lote nao existe neste contexto: sai do texto antes de entrar no prompt
const flat = (s, n) => String(s ?? '').replace(/ev_\d{5}/g, '[ev]').replace(/\s+/g, ' ').trim().slice(0, n);

/**
 * O bloco <casos_anteriores> que entra no prompt depois de <lacunas>. Orcamento
 * proprio (~1.800 tokens) e corte declarado, como no resto do contexto.
 */
export function renderPrecedents(list, { maxTokens = 1800 } = {}) {
  if (!list?.length) return null;
  const lines = [
    '<casos_anteriores>',
    'Incidentes JA ANALISADOS antes, guardados na memoria de casos do Sentinela. Sao PRECEDENTES, nao evidencia deste lote: servem para orientar hipoteses e recomendacoes. Cite um caso como [caso_xxxxxx]; um ev_ de caso anterior NAO vale como evidencia aqui. Caso "validado" teve a causa raiz confirmada por uma pessoa do time — pese mais. Se o lote atual divergir do caso, diga em que.',
  ];
  let used = tokens(lines.join('\n'));
  let shown = 0;
  for (const p of list) {
    const v = p.validation ?? {};
    const quando = (p.source?.window?.from ?? p.created_at ?? '').slice(0, 10);
    const block = [
      `<caso id="${p.id}" similaridade="${Math.round((p.similarity ?? 0) * 100)}%" status="${v.status ?? 'pendente'}${v.status === 'validado' && v.by ? ` por ${v.by}` : ''}" quando="${quando}" estacao="${p.source?.station ?? '?'}" sessoes_com_falha="${p.funnel?.by_verdict?.falha ?? '?'}" severidade="${p.summary?.severidade ?? '?'}">`,
      p.matched?.length
        ? `casou em: ${p.matched.map((m) => `"${m.sig.slice(0, 80)}" (×${m.there} la, ×${m.here} aqui)`).join('; ')}`
        : 'casou por modo de falha, passo do ciclo ou estacao',
      `causa raiz (do relatorio${v.status === 'validado' ? ' validado' : ''}): ${flat(p.summary?.causa_raiz, 700) || '(nao extraida)'}`,
      p.summary?.recomendacoes ? `recomendacoes: ${flat(p.summary.recomendacoes, 400)}` : null,
      v.root_cause ? `causa raiz confirmada pela pessoa: ${flat(v.root_cause, 300)}` : null,
      v.notes ? `notas da validacao: ${flat(v.notes, 300)}` : null,
      '</caso>',
    ]
      .filter(Boolean)
      .join('\n');
    const cost = tokens(block);
    if (used + cost > maxTokens && shown > 0) {
      lines.push(`(${list.length - shown} caso(s) semelhante(s) a mais nao couberam no orcamento de contexto)`);
      break;
    }
    lines.push(block);
    used += cost;
    shown += 1;
  }
  lines.push('</casos_anteriores>');
  return lines.join('\n');
}
