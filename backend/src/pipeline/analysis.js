/**
 * ANALISE — o objeto que atravessa o pipeline.
 *
 *   Coletor → Normalizador → Indices (atores, logins, assinaturas, rajadas)
 *          → Guarda (regras) → Contextualizador → Agentes (Analista, Revisor)
 *
 * Uma analise nasce recebendo arquivos (upload, pasta do servidor ou cenario de
 * demonstracao), roda o pipeline inteiro DE VERDADE a cada vez — sem cache de
 * resultado, sem relatorio pronto — e fica disponivel para consulta, relatorio
 * e conversa. Tudo vive em memoria e expira: fechar o processo perde a analise,
 * por decisao. Os arquivos ficam em disco temporario so para a evidencia
 * clicavel reler a linha crua sob demanda.
 */

import { mkdir, rm, readdir, stat } from 'node:fs/promises';
import { createWriteStream, createReadStream } from 'node:fs';
import StreamZip from 'node-stream-zip';
import { createInterface } from 'node:readline';
import { join, basename, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { randomBytes, createHash } from 'node:crypto';
import { pipeline } from 'node:stream/promises';

import { openSource } from './generic.js';
import { createBurstSessionizer, createSignatureIndex } from './sessionize.js';
import { buildIncidentContext, renderContextForPrompt, fontesDoPrompt } from './context.js';
import { normalizeEvent } from '../security/normalize.js';
import { createActorIndex } from '../security/entities.js';
import { createLoginTracker } from '../security/logins.js';
import { ANALYST_INSTRUCTIONS, CONTEXT_PREFIX, CONTEXT_SUFFIX, CONTEXT_ACK } from '../ai/prompt-analise.js';
import { sugerirPerguntas } from '../ai/sugestoes.js';

const ROOT = join(tmpdir(), 'sentinela');
const registry = new Map();

export function create({ name, origin = 'upload' } = {}) {
  const id = `an_${randomBytes(6).toString('hex')}`;
  const a = {
    id,
    name: name || id,
    origin,
    status: 'receiving', // receiving | processing | ready | error
    created_at: new Date().toISOString(),
    touched_at: Date.now(),
    dir: join(ROOT, id),
    files: [], // { name, path, bytes, owned }  owned=false → arquivo de terceiros, nao apagar
    progress: { files_total: 0, files_done: 0, lines: 0, bytes: 0, bytes_done: 0, started_at: null, elapsed_ms: null },
    result: null,
    context: null,
    prompt: null,
    report: null,
    error: null,
    // BYOK: vive so aqui, nunca volta numa resposta
    apiKey: null,
    providerConfig: null,
  };
  registry.set(id, a);
  return a;
}

export function get(id) {
  const a = registry.get(id);
  if (!a) throw new Error(`Análise ${id} não encontrada (pode ter expirado)`);
  a.touched_at = Date.now();
  return a;
}

export const list = () => [...registry.values()].map(describe);
export const count = () => registry.size;

/** Visao publica: sem chave, sem eventos, sem caminho de disco. */
export function describe(a) {
  return {
    id: a.id,
    name: a.name,
    origin: a.origin,
    status: a.status,
    created_at: a.created_at,
    updated_at: a.updated_at ?? null,
    watch: describeWatch(a.watch),
    budget_tokens: a.budget_tokens ?? null,
    files: a.files.map((f) => ({ name: f.name, bytes: f.bytes, zip: isZip(f.name) || undefined })),
    archives: Object.values(a.archives ?? {}).map((r) => ({ from: r.from, entries: r.files.length, bytes: r.files.reduce((s, f) => s + f.bytes, 0), error: r.error })),
    parsed_files: a.parse_files?.length ?? null,
    progress: a.progress,
    error: a.error,
    hasApiKey: Boolean(a.apiKey),
    provider: a.providerConfig,
    assessment: a.context?.assessment ?? null,
    funnel: a.context?.funnel ?? null,
    window: a.context?.window ?? null,
    budget: a.context?.budget ?? null,
    tokens_estimate: a.prompt?.tokens_estimate ?? null,
    hasReport: Boolean(a.report),
  };
}

/** Upload: recebe um arquivo em streaming direto pro disco temporario. */
export async function addFile(a, { filename, stream, maxBytes = Infinity }) {
  await mkdir(a.dir, { recursive: true });
  const name = uniqueName(a, basename(filename).replace(/[^\w .\-()[\]]/g, '_').slice(0, 120) || 'arquivo.log');
  const path = join(a.dir, name);
  let bytes = 0;
  stream.on('data', (c) => {
    bytes += c.length;
    a.progress.bytes += c.length;
    if (a.progress.bytes > maxBytes) stream.destroy(new Error(`upload acima do limite de ${Math.round(maxBytes / 1024 ** 2)} MB`));
  });
  await pipeline(stream, createWriteStream(path));
  a.files.push({ name, path, bytes, owned: true });
  a.progress.files_total = a.files.length;
  return { name, bytes };
}

/** Arquivo que ja esta no disco do servidor (cenario de demonstracao, pasta monitorada). */
export async function addServerFile(a, path, { owned = false } = {}) {
  const st = await stat(path);
  if (!st.isFile()) throw new Error(`${basename(path)} não é um arquivo`);
  a.files.push({ name: uniqueName(a, basename(path)), path, bytes: st.size, owned });
  a.progress.bytes += st.size;
  a.progress.files_total = a.files.length;
}

function uniqueName(a, name) {
  const taken = new Set(a.files.map((f) => f.name));
  let n = name;
  let i = 2;
  while (taken.has(n)) n = name.replace(/(\.[^.]+)?$/, (ext) => `-${i++}${ext}`);
  return n;
}

// Pasta local do servidor: so com allowlist explicita. Sem SENTINELA_LOCAL_ROOTS
// o recurso fica DESLIGADO — um servidor publicado nao pode virar leitor de
// qualquer diretorio para quem acessa a API.
const LOCAL_ROOTS = (process.env.SENTINELA_LOCAL_ROOTS ?? '')
  .split(/[;:](?![\\/])/)
  .map((s) => s.trim())
  .filter(Boolean)
  .map((s) => resolve(s));

export const localFoldersEnabled = () => LOCAL_ROOTS.length > 0;

function assertAllowedDir(abs) {
  if (!LOCAL_ROOTS.length) throw new Error('Análise de pasta do servidor desativada (defina SENTINELA_LOCAL_ROOTS para habilitar)');
  const okRoot = LOCAL_ROOTS.some((root) => abs === root || abs.startsWith(root.endsWith('/') || root.endsWith('\\') ? root : root + (root.includes('\\') ? '\\' : '/')));
  if (!okRoot) throw new Error(`Pasta fora das raízes permitidas (${LOCAL_ROOTS.join(', ')})`);
}

export async function addLocalDir(a, dir, { pattern = /\.(txt|log|csv|zip)$/i, exclude = [], limit = 0 } = {}) {
  const abs = resolve(dir);
  assertAllowedDir(abs);
  let names = (await readdir(abs)).filter((f) => pattern.test(f)).sort();
  const excluded = (f) => exclude.some((rx) => new RegExp(rx, 'i').test(f));
  if (limit > 0) names = names.slice(0, limit);
  for (const name of names) {
    if (excluded(name)) continue;
    const path = join(abs, name);
    const st = await stat(path);
    if (!st.isFile()) continue;
    a.files.push({ name, path, bytes: st.size, owned: false });
    a.progress.bytes += st.size;
  }
  a.progress.files_total = a.files.length;
  a.source_dir = abs;
  a.source_opts = { pattern, exclude, limit };
  return a.files.length;
}

async function snapshotDir(dir, { pattern = /\.(txt|log|csv|zip)$/i, exclude = [] } = {}) {
  const excluded = (f) => exclude.some((rx) => new RegExp(rx, 'i').test(f));
  const snap = new Map();
  for (const name of (await readdir(dir)).filter((f) => pattern.test(f) && !excluded(f))) {
    const st = await stat(join(dir, name)).catch(() => null);
    if (st?.isFile()) snap.set(name, st.size);
  }
  return snap;
}

const signatureOf = (files) => files.map((f) => `${f.name}:${f.bytes}`).sort().join('|');

// ──────────────────────────────── zips ───────────────────────────────────────
// Um zip e um CONTAINER: nao e parseado, e expandido em arquivos parseaveis.
// Limites contra zip-bomba: total extraido, numero de entradas e profundidade.
// Nome da entrada vira basename (sem caminho): "../../etc/x" nao escapa da pasta.
const PARSEABLE = /\.(txt|log|csv|\d+)$/i;
const isZip = (name) => /\.zip$/i.test(name);
const MAX_EXTRACT_BYTES = Number(process.env.SENTINELA_MAX_EXTRACT_MB ?? 2048) * 1024 ** 2;
const MAX_ENTRIES = 2000;
const safeName = (s) => String(s).replace(/[^\w.-]+/g, '_').slice(0, 60);

async function expandArchives(a) {
  a.archives ??= {};
  const out = [];
  const queue = a.files.filter((f) => isZip(f.name)).map((f) => ({ ...f, depth: 0 }));
  const expanded = [];
  let extractedBytes = 0;
  let entriesSeen = 0;

  while (queue.length) {
    const z = queue.shift();
    const prev = a.archives[z.path];
    if (prev && prev.size === z.bytes && !prev.error) {
      expanded.push(...prev.files);
      continue;
    }
    const dest = join(a.dir, 'extraido', `${safeName(basename(z.name).replace(/\.zip$/i, '')).slice(0, 40)}-${createHash('sha256').update(z.path).digest('hex').slice(0, 8)}`);
    await rm(dest, { recursive: true, force: true });
    await mkdir(dest, { recursive: true });
    const rec = { from: z.name, size: z.bytes, files: [], error: null };
    try {
      const zip = new StreamZip.async({ file: z.path });
      const entries = Object.values(await zip.entries());
      const taken = new Set();
      for (const e of entries) {
        if (e.isDirectory) continue;
        if (++entriesSeen > MAX_ENTRIES) throw new Error(`mais de ${MAX_ENTRIES} arquivos dentro dos zips`);
        const isInner = isZip(e.name) && z.depth < 1;
        if (!PARSEABLE.test(e.name) && !isInner) continue;
        extractedBytes += e.size;
        if (extractedBytes > MAX_EXTRACT_BYTES) throw new Error(`conteúdo descompactado acima de ${Math.round(MAX_EXTRACT_BYTES / 1024 ** 2)} MB`);
        let name = basename(e.name);
        for (let i = 2; taken.has(name); i++) name = `${i}-${basename(e.name)}`;
        taken.add(name);
        const path = join(dest, name);
        await zip.extract(e.name, path);
        if (isInner) queue.push({ name, path, bytes: e.size, owned: true, depth: z.depth + 1 });
        else rec.files.push({ name, path, bytes: e.size, owned: true, from: z.name });
      }
      await zip.close();
      if (!rec.files.length && !entries.some((e) => isZip(e.name))) rec.error = 'nenhum .log/.txt/.csv dentro do zip';
    } catch (err) {
      rec.error = `zip inválido ou recusado: ${err.message}`;
    }
    a.archives[z.path] = rec;
    expanded.push(...rec.files);
  }

  for (const f of a.files) if (!isZip(f.name)) out.push(f);
  out.push(...expanded);
  return out;
}

// ─────────────────────────────── pipeline ────────────────────────────────────

/**
 * Junta N fluxos (cada um em ordem cronologica) num so, pelo horario — um
 * k-way merge com heap. auth.log e access.log viram UMA linha do tempo, com as
 * linhas intercaladas como aconteceram, sem carregar nenhum arquivo inteiro.
 */
async function* mergeByTime(iterators) {
  const heap = [];
  const less = (x, y) => x.ev.ts_ms < y.ev.ts_ms || (x.ev.ts_ms === y.ev.ts_ms && (x.i < y.i || (x.i === y.i && x.ev.raw_ref.line_no < y.ev.raw_ref.line_no)));
  const push = (item) => {
    heap.push(item);
    let k = heap.length - 1;
    while (k > 0) {
      const p = (k - 1) >> 1;
      if (!less(heap[k], heap[p])) break;
      [heap[k], heap[p]] = [heap[p], heap[k]];
      k = p;
    }
  };
  const pop = () => {
    const top = heap[0];
    const last = heap.pop();
    if (heap.length) {
      heap[0] = last;
      let k = 0;
      for (;;) {
        const l = 2 * k + 1;
        const r = l + 1;
        let m = k;
        if (l < heap.length && less(heap[l], heap[m])) m = l;
        if (r < heap.length && less(heap[r], heap[m])) m = r;
        if (m === k) break;
        [heap[k], heap[m]] = [heap[m], heap[k]];
        k = m;
      }
    }
    return top;
  };
  for (let i = 0; i < iterators.length; i++) {
    const r = await iterators[i].next();
    if (!r.done) push({ ev: r.value, i });
  }
  while (heap.length) {
    const top = pop();
    yield top.ev;
    const r = await iterators[top.i].next();
    if (!r.done) push({ ev: r.value, i: top.i });
  }
}

const sourceKind = (k, format) => {
  if (format === 'csv') return 'csv';
  if (!k) return 'texto';
  const total = k.syslog + k.web + k.outro || 1;
  if (k.web / total > 0.5) return 'access log';
  if (k.syslog / total > 0.5) return 'syslog';
  return 'texto';
};

/** Re-renderiza contexto e prompt a partir do resultado (ex.: provedor com orcamento menor). */
export function rebuildContext(a, { budgetTokens, environment = {} } = {}) {
  if (!a.result) return a;
  if (budgetTokens) a.budget_tokens = budgetTokens;
  const targetTokens = a.budget_tokens ?? 12_000;
  a.context = buildIncidentContext(a.result, { budgetTokens: targetTokens, environment: { ...(a.environment ?? {}), ...environment } });
  const { stable, volatile, tokens_estimate } = renderContextForPrompt(a.context);
  a.prompt = { system: ANALYST_INSTRUCTIONS, stable, volatile, prefix: CONTEXT_PREFIX, suffix: CONTEXT_SUFFIX, ack: CONTEXT_ACK, tokens_estimate };
  // a auditoria valida [fonte:x] contra os blocos que ESTE prompt tem
  a.context.known_sources = fontesDoPrompt(a.prompt);
  return a;
}

/**
 * Roda o pipeline inteiro. Assincrono: o chamador acompanha `progress`.
 * `silent` = re-analise de fundo (pasta monitorada): a analise continua `ready`
 * enquanto roda; o resultado e trocado de uma vez no fim.
 */
export async function run(a, { environment = {}, budgetTokens, silent = false } = {}) {
  const prog = { files_total: a.files.length, files_done: 0, lines: 0, bytes: a.files.reduce((s, f) => s + f.bytes, 0), bytes_done: 0, events: 0, started_at: Date.now(), elapsed_ms: null, stage: 'lendo' };
  if (!silent) {
    a.status = 'processing';
    a.progress = prog;
  }
  try {
    const parseFiles = await expandArchives(a);
    a.parse_files = parseFiles;
    prog.files_total = parseFiles.length;
    prog.bytes = parseFiles.reduce((s, f) => s + f.bytes, 0);

    const opened = [];
    for (const f of parseFiles) opened.push(await openSource(f.path));

    const index = createSignatureIndex();
    const actors = createActorIndex();
    const logins = createLoginTracker();
    const bursts = createBurstSessionizer();
    const totals = { lines: 0, records: 0, orphans: 0, bytes: prog.bytes, by_family: {}, by_stage: {}, by_type: {}, web_requests: 0, injections: 0, with_tz: 0, synthetic_timestamps: 0 };
    const notable = [];
    const injections = [];
    const kinds = new Map(); // arquivo → { syslog, web, outro }: rotulo da fonte na tela
    let first = Infinity;
    let last = -Infinity;
    let n = 0;
    const refresh = () => {
      prog.lines = opened.reduce((s, o) => s + o.stats.lines, 0);
      prog.bytes_done = opened.reduce((s, o) => s + o.stats.bytes_read, 0);
      prog.events = n;
    };

    const stream = opened.length === 1 ? opened[0].events : mergeByTime(opened.map((o) => o.events));
    for await (const ev of stream) {
      normalizeEvent(ev);
      n += 1;
      let k = kinds.get(ev.raw_ref.file);
      if (!k) kinds.set(ev.raw_ref.file, (k = { syslog: 0, web: 0, outro: 0 }));
      k[ev.kind] = (k[ev.kind] ?? 0) + 1;
      if (ev.ts_ms < first) first = ev.ts_ms;
      if (ev.ts_ms > last) last = ev.ts_ms;
      if (ev.family) totals.by_family[ev.family] = (totals.by_family[ev.family] ?? 0) + 1;
      if (ev.stage) totals.by_stage[ev.stage] = (totals.by_stage[ev.stage] ?? 0) + 1;
      if (ev.event_type) totals.by_type[ev.event_type] = (totals.by_type[ev.event_type] ?? 0) + 1;
      if (ev.kind === 'web') totals.web_requests += 1;
      if (ev.injection) {
        totals.injections += 1;
        if (injections.length < 50) injections.push(ev);
      }
      index.feed(ev);
      actors.feed(ev);
      logins.feed(ev);
      if (!ev.family || ev.family === 'operacional') bursts.feed(ev);
      if (ev.level === 'err' && ev.family && ev.family !== 'operacional' && notable.length < 300) notable.push(ev);
      if ((n & 2047) === 0) refresh();
    }
    refresh();
    prog.stage = 'correlacionando';

    const sources = [];
    for (const o of opened) {
      const s = o.stats;
      totals.lines += s.lines;
      totals.records += s.records;
      totals.orphans += s.orphans;
      totals.with_tz += s.with_tz ?? 0;
      totals.synthetic_timestamps += s.synthetic_timestamps ?? 0;
      sources.push({ file: s.file, format: sourceKind(kinds.get(s.file), s.format), lines: s.lines, records: s.records, orphans: s.orphans, synthetic_timestamps: s.synthetic_timestamps ?? 0 });
      prog.files_done += 1;
    }
    for (const rec of Object.values(a.archives ?? {})) {
      if (rec.error) sources.push({ file: rec.from, format: 'zip', lines: 0, records: 0, orphans: 0, error: rec.error });
    }

    const iso = (ms) => (Number.isFinite(ms) ? new Date(Math.floor(ms)).toISOString() : null);
    a.result = {
      totals,
      sources,
      window: { from: iso(first), to: iso(last) },
      groups: index.groups(),
      actors: actors.result(),
      logins: logins.end(),
      bursts: bursts.end(),
      notable,
      injections,
    };
    a.environment = { ...environment };
    rebuildContext(a, { budgetTokens });
    a.status = 'ready';
    a.updated_at = new Date().toISOString();
    if (silent) a.report = null; // relatorio antigo descreve um lote que nao existe mais
  } catch (err) {
    a.status = 'error';
    a.error = err.message;
  } finally {
    prog.elapsed_ms = Date.now() - prog.started_at;
    prog.stage = a.status === 'ready' ? 'pronto' : a.status;
    a.progress = prog;
  }
  return a;
}

// ───────────────────────── pasta monitorada (ao vivo) ────────────────────────
// Sem incremental por offset, de proposito: os indices sao streams com estado,
// e re-alimentar um arquivo que cresceu quebraria as sessoes. Mudou algo na
// pasta → re-analisa tudo em silencio e troca o resultado de uma vez.
const watchers = new Map();

export async function startWatch(a, { intervalMs = 5000 } = {}) {
  if (!a.source_dir) throw new Error('Monitoramento só vale para análise de pasta');
  stopWatch(a.id);
  const w = {
    interval_ms: Math.max(2000, Number(intervalMs) || 5000),
    started_at: new Date().toISOString(),
    last_scan: null,
    last_change: a.updated_at ?? a.created_at,
    runs: 0,
    running: false,
    error: null,
    signature: signatureOf(a.files),
    timer: null,
  };
  const tick = async () => {
    if (w.running) return;
    w.running = true;
    try {
      const snap = await snapshotDir(a.source_dir, a.source_opts);
      w.last_scan = new Date().toISOString();
      const files = [...snap].map(([name, bytes]) => ({ name, path: join(a.source_dir, name), bytes, owned: false }));
      const sig = signatureOf(files);
      if (sig !== w.signature) {
        w.signature = sig;
        a.files = files;
        await run(a, { silent: true });
        w.last_change = new Date().toISOString();
        w.runs += 1;
        w.error = null;
      }
    } catch (err) {
      w.error = err.message;
    } finally {
      w.running = false;
    }
  };
  w.timer = setInterval(tick, w.interval_ms);
  watchers.set(a.id, w);
  a.watch = w;
  return describeWatch(w);
}

export function stopWatch(id) {
  const w = watchers.get(id);
  if (w) {
    clearInterval(w.timer);
    watchers.delete(id);
  }
  const a = registry.get(id);
  if (a) a.watch = null;
  return Boolean(w);
}

const describeWatch = (w) =>
  w ? { interval_ms: w.interval_ms, started_at: w.started_at, last_scan: w.last_scan, last_change: w.last_change, runs: w.runs, running: w.running, error: w.error } : null;

// ───────────────────────────────── consulta ──────────────────────────────────

function requireReady(a) {
  if (a.status !== 'ready') throw new Error(`Análise ainda não está pronta (status: ${a.status})`);
}

/** Tudo que a tela precisa para o caso, num so pedido. Sem eventos crus em massa. */
export function overview(a) {
  requireReady(a);
  const c = a.context;
  return {
    id: a.id,
    name: a.name,
    assessment: c.assessment,
    funnel: c.funnel,
    window: c.window,
    sources: c.sources,
    alerts: c.alerts,
    cases: c.cases,
    actors: c.actors,
    background: c.background,
    accounts: c.accounts,
    logins: c.logins,
    timeline: c.timeline,
    injections: c.injections,
    bursts: c.bursts,
    groups: c.groups.slice(0, 25),
    events: c.events,
    gaps: c.gaps,
    budget: c.budget,
    suggestions: sugerirPerguntas(c),
  };
}

/**
 * Evidencia clicavel: rele a linha crua do arquivo, com vizinhanca.
 * Aceita event_id (resolve pelo mapa do contexto) ou arquivo + linha.
 */
export async function rawLines(a, { event_id = null, file = null, line_no = null, around = 6 }) {
  if (event_id) {
    const ref = a.context?.evidence?.[event_id];
    if (!ref) throw new Error(`Evidência ${event_id} não existe neste contexto`);
    file = ref.file;
    line_no = ref.line_no;
  }
  const f = (a.parse_files ?? []).find((x) => x.name === file) ?? a.files.find((x) => x.name === file);
  if (!f) throw new Error(`Arquivo ${file} não pertence a esta análise`);
  const target = Number(line_no);
  if (!Number.isInteger(target) || target < 1) throw new Error('linha inválida');
  const span = Math.min(30, Math.max(0, Number(around) || 6));
  const from = Math.max(1, target - span);
  const to = target + span;

  const input = createReadStream(f.path);
  const rl = createInterface({ input, crlfDelay: Infinity });
  const lines = [];
  let k = 0;
  for await (const line of rl) {
    k += 1;
    if (k >= from) lines.push({ line_no: k, text: line.length > 2000 ? `${line.slice(0, 2000)}…` : line, hit: k === target });
    if (k >= to) break;
  }
  rl.close();
  input.destroy();
  return { event_id, file, line_no: target, lines };
}

export async function remove(id) {
  const a = registry.get(id);
  if (!a) return false;
  stopWatch(id);
  registry.delete(id);
  a.apiKey = null;
  // a.dir e sempre nosso (tmp/sentinela/<id>): uploads e zips extraidos vivem la
  await rm(a.dir, { recursive: true, force: true }).catch(() => {});
  return true;
}

/** Expira analises paradas: memoria e disco nao crescem sem limite num servidor publico. */
export function startJanitor({ ttlMs = 60 * 60_000, everyMs = 5 * 60_000 } = {}) {
  const t = setInterval(() => {
    const now = Date.now();
    for (const a of registry.values()) {
      if (a.status !== 'processing' && now - a.touched_at > ttlMs) remove(a.id);
    }
  }, everyMs);
  t.unref();
  return t;
}
