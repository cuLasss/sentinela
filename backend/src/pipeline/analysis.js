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
import { normalizeEvent, isSensitivePath, STAGES } from '../security/normalize.js';
import { createActorIndex } from '../security/entities.js';
import { createLoginTracker } from '../security/logins.js';
import { createGuard, loadRules, ruleMeta } from '../security/guard.js';

// regras carregadas uma vez; regra quebrada derruba a analise com a mensagem do
// arquivo (melhor que detectar menos em silencio)
let RULES = null;
export const guardRules = () => (RULES ??= loadRules());
export const listRules = () => guardRules().map(ruleMeta);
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
 * Junta N fluxos de LOTES (cada fluxo em ordem cronologica) num fluxo so,
 * pelo horario — k-way merge com heap sobre as fontes. auth.log e access.log
 * viram UMA linha do tempo, intercalada como aconteceu, sem carregar arquivo
 * inteiro na memoria e com uma espera por lote, nao por linha.
 */
async function* mergeBatches(sources, size = 4096) {
  const cur = sources.map(() => ({ batch: [], i: 0, done: false }));
  const fill = async (k) => {
    const c = cur[k];
    while (!c.done && c.i >= c.batch.length) {
      const r = await sources[k].next();
      if (r.done) c.done = true;
      else {
        c.batch = r.value;
        c.i = 0;
      }
    }
    return !c.done;
  };
  const head = (k) => cur[k].batch[cur[k].i];
  const less = (x, y) => {
    const a = head(x);
    const b = head(y);
    return a.ts_ms < b.ts_ms || (a.ts_ms === b.ts_ms && (x < y || (x === y && a.raw_ref.line_no < b.raw_ref.line_no)));
  };
  const heap = [];
  const up = (j) => {
    while (j > 0) {
      const q = (j - 1) >> 1;
      if (!less(heap[j], heap[q])) break;
      [heap[j], heap[q]] = [heap[q], heap[j]];
      j = q;
    }
  };
  const down = (j) => {
    for (;;) {
      const l = 2 * j + 1;
      const r = l + 1;
      let m = j;
      if (l < heap.length && less(heap[l], heap[m])) m = l;
      if (r < heap.length && less(heap[r], heap[m])) m = r;
      if (m === j) return;
      [heap[j], heap[m]] = [heap[m], heap[j]];
      j = m;
    }
  };
  for (let k = 0; k < sources.length; k++) if (await fill(k)) heap.push(k), up(heap.length - 1);
  let out = [];
  while (heap.length) {
    const k = heap[0];
    out.push(head(k));
    cur[k].i += 1;
    if (cur[k].i >= cur[k].batch.length && !(await fill(k))) {
      const last = heap.pop();
      if (heap.length) {
        heap[0] = last;
        down(0);
      }
    } else down(0);
    if (out.length >= size) {
      yield out;
      out = [];
    }
  }
  if (out.length) yield out;
}

const NOT_SECURITY = new Set(['web', 'sistema', 'operacional', 'ruido']);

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
    const guard = createGuard(guardRules());
    const totals = { lines: 0, records: 0, orphans: 0, bytes: prog.bytes, by_family: {}, by_stage: {}, by_type: {}, web_requests: 0, web_status: { '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0 }, injections: 0, with_tz: 0, synthetic_timestamps: 0 };
    const notable = [];
    const injections = [];
    // "pagina padrao": tamanho de resposta 200 dado a caminhos que nao existem
    // (/.env, /wp-login.php...). Tres caminhos assim com o MESMO tamanho = o site
    // devolve a mesma pagina para tudo (SPA), e 200 deixa de provar execucao
    const fallbackSizes = new Map(); // bytes → caminhos distintos
    const kinds = new Map(); // arquivo → { syslog, web, outro }: rotulo da fonte na tela
    let first = Infinity;
    let last = -Infinity;
    let n = 0;
    let security = 0;
    const refresh = () => {
      prog.lines = opened.reduce((s, o) => s + o.stats.lines, 0);
      prog.bytes_done = opened.reduce((s, o) => s + o.stats.bytes_read, 0);
      prog.events = n;
      // contadores ao vivo: a tela mostra o funil enchendo enquanto le
      prog.security_events = security;
      prog.alerts = guard.count();
    };

    const stream = opened.length === 1 ? opened[0].batches : mergeBatches(opened.map((o) => o.batches));
    for await (const batch of stream) for (const ev of batch) {
      normalizeEvent(ev);
      n += 1;
      let k = kinds.get(ev.raw_ref.file);
      if (!k) kinds.set(ev.raw_ref.file, (k = { syslog: 0, web: 0, outro: 0 }));
      k[ev.kind] = (k[ev.kind] ?? 0) + 1;
      if (ev.ts_ms < first) first = ev.ts_ms;
      if (ev.ts_ms > last) last = ev.ts_ms;
      if (ev.family) {
        totals.by_family[ev.family] = (totals.by_family[ev.family] ?? 0) + 1;
        if (!NOT_SECURITY.has(ev.family)) security += 1;
      }
      if (ev.stage) totals.by_stage[ev.stage] = (totals.by_stage[ev.stage] ?? 0) + 1;
      if (ev.event_type) totals.by_type[ev.event_type] = (totals.by_type[ev.event_type] ?? 0) + 1;
      if (ev.kind === 'web') {
        totals.web_requests += 1;
        const h = ev.http;
        if (h.status >= 200 && h.status < 300 && h.bytes >= 200 && ev.event_type !== 'web.request' && ev.event_type !== 'web.crawler' && isSensitivePath(h.path)) {
          let paths = fallbackSizes.get(h.bytes);
          if (!paths && fallbackSizes.size < 2_000) fallbackSizes.set(h.bytes, (paths = new Set()));
          if (paths && paths.size < 10) paths.add(h.path.split('?')[0]);
        }
      }
      if (ev.injection) {
        totals.injections += 1;
        if (injections.length < 50) injections.push(ev);
      }
      // trafego web comum nao vira assinatura: e volume, nao sinal (a contagem
      // por status fica em totals); o indice guarda o que interessa a seguranca
      if (ev.event_type === 'web.request' || ev.event_type === 'web.crawler') totals.web_status[ev.http.status >= 500 ? '5xx' : ev.http.status >= 400 ? '4xx' : ev.http.status >= 300 ? '3xx' : '2xx'] += 1;
      else index.feed(ev);
      actors.feed(ev);
      logins.feed(ev);
      // a Guarda roda DEPOIS dos logins: o evento ja sabe a que sessao pertence
      guard.feed(ev);
      if (!ev.family || ev.family === 'operacional') bursts.feed(ev);
      if (ev.level === 'err' && ev.family && ev.family !== 'operacional' && notable.length < 300) notable.push(ev);
      if ((n & 2047) === 0) refresh();
    }
    refresh();
    // arquivo vazio ou sem nada parecido com log: mensagem clara, nao painel vazio
    if (n === 0) throw new Error('Nenhuma linha de log foi reconhecida nos arquivos enviados');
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
    // a Guarda fecha primeiro: IP com ACESSO provado num caso e invasor, mesmo
    // sem nenhuma falha de senha (ex.: quem entra pela porta dos fundos criada
    // antes). So estar no caso nao basta: robo que tentou e falhou nao "invadiu"
    const catchAll = new Set([...fallbackSizes].filter(([, paths]) => paths.size >= 3).map(([bytes]) => bytes));
    const g = guard.end({ catchAll });
    const caseIps = new Set(g.cases.flatMap((c) => c.entities.access_ips ?? []));
    const loginsRes = logins.end();
    // as fases do caso incluem o que foi feito DENTRO das sessoes do invasor,
    // nao so o que disparou regra (um "id" de reconhecimento e descoberta)
    for (const c of g.cases) {
      const extra = loginsRes.sessions.filter((s) => c.entities.logins.includes(s.id)).flatMap((s) => s.stages);
      c.stages = STAGES.filter((st) => c.stages.includes(st) || extra.includes(st));
    }
    a.result = {
      totals,
      sources,
      window: { from: iso(first), to: iso(last) },
      groups: index.groups(),
      actors: actors.result({ invaders: caseIps, catchAll }),
      logins: loginsRes,
      bursts: bursts.end(),
      alerts: g.alerts,
      cases: g.cases,
      alerts_by_rule: g.by_rule,
      alerts_dropped: g.dropped,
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
    alerts_by_rule: c.alerts_by_rule,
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
