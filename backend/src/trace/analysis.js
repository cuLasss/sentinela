/**
 * ANALISE — o objeto que atravessa as quatro etapas (SDD §3).
 *
 * Uma analise nasce recebendo arquivos (porta A: upload; porta B: pasta local
 * ou coleta remota), roda o pipeline (parse → sessoes → assinaturas → contexto)
 * e fica pronta pra conversar. Tudo vive em memoria: sem persistencia, por
 * decisao (SDD §12.3). Fechar o processo perde a analise.
 *
 * O que fica retido por analise: sessoes (com eventos so nas que falharam),
 * grupos de assinatura, o contexto e o prompt renderizado. Os arquivos ficam em
 * disco temporario para a evidencia clicavel reler a linha crua sob demanda.
 */

import { mkdir, rm, readdir, stat, writeFile, readFile } from 'node:fs/promises';
import { createWriteStream, createReadStream } from 'node:fs';
import StreamZip from 'node-stream-zip';
import { createInterface } from 'node:readline';
import { join, basename, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { tmpdir } from 'node:os';
import { randomBytes, createHash } from 'node:crypto';
import { pipeline } from 'node:stream/promises';

import { sortTraceFiles } from './parse.js';
import { parseAnyFile, detectFormat } from './generic.js';
import { createSessionizer, createBurstSessionizer, createSignatureIndex } from './sessionize.js';
import { createTopology } from './topology.js';
import { createProducao } from './producao.js';
import { buildIncidentContext, renderContextForPrompt, fontesDoPrompt } from './context.js';
import * as cache from './cache.js';
import { ANALYST_INSTRUCTIONS, CONTEXT_PREFIX, CONTEXT_SUFFIX, CONTEXT_ACK } from '../ai/prompt-trace.js';
import * as memory from '../memory/cases.js';
import { auditReport } from '../ai/report-quality.js';

const ROOT = join(tmpdir(), 'sentinela');
const DATA = process.env.SENTINELA_DATA ?? fileURLToPath(new URL('../../data/', import.meta.url));
const registry = new Map();

/**
 * Resumo do PMS_ISR_TDS_GSE_Assembly_MainLine_Release_v1.4 — o "protocolo de
 * incidente" que o briefing cita. Curto de proposito: ~300 tokens que mudam a
 * qualidade da conclusao (spec vs defeito) sem pesar no orcamento.
 */
const TDS_SUMMARY = [
  'Estacao "Linha de Montagem" (GSE Assembly, planta industrial (anonimizada)). Dispositivos: PLC Siemens S7-300 (DB23, OPC) e RFID Siemens RF182C + antena RF340A (tag MOBY/MDS que viaja no pallet).',
  'Ciclo especificado (TDS v1.4 §2.13): Automatic → Presence Pallet → Presence Part → PLC Fault=0 → CycleInProgress=1 → tag MOBY presente? (nao: BlockingAlarm=1, codigo 12 TagNotPresent, repete o laco) → Pallet Status = Empty? (sim: evacuacao) → le Serial Number → Master Template (ausente: codigo 4) → Part Template (ausente: codigo 3) → posicao da peca (codigo 1) → Pallet Status 00 OK / 02 Scrap → atualiza banco (falha: codigo 17) → limpa a tag MOBY se configurado e zera o Data-Bolt (escrita longa, ~31 KB) → Enable to Release → PLC libera (Pallet Released).',
  'Blocking Alarm (§2.12): erro de conexao com os dispositivos; Part Template nao encontrado. ISR Fault (§2.7): erro de banco ou estrutural que para o ciclo; PLC reseta com PLC Fault Reset.',
  'Handshake de liberacao (§2.14): o PLC seta Pallet Released (W3.B6) e zera Presence Pallet (W3.B3) — o TDS afirma que os dois sao MUTUAMENTE EXCLUSIVOS. O ISR so deveria reabrir ciclo apos a borda de descida de Presence Pallet.',
  'Regra de leitura: retry via HandleFault apos falha de dispositivo e o comportamento ESPECIFICADO do ISR. Mas ANTES de concluir "defeito no dispositivo", verifique <handshake_de_liberacao>: se as falhas se concentram em ciclos abertos durante a violacao dos sinais mutuamente exclusivos, o erro do dispositivo e sintoma e a causa e a corrida no handshake.',
].join(' ');

export function create({ name } = {}) {
  const id = `an_${randomBytes(5).toString('hex')}`;
  const a = {
    id,
    name: name || id,
    status: 'receiving', // receiving | processing | ready | error
    created_at: new Date().toISOString(),
    dir: join(ROOT, id),
    files: [], // { name, path, bytes, owned }  owned=false → arquivo local, nao apagar
    progress: { files_total: 0, files_done: 0, lines: 0, bytes: 0, started_at: null, elapsed_ms: null },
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
  if (!a) throw new Error(`Analise ${id} nao encontrada`);
  return a;
}

export function list() {
  return [...registry.values()].map(describe);
}

/** Visao publica: sem chave, sem eventos, sem caminho de disco. */
export function describe(a) {
  return {
    id: a.id,
    name: a.name,
    status: a.status,
    format: a.format ?? null,
    created_at: a.created_at,
    updated_at: a.updated_at ?? null,
    source_dir: a.source_dir ?? null,
    watch: describeWatch(a.watch),
    budget_tokens: a.budget_tokens ?? null,
    from_cache: a.from_cache ?? false,
    cache_key: a.cache_key ?? null,
    files: a.files.map((f) => ({ name: f.name, bytes: f.bytes, zip: isZip(f.name) || undefined })),
    archives: Object.values(a.archives ?? {}).map((r) => ({ from: r.from, entries: r.files.length, bytes: r.files.reduce((s, f) => s + f.bytes, 0), error: r.error })),
    parsed_files: a.parse_files?.length ?? null,
    progress: a.progress,
    error: a.error,
    hasApiKey: Boolean(a.apiKey),
    provider: a.providerConfig,
    funnel: a.context?.funnel ?? null,
    window: a.context?.window ?? null,
    failure_modes: a.context?.failure_modes ?? null,
    budget: a.context?.budget ?? null,
    tokens_estimate: a.prompt?.tokens_estimate ?? null,
    precedents: a.precedents?.length ?? 0,
    memory: a.memory
      ? { enabled: Boolean(a.memory.enabled), reason: a.memory.reason ?? null, cases: a.memory.cases ?? 0, validated: a.memory.validated ?? 0 }
      : null,
    hasReport: Boolean(a.report),
  };
}

/** Porta A: recebe um arquivo em streaming direto pro disco temporario. */
export async function addFile(a, { filename, stream }) {
  await mkdir(a.dir, { recursive: true });
  const name = basename(filename).replace(/[^\w .\-()[\]]/g, '_');
  const path = join(a.dir, name);
  let bytes = 0;
  stream.on('data', (c) => {
    bytes += c.length;
    a.progress.bytes += c.length;
  });
  await pipeline(stream, createWriteStream(path));
  a.files.push({ name, path, bytes, owned: true });
  a.progress.files_total = a.files.length;
  return { name, bytes };
}

/**
 * Porta B (local): aponta pra uma pasta que ja esta no disco do servidor — e
 * como a coleta ao vivo e o gerador de log alimentam a analise sem copiar nada.
 */
// No servidor publicado o backend roda como root: sem allowlist, quem tem o basic
// auth le qualquer pasta. SENTINELA_LOCAL_ROOTS="/var/log/gerador;/srv/traces"
// restringe; vazio = liberado (modo lab/hackathon, documentado no .env.example).
const LOCAL_ROOTS = (process.env.SENTINELA_LOCAL_ROOTS ?? '')
  .split(/[;:]/)
  .map((s) => s.trim())
  .filter(Boolean)
  .map((s) => resolve(s));

function assertAllowedDir(abs) {
  if (!LOCAL_ROOTS.length) return;
  const okRoot = LOCAL_ROOTS.some((root) => abs === root || abs.startsWith(root.endsWith('/') || root.endsWith('\\') ? root : root + (root.includes('\\') ? '\\' : '/')));
  if (!okRoot) throw new Error(`Pasta fora das raizes permitidas (${LOCAL_ROOTS.join(', ')})`);
}

export async function addLocalDir(a, dir, { pattern = /\.(txt|log|csv|zip)$/i, exclude = [], limit = 0 } = {}) {
  const abs = resolve(dir);
  assertAllowedDir(abs);
  let names = (await readdir(abs)).filter((f) => pattern.test(f));
  const excluded = (f) => exclude.some((rx) => new RegExp(rx, 'i').test(f));
  // limit: so para teste rapido — pega os N primeiros em ordem cronologica
  if (limit > 0) names = sortTraceFiles(names).slice(0, limit);
  for (const name of names) {
    if (excluded(name)) continue;
    const path = join(abs, name);
    const st = await stat(path);
    if (!st.isFile()) continue;
    a.files.push({ name, path, bytes: st.size, owned: false });
    a.progress.bytes += st.size;
  }
  a.progress.files_total = a.files.length;
  // guarda a origem: e o que permite monitorar a pasta depois (porta B ao vivo)
  a.source_dir = abs;
  a.source_opts = { pattern, exclude, limit };
  return a.files.length;
}

/** Foto da pasta: nome → tamanho. Muda quando o gerador escreve. */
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
// O briefing entrega parte dos traces zipados (Traces/Mainline Release/Zip):
// varios .zip, com subpastas, um deles corrompido. Um zip e um CONTAINER: nao e
// parseado, e expandido em arquivos parseaveis dentro de a.dir/extraido/<zip>/.
// Idempotente por (caminho, tamanho): a re-analise do monitor so re-extrai o
// zip que mudou. Zip invalido vira fonte com erro declarado — nunca crash.
const PARSEABLE = /\.(txt|log|csv)$/i;
const isZip = (name) => /\.zip$/i.test(name);

async function expandArchives(a) {
  a.archives ??= {}; // zipPath -> { from, size, files, error }
  const out = [];
  const taken = new Set();
  const unique = (name) => {
    let n = name;
    let i = 2;
    while (taken.has(n)) n = name.replace(/(\.[^.]+)$/, `-${i++}$1`);
    taken.add(n);
    return n;
  };
  for (const f of a.files) if (!isZip(f.name)) taken.add(f.name);

  // fila: zip dentro de zip e expandido tambem (uma profundidade basta na pratica)
  const queue = a.files.filter((f) => isZip(f.name)).map((f) => ({ ...f, depth: 0 }));
  const expanded = [];

  while (queue.length) {
    const z = queue.shift();
    const prev = a.archives[z.path];
    if (prev && prev.size === z.bytes && !prev.error) {
      expanded.push(...prev.files);
      continue;
    }
    // nome curto + hash do caminho: seis zips "…Release 2026-07-29 HH.MM…" cortados
    // em 60 chars viravam o MESMO diretorio, e o rm -rf do segundo apagava o primeiro
    const dest = join(a.dir, 'extraido', `${safeName(basename(z.name).replace(/\.zip$/i, '')).slice(0, 40)}-${createHash('md5').update(z.path).digest('hex').slice(0, 8)}`);
    await rm(dest, { recursive: true, force: true });
    await mkdir(dest, { recursive: true });
    const rec = { from: z.name, size: z.bytes, files: [], error: null };
    try {
      const zip = new StreamZip.async({ file: z.path });
      const entries = Object.values(await zip.entries());
      for (const e of entries) {
        if (e.isDirectory) continue;
        const isInner = isZip(e.name) && z.depth < 2;
        if (!PARSEABLE.test(e.name) && !isInner) continue;
        const name = unique(basename(e.name));
        const path = join(dest, name);
        await zip.extract(e.name, path);
        if (isInner) queue.push({ name, path, bytes: e.size, owned: true, depth: z.depth + 1 });
        else rec.files.push({ name, path, bytes: e.size, owned: true, from: z.name });
      }
      await zip.close();
      if (!rec.files.length && !entries.some((e) => isZip(e.name))) rec.error = 'nenhum .txt/.log/.csv dentro do zip';
    } catch (err) {
      rec.error = `zip invalido: ${err.message}`;
    }
    a.archives[z.path] = rec;
    expanded.push(...rec.files);
  }

  for (const f of a.files) if (!isZip(f.name)) out.push(f);
  out.push(...expanded);
  return out;
}

/** Re-renderiza contexto e prompt a partir do resultado (ex.: provedor com orcamento menor). */
export function rebuildContext(a, { budgetTokens, environment = {} } = {}) {
  if (!a.result) return a;
  if (budgetTokens) a.budget_tokens = budgetTokens;
  const targetTokens = a.budget_tokens ?? 12_000;
  const precedents = memory.renderPrecedents(a.precedents ?? [], {
    maxTokens: Math.min(1800, Math.max(500, Math.floor(targetTokens * 0.15))),
  });
  const precedentTokens = precedents ? Math.ceil(precedents.length / 3.5) : 0;
  a.context = buildIncidentContext({
    ...a.result,
    // Reserva espaco DENTRO do mesmo teto. Memoria nao pode fazer um prompt de
    // 8k virar 10k e estourar justamente nos provedores de cota curta.
    budgetTokens: Math.max(4_000, targetTokens - precedentTokens),
    environment: { ...(a.environment ?? {}), ...environment },
  });
  a.context.precedents = (a.precedents ?? []).map((p) => p.id);
  const { stable, volatile, tokens_estimate } = renderContextForPrompt(a.context);
  const volatileWithMemory = precedents ? `${volatile}\n\n${precedents}` : volatile;
  a.context.budget.target_tokens = targetTokens;
  a.context.budget.used_tokens += precedentTokens;
  a.prompt = {
    system: ANALYST_INSTRUCTIONS,
    stable,
    volatile: volatileWithMemory,
    prefix: CONTEXT_PREFIX,
    suffix: CONTEXT_SUFFIX,
    ack: CONTEXT_ACK,
    tokens_estimate: tokens_estimate + precedentTokens,
  };
  // a auditoria valida [fonte:x] contra os blocos que ESTE prompt tem, e nao
  // contra uma lista escrita a mao que desatualiza a cada bloco novo
  a.context.known_sources = fontesDoPrompt(a.prompt);
  return a;
}

/**
 * Procura casos anteriores parecidos e re-renderiza o prompt. Sem Mongo
 * configurado, retorna imediatamente; banco indisponivel vira estado observavel,
 * nunca falha da analise principal.
 */
export async function attachPrecedents(a) {
  a.precedents = [];
  if (!memory.configured()) {
    a.memory = { configured: false, enabled: false, reason: 'MONGODB_URI nao configurada', cases: 0, validated: 0 };
    rebuildContext(a);
    return [];
  }

  try {
    a.memory = await memory.status();
    if (a.memory.enabled) a.precedents = await memory.similar(memory.fingerprint(a));
  } catch (err) {
    a.memory = { configured: true, enabled: false, reason: String(err.message ?? err), cases: 0, validated: 0 };
  }
  rebuildContext(a);
  return a.precedents;
}

/**
 * Roda o pipeline inteiro. Assincrono: o chamador consulta `progress`.
 * `silent` = re-analise de fundo (porta B ao vivo): a analise continua `ready`
 * e utilizavel enquanto roda; o resultado e trocado de uma vez no fim.
 */
export async function run(a, { environment = {}, budgetTokens, silent = false, usarCache = true } = {}) {
  const prog = { files_total: a.files.length, files_done: 0, lines: 0, bytes: a.files.reduce((s, f) => s + f.bytes, 0), started_at: Date.now(), elapsed_ms: null };
  if (!silent) {
    a.status = 'processing';
    a.progress = prog;
  }
  try {
    // ── cache: lote identico ja analisado? 16 s viram ~1 s ──
    // So para analise por PASTA: upload cria arquivos temporarios novos a cada
    // vez, entao a chave nunca casaria e o cache so ocuparia disco.
    a.cache_key = a.source_dir ? cache.chaveDe(a.source_dir, a.files) : null;
    if (usarCache && a.cache_key) {
      const guardado = await cache.ler(a.cache_key);
      if (guardado) {
        a.result = guardado.result;
        a.format = guardado.result.format ?? 'reply';
        a.environment = guardado.result.environment ?? {};
        rebuildContext(a, { budgetTokens });
        a.status = 'ready';
        a.updated_at = new Date().toISOString();
        a.from_cache = true;
        prog.files_done = prog.files_total;
        prog.lines = guardado.linhas ?? 0;
        prog.elapsed_ms = Date.now() - prog.started_at;
        a.progress = prog;
        return a;
      }
    }

    // zips viram arquivos parseaveis; a.files continua sendo o que o usuario mandou
    const parseFiles = await expandArchives(a);
    a.parse_files = parseFiles;
    prog.files_total = parseFiles.length;
    const paths = sortTraceFiles(parseFiles.map((f) => f.path));
    // o formato do primeiro arquivo decide o sessionizador: trace industrial tem
    // ciclo; qualquer outro log vira sessao por rajada de erro (briefing §3.1)
    const format = paths.length ? await detectFormat(paths[0]) : 'generic';
    const sess = format === 'reply' ? createSessionizer() : createBurstSessionizer();
    const index = createSignatureIndex();
    const topo = createTopology();
    const prod = createProducao();
    const totals = { lines: 0, records: 0, orphans: 0 };
    const sources = [];
    const hosts = new Set();
    const stations = new Set();

    for (const p of paths) {
      const { events, stats } = await parseAnyFile(p);
      totals.lines += stats.lines;
      totals.records += stats.records;
      totals.orphans += stats.orphans;
      sources.push({ file: stats.file, format: stats.format, lines: stats.lines, records: stats.records, orphans: stats.orphans, synthetic_timestamps: stats.synthetic_timestamps ?? 0 });
      for (const ev of events) {
        if (ev.host) hosts.add(ev.host);
        if (ev.station) stations.add(ev.station);
        index.feed(ev);
        topo.feed(ev);
        prod.feed(ev);
        sess.feed(ev);
      }
      prog.files_done += 1;
      prog.lines = totals.lines;
    }

    // zip que nao abriu entra como fonte com erro: "nao li" e diferente de "nao houve evento"
    for (const rec of Object.values(a.archives ?? {})) {
      if (rec.error) sources.push({ file: rec.from, format: 'zip', lines: 0, records: 0, orphans: 0, error: rec.error });
    }

    const { sessions, outside, handshake } = sess.end();
    // troca atomica: quem esta lendo a analise nunca ve resultado pela metade
    a.format = format;
    a.result = { sessions, outside, handshake, topology: topo.graph(), producao: prod.resultado(), groups: index.groups(), totals, sources };
    a.environment = {
      host: [...hosts].join(', ') || null,
      station: [...stations].join(', ') || null,
      // o protocolo da estacao (TDS) entra no contexto quando o trace e o do PMS:
      // e o que permite ao modelo dizer "o ISR esta conforme spec, o defeito esta
      // abaixo" em vez de chamar o retry de bug (SDD §2.2, S3)
      ...(format === 'reply' ? { description: TDS_SUMMARY } : {}),
      ...environment,
    };
    rebuildContext(a, { budgetTokens });
    await attachPrecedents(a);
    a.status = 'ready';
    a.updated_at = new Date().toISOString();
    a.from_cache = false;
    // relatorio antigo descreve um lote que nao existe mais
    if (silent) a.report = null;

    // guarda para a proxima. `format`/`environment` viajam dentro do result
    // porque sao o que o contexto precisa e nao estao em `sessions`.
    if (a.cache_key) {
      cache
        .gravar(a.cache_key, {
          dir: a.source_dir,
          nome: a.name,
          arquivos: a.files,
          progress: prog,
          result: { ...a.result, format, environment: a.environment },
        })
        .catch(() => {});
    }
  } catch (err) {
    a.status = 'error';
    a.error = err.message;
  } finally {
    prog.elapsed_ms = Date.now() - prog.started_at;
    a.progress = prog;
  }
  return a;
}

// ───────────────────────── porta B ao vivo: monitorar a pasta ─────────────────
// Sem incremental por offset, de proposito: o sessionizador e um stream com
// estado, e re-alimentar um arquivo que cresceu quebraria as sessoes. Mudou
// alguma coisa na pasta → re-analisa tudo em silencio (10 s para 373 MB; a
// pasta de um gerador de log e muito menor) e troca o resultado de uma vez.
const watchers = new Map();

export async function startWatch(a, { intervalMs = 5000 } = {}) {
  if (!a.source_dir) throw new Error('Monitoramento so vale para analise por pasta');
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

function requireReady(a) {
  if (a.status !== 'ready') throw new Error(`Analise ainda nao esta pronta (status: ${a.status})`);
}

const summary = (s) => ({
  session_id: s.session_id,
  kind: s.kind,
  station: s.station,
  opened_at: s.opened_at,
  closed_at: s.closed_at,
  duration_ms: s.duration_ms,
  verdict: s.verdict,
  severity: s.severity,
  ghost: s.ghost ?? false,
  ghost_after_release_s: s.ghost_after_release_s ?? null,
  cause_hint: s.cause_hint ?? null,
  failed_step: s.failed_step,
  release_seen: s.release_seen,
  events: s.events,
  errors: s.errors,
  warnings: s.warnings,
  files: s.files,
});

export function sessions(a, { verdict = null, limit = 500, offset = 0 } = {}) {
  requireReady(a);
  let all = a.result.sessions;
  if (verdict) all = all.filter((s) => s.verdict === verdict);
  return { total: all.length, items: all.slice(offset, offset + limit).map(summary) };
}

export function session(a, sid) {
  requireReady(a);
  const s = a.result.sessions.find((x) => x.session_id === sid);
  if (!s) throw new Error(`Sessao ${sid} nao encontrada`);
  return {
    ...summary(s),
    events_total: s.events,
    events_kept: s.kept.length,
    events: s.kept.map((ev) => ({
      event_id: ev.event_id ?? null,
      ts: ev.ts,
      level: ev.level,
      thread: ev.thread,
      service: ev.service ?? null,
      method: ev.method,
      message: ev.message,
      exception: ev.exception,
      stack_head: ev.stack_head,
      raw_ref: ev.raw_ref,
    })),
  };
}

/**
 * Evidencia clicavel (M7): rele a linha crua do arquivo, com vizinhanca.
 * Aceita event_id (resolve pelo mapa do contexto) ou file + line_no direto.
 */
export async function rawLines(a, { event_id = null, file = null, line_no = null, around = 6 }) {
  if (event_id) {
    const ref = a.context?.evidence?.[event_id];
    if (!ref) throw new Error(`Evidencia ${event_id} nao existe neste contexto`);
    file = ref.file;
    line_no = ref.line_no;
  }
  // arquivo extraido de zip vive em a.parse_files; o que o usuario mandou, em a.files
  const f = (a.parse_files ?? []).find((x) => x.name === file) ?? a.files.find((x) => x.name === file);
  if (!f) throw new Error(`Arquivo ${file} nao pertence a esta analise`);
  const target = Number(line_no);
  const from = Math.max(1, target - around);
  const to = target + around;

  const input = createReadStream(f.path);
  const rl = createInterface({ input, crlfDelay: Infinity });
  const lines = [];
  let n = 0;
  for await (const line of rl) {
    n += 1;
    if (n >= from) lines.push({ line_no: n, text: line, hit: n === target });
    if (n >= to) break;
  }
  rl.close();
  input.destroy();
  return { event_id, file, line_no: target, lines };
}

// ─────────────── relatorio salvo em disco: rede de seguranca do pitch ─────────
// A analise vive em memoria por decisao (SDD §12.3); o relatorio, nao — ele e
// caro (duas chamadas de LLM, cota) e a API pode cair na hora da demo. Gerou,
// salvou; caiu, reimporta numa analise nova do mesmo lote.
const REPORTS = join(DATA, 'reports');
const safeName = (s) => String(s).replace(/[^\w.-]+/g, '_').slice(0, 60);

export async function persistReport(a) {
  if (!a.report?.final) return null;
  await mkdir(REPORTS, { recursive: true });
  const file = `${safeName(a.name)}-${new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19)}.md`;
  const f = a.context?.funnel;
  const head = [
    `<!-- sentinela: analise ${a.id} · ${a.files.length} arquivos · funil ${f?.lines ?? '?'} linhas → ${f?.sessions ?? '?'} sessoes → ${f?.by_verdict?.falha ?? '?'} com falha · ${a.report.provider?.provider ?? ''}/${a.report.provider?.model ?? ''}${a.report.review_applied ? ' · revisado' : ''} · auditoria ${a.report.quality?.grade ?? 'n/d'} -->`,
    '',
  ].join('\n');
  await writeFile(join(REPORTS, file), head + a.report.final, 'utf8');
  a.report.saved_as = file;
  return file;
}

export async function listReports() {
  await mkdir(REPORTS, { recursive: true });
  const out = [];
  for (const file of (await readdir(REPORTS)).filter((f) => f.endsWith('.md'))) {
    const st = await stat(join(REPORTS, file));
    out.push({ file, bytes: st.size, mtime: st.mtime.toISOString() });
  }
  return out.sort((x, y) => y.mtime.localeCompare(x.mtime));
}

export async function importReport(a, { file, markdown }) {
  let text = markdown;
  if (!text) {
    if (!file) throw new Error('informe file ou markdown');
    text = await readFile(join(REPORTS, basename(file)), 'utf8');
  }
  text = text.replace(/^<!--.*?-->\s*/s, '');
  a.report = {
    analyst: null,
    reviewed: text,
    final: text,
    imported: true,
    review_applied: false,
    review_fallback: false,
    quality: auditReport(text, a.context),
    saved_as: file ?? null,
    created_at: new Date().toISOString(),
    provider: null,
  };
  return a.report;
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
