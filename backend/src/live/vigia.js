/**
 * MODO VIGIA — o Sentinela instalado, de olho no proprio servidor.
 *
 * Segue os logs do servidor em tempo real (auth.log, syslog, access log do
 * nginx/apache — ou o journald, onde nao ha auth.log), passa cada linha pelo
 * MESMO motor do upload e do laboratorio, e avisa no celular quando a historia
 * muda: caso aberto, invasao comprovada, fase nova, dados saindo.
 *
 * Ao ligar, le o fim dos logs para ter contexto (a forca bruta que comecou antes)
 * SEM avisar de coisa velha — so do que aconteceu nos ultimos 15 min de log, que
 * ainda e noticia. A cada 12 h o motor recomeca do fim dos logs — a memoria fica
 * limitada — e o notificador lembra o que ja avisou. A evidencia de um arquivo
 * que o logrotate girou vem da memoria recente, nunca do arquivo novo no disco.
 *
 * Toda segunda as 9h (SENTINELA_RESUMO=semanal|diario|0) chega o resumo: quanto
 * ruido foi filtrado, de quantos IPs, as contas e caminhos mais visados e quanto
 * o proprio Sentinela gastou da maquina. Semana em silencio tambem e noticia.
 *
 * So le: nenhuma linha e alterada, nenhum comando e executado no servidor.
 */

import { hostname } from 'node:os';
import { existsSync, accessSync, constants } from 'node:fs';
import { basename, dirname } from 'node:path';
import * as an from '../pipeline/analysis.js';
import { createEngine } from '../pipeline/engine.js';
import { createLineParser, hostOffsetMs, formatOffset } from '../pipeline/generic.js';
import { followFile, followJournal } from './follow.js';
import { createNotifier, channelsFromEnv } from './notify.js';
import { createDigest, nextDue } from './digest.js';
import { createMeter, recordNotice } from '../stats.js';

const TICK_MS = 2_000;
const RESTART_MS = 12 * 3_600_000;
const MAX_PENDING = 200_000;
// linhas recentes de cada arquivo em memoria, para a evidencia de um arquivo que
// o logrotate ja girou (no disco, o "auth.log" de agora e outro arquivo)
const RING_LINES = 10_000;
const GENERATIONS_KEPT = 2;
// ao ligar: o que aconteceu nos ultimos 15 min de log ainda e noticia (o dono
// instalou agora porque desconfiou); o resto do historico so ensina o contexto
const FRESH_ON_BOOT_MS = 15 * 60_000;
const DIGEST_CHECK_MS = 60_000;
const CANDIDATES = ['/var/log/auth.log', '/var/log/secure', '/var/log/syslog', '/var/log/messages', '/var/log/nginx/access.log', '/var/log/apache2/access.log', '/var/log/httpd/access_log'];

const readable = (p) => {
  try {
    accessSync(p, constants.R_OK);
    return true;
  } catch {
    return false;
  }
};

/**
 * "auto": os logs comuns que existem e sao legiveis. Sem auth.log/secure, o SSH
 * so existe no journald — e entao o syslog sai (as mesmas linhas contariam duas vezes).
 */
export function resolveSources(spec = 'auto') {
  if (spec && spec !== 'auto') {
    const items = spec.split(',').map((s) => s.trim()).filter(Boolean);
    return { files: items.filter((s) => s !== 'journald'), journal: items.includes('journald') };
  }
  const files = CANDIDATES.filter((p) => existsSync(p) && readable(p));
  const hasAuth = files.some((p) => /auth\.log|secure/.test(p));
  return hasAuth ? { files, journal: false } : { files: files.filter((p) => !/syslog|messages/.test(p)), journal: true };
}

/** Quando mandar o resumo: semanal (padrao, segunda 9h), diario ou desligado. */
export function digestConfig(env = process.env) {
  const raw = String(env.SENTINELA_RESUMO ?? 'semanal').toLowerCase();
  const period = ['0', 'nao', 'não', 'desligado', 'off'].includes(raw) ? 'off' : raw === 'diario' || raw === 'diário' ? 'diario' : 'semanal';
  const int = (v, lo, hi, dflt) => {
    const x = Number.parseInt(v, 10);
    return Number.isInteger(x) && x >= lo && x <= hi ? x : dflt;
  };
  return { period, weekday: int(env.SENTINELA_RESUMO_DIA, 0, 6, 1), hour: int(env.SENTINELA_RESUMO_HORA, 0, 23, 9) };
}

/** Nome de evidencia unico por arquivo: nginx/access.log e apache2/access.log nao viram o mesmo "access.log". */
export function evidenceNames(paths) {
  const base = paths.map((p) => basename(p));
  return paths.map((p, i) => (base.filter((b) => b === base[i]).length > 1 ? `${basename(dirname(p))}/${base[i]}` : base[i]));
}

let current = null;

export function startVigia({ sources = process.env.SENTINELA_VIGIA_FONTES || 'auto', channels = channelsFromEnv(), link = process.env.SENTINELA_PUBLIC_URL || null, name = process.env.SENTINELA_VIGIA_NOME || hostname(), minSeverity = process.env.SENTINELA_VIGIA_MIN || 'alta', backfillBytes = 4 << 20, pollMs = 1_000, tickMs = TICK_MS, digest = digestConfig() } = {}) {
  if (current) return current;
  const found = resolveSources(sources);
  if (!found.files.length && !found.journal) throw new Error('Nenhum log legível encontrado (adicione o usuário do Sentinela ao grupo adm)');
  const a = an.create({ name: `Vigia · ${name}`, origin: 'vigia' });
  a.status = 'live';
  const names = evidenceNames(found.files);
  a.files = found.files.map((p, i) => ({ name: names[i], path: p, bytes: 0, owned: false }));
  a.parse_files = a.files;
  a.memory = found.journal ? { journald: new Map() } : {};
  const generations = new Map(); // caminho → nomes de evidencia, do mais antigo ao atual

  const v = {
    a,
    name,
    link,
    found,
    channels,
    started_at: new Date().toISOString(),
    engine: null,
    followers: [],
    parsers: new Map(),
    pending: [],
    live: false,
    lines: 0,
    dropped: 0,
    notices: [],
    sendErrors: [],
    timer: null,
    restartTimer: null,
    generation: 0,
    booting: true,
    silentBefore: Infinity,
    digestConfig: digest,
    digest: createDigest(),
    meter: createMeter(),
    digestDue: digest.period === 'off' ? null : nextDue(Date.now(), digest),
    lastDigest: null,
  };
  v.notifier = createNotifier({
    channels,
    link,
    minSeverity,
    onSent: (m) => {
      v.digest.noteNotice(m);
      if (m.kind !== 'resumo') recordNotice();
    },
    onError: (canal, err) => {
      v.sendErrors.push({ canal, erro: String(err?.message ?? err).slice(0, 200), em: new Date().toISOString() });
      if (v.sendErrors.length > 20) v.sendErrors.shift();
    },
  });

  /** Guarda as linhas recentes (por geracao do arquivo) e aposenta a geracao girada. */
  const remember = (file, source, firstLine, lines) => {
    let mem = a.memory[file];
    if (!mem) {
      mem = a.memory[file] = new Map();
      const gens = generations.get(source) ?? [];
      if (!gens.includes(file)) {
        // o arquivo do disco agora e a geracao nova: a antiga so responde pela memoria
        for (const f of a.files) if (gens.includes(f.name)) f.path = null;
        gens.push(file);
        if (!a.files.some((f) => f.name === file)) a.files.push({ name: file, path: source, bytes: 0, owned: false });
        while (gens.length > GENERATIONS_KEPT) {
          const old = gens.shift();
          delete a.memory[old];
          a.files = a.files.filter((f) => f.name !== old);
        }
        generations.set(source, gens);
        a.parse_files = a.files;
      }
    }
    for (let i = 0; i < lines.length; i++) mem.set(firstLine + i, lines[i]);
    while (mem.size > RING_LINES) mem.delete(mem.keys().next().value);
  };

  // `gen`: a volta do motor que pediu as linhas — uma leitura atrasada da volta
  // anterior (antes do recomeco de 12 h) nao entra no motor novo
  const linesFor = (gen) => (lines, { file, firstLine, source }) => {
    if (gen !== v.generation) return;
    if (source) remember(file, source, firstLine, lines);
    let parse = v.parsers.get(file);
    // o journald chega em JSON: o leitor confere quem escreveu cada linha (_COMM).
    // Linha sem fuso (auth.log classico) esta no relogio desta maquina: le no fuso dela
    if (!parse) v.parsers.set(file, (parse = createLineParser(file, { format: file === 'journald' ? 'journald' : 'texto', naiveOffset: hostOffsetMs })));
    parse.reset(firstLine - 1);
    for (const raw of lines) {
      v.lines += 1;
      const ev = parse(raw);
      if (ev) v.pending.push(ev);
    }
    if (v.pending.length > MAX_PENDING) {
      v.dropped += v.pending.length - MAX_PENDING;
      v.pending.splice(0, v.pending.length - MAX_PENDING);
    }
  };

  function snapshot() {
    const sources = v.followers.map((f) => ({ file: f.stats.file, format: f.stats.kind === 'journald' ? 'journald' : 'texto', lines: f.stats.lines, records: f.stats.lines, orphans: 0, synthetic_timestamps: 0 }));
    const counts = [...v.parsers.values()].reduce((s, p) => ({ with_tz: s.with_tz + (p.counts?.with_tz ?? 0), tz_assumed: s.tz_assumed + (p.counts?.tz_assumed ?? 0) }), { with_tz: 0, tz_assumed: 0 });
    const tz = counts.tz_assumed ? { offset: formatOffset(hostOffsetMs(Date.now())), host: true } : null;
    a.result = v.engine.result({ lines: { lines: v.lines, records: v.engine.stats().events, bytes: v.followers.reduce((s, f) => s + f.stats.bytes, 0), ...counts, tz }, sources });
    an.rebuildContext(a);
    a.updated_at = new Date().toISOString();
    // historico lido ao ligar: o notificador aprende, mas so avisa o que e recente
    const msgs = v.notifier.update(a.context, { analysisId: a.id, silentBefore: v.live ? null : v.silentBefore });
    v.notices.push(...msgs);
    if (v.notices.length > 50) v.notices.splice(0, v.notices.length - 50);
  }

  function tick({ force = false } = {}) {
    a.touched_at = Date.now(); // o faxineiro de analises nunca leva o vigia
    // lendo o historico: o motor espera o fim da leitura (para saber o que e recente)
    if (v.booting && !force) return;
    if (!v.pending.length || !v.engine) return;
    const batch = v.pending.splice(0, v.pending.length).sort((x, y) => x.ts_ms - y.ts_ms);
    for (const ev of batch) v.engine.feed(ev);
    // o resumo conta o que chega ao vivo; o historico relido ao (re)ligar ja foi contado
    if (v.live) for (const ev of batch) v.digest.feed(ev);
    snapshot();
  }

  async function boot() {
    const gen = ++v.generation;
    v.booting = true;
    for (const f of v.followers) f.stop();
    v.followers = [];
    v.parsers.clear();
    v.pending.length = 0;
    // motor novo, numeracao nova: a memoria e os nomes de geracao da volta anterior
    // apontariam linhas de outro arquivo
    generations.clear();
    for (const k of Object.keys(a.memory)) if (k !== 'journald') delete a.memory[k];
    a.memory.journald?.clear();
    a.files = found.files.map((p, i) => ({ name: names[i], path: p, bytes: 0, owned: false }));
    a.parse_files = a.files;
    v.engine = createEngine(an.guardRules());
    v.live = false;
    const onLines = linesFor(gen);
    found.files.forEach((p, i) => v.followers.push(followFile(p, { onLines, backfillBytes, pollMs, name: names[i] })));
    if (found.journal) v.followers.push(followJournal({ onLines, since: '12 hours ago', memory: a.memory.journald }));
    await Promise.all(v.followers.map((f) => f.ready));
    if (gen !== v.generation) return;
    // primeira vez: avisa o que aconteceu nos ultimos minutos do log lido; no recomeco
    // de 12 h, nada (o que estava acontecendo ja foi avisado pela volta anterior)
    let horizon = -Infinity;
    for (const ev of v.pending) if (ev.ts_ms > horizon) horizon = ev.ts_ms;
    v.silentBefore = gen === 1 && Number.isFinite(horizon) ? horizon - FRESH_ON_BOOT_MS : Infinity;
    v.booting = false;
    tick({ force: true });
    if (!a.context) snapshot();
    v.live = true;
  }

  v.ready = boot();
  v.timer = setInterval(() => {
    try {
      tick();
    } catch (err) {
      v.sendErrors.push({ canal: 'motor', erro: err.message, em: new Date().toISOString() });
    }
  }, tickMs);
  v.restartTimer = setInterval(() => {
    v.ready = boot();
  }, RESTART_MS);
  v.digestTimer = setInterval(() => {
    if (v.digestDue === null || Date.now() < v.digestDue) return;
    try {
      sendDigest(v, { reset: true });
    } catch (err) {
      v.sendErrors.push({ canal: 'resumo', erro: err.message, em: new Date().toISOString() });
    }
    v.digestDue = nextDue(Date.now(), v.digestConfig);
  }, DIGEST_CHECK_MS);
  v.digestTimer.unref?.();
  v.stop = () => {
    clearInterval(v.timer);
    clearInterval(v.restartTimer);
    clearInterval(v.digestTimer);
    v.meter.stop();
    for (const f of v.followers) f.stop();
    current = null;
  };
  current = v;
  return v;
}

export const getVigia = () => current;

const digestLabel = (v) => (v.digestConfig.period === 'diario' ? 'do dia' : 'da semana');
const panelLink = (v) => (v.link ? `${v.link.replace(/\/$/, '')}/#/analise/${v.a.id}` : null);

/** Monta e entrega o resumo; o agendado zera o periodo, o "mandar agora" nao. */
function sendDigest(v, { reset = false } = {}) {
  const msg = v.digest.build({ host: v.name, label: digestLabel(v), usage: v.meter.read(), link: panelLink(v) });
  v.notifier.dispatch(msg);
  v.notices.push(msg);
  if (v.notices.length > 50) v.notices.splice(0, v.notices.length - 50);
  v.lastDigest = { em: new Date().toISOString(), titulo: msg.title };
  if (reset) {
    v.digest.reset();
    v.meter.reset();
  }
  return msg;
}

/** O resumo ate agora (sem enviar) e quando sai o proximo. */
export function digestPreview() {
  const v = current;
  if (!v) throw Object.assign(new Error('O modo vigia está desligado neste servidor.'), { status: 404 });
  return {
    periodo: v.digestConfig.period,
    proximo: v.digestDue ? new Date(v.digestDue).toISOString() : null,
    ultimo: v.lastDigest,
    previa: v.digest.build({ host: v.name, label: digestLabel(v), usage: v.meter.read(), link: panelLink(v) }),
  };
}

/** Manda o resumo agora, sem zerar a semana (conferir que chega no celular). */
export function digestNow() {
  const v = current;
  if (!v) throw Object.assign(new Error('O modo vigia está desligado neste servidor.'), { status: 404 });
  if (!v.channels.length) throw Object.assign(new Error('Nenhum canal de aviso configurado (Telegram, ntfy ou webhook).'), { status: 400 });
  return sendDigest(v, { reset: false });
}

export function vigiaStatus() {
  const v = current;
  if (!v) return { ativo: false };
  const f = v.a.context?.funnel;
  return {
    ativo: true,
    nome: v.name,
    desde: v.started_at,
    ao_vivo: v.live,
    analise_id: v.a.id,
    fontes: v.followers.map((x) => ({ fonte: x.stats.source, tipo: x.stats.kind, linhas: x.stats.lines, bytes: x.stats.bytes, rotacoes: x.stats.rotations, erro: x.stats.error, ultima_leitura: x.stats.last_read })),
    linhas: v.lines,
    descartadas: v.dropped,
    eventos: f?.records ?? 0,
    alertas: f?.alerts ?? 0,
    casos: f?.cases ?? 0,
    veredito: v.a.context?.assessment ?? null,
    avisos: v.notices.slice(-10),
    canais: v.channels.map((c) => c.name),
    erros_envio: v.sendErrors.slice(-5),
    resumo: { periodo: v.digestConfig.period, proximo: v.digestDue ? new Date(v.digestDue).toISOString() : null, ultimo: v.lastDigest, ...v.digest.numbers() },
    consumo: v.meter.read(),
  };
}

/** Aviso de teste: confere, de ponta a ponta, que o celular recebe. */
export async function testNotice() {
  const v = current;
  if (!v) throw Object.assign(new Error('O modo vigia está desligado neste servidor.'), { status: 404 });
  if (!v.channels.length) throw Object.assign(new Error('Nenhum canal de aviso configurado (Telegram, ntfy ou webhook).'), { status: 400 });
  const msg = {
    id: 'av_teste',
    kind: 'teste',
    severity: 'info',
    host: v.name,
    title: `✅ Sentinela vigiando ${v.name}`,
    body: 'Aviso de teste. Quando a Guarda abrir um caso, o aviso chega aqui assim: o que aconteceu, o que fazer agora e a prova.',
    stages: [],
    actions: ['Nada a fazer agora: é só um teste'],
    evidence: [],
    ts_log: new Date().toISOString(),
    link: v.link ? `${v.link.replace(/\/$/, '')}/#/analise/${v.a.id}` : null,
  };
  return Promise.all(
    v.channels.map((ch) =>
      ch
        .send(msg)
        .then(() => ({ canal: ch.name, ok: true }))
        .catch((err) => ({ canal: ch.name, ok: false, erro: String(err?.message ?? err).slice(0, 200) })),
    ),
  );
}
