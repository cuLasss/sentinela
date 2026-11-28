/**
 * MODO VIGIA — o Sentinela instalado, de olho no proprio servidor.
 *
 * Segue os logs do servidor em tempo real (auth.log, syslog, access log do
 * nginx/apache — ou o journald, onde nao ha auth.log), passa cada linha pelo
 * MESMO motor do upload e do laboratorio, e avisa no celular quando a historia
 * muda: caso aberto, invasao comprovada, fase nova, dados saindo.
 *
 * Ao ligar, le o fim dos logs para ter contexto (a forca bruta que comecou antes)
 * SEM avisar de coisa velha. A cada 12 h o motor recomeca do fim dos logs — a
 * memoria fica limitada — e o notificador lembra o que ja avisou.
 *
 * So le: nenhuma linha e alterada, nenhum comando e executado no servidor.
 */

import { hostname } from 'node:os';
import { existsSync, accessSync, constants } from 'node:fs';
import { basename } from 'node:path';
import * as an from '../pipeline/analysis.js';
import { createEngine } from '../pipeline/engine.js';
import { createLineParser } from '../pipeline/generic.js';
import { followFile, followJournal } from './follow.js';
import { createNotifier, channelsFromEnv } from './notify.js';

const TICK_MS = 2_000;
const RESTART_MS = 12 * 3_600_000;
const MAX_PENDING = 200_000;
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

let current = null;

export function startVigia({ sources = process.env.SENTINELA_VIGIA_FONTES || 'auto', channels = channelsFromEnv(), link = process.env.SENTINELA_PUBLIC_URL || null, name = process.env.SENTINELA_VIGIA_NOME || hostname(), minSeverity = process.env.SENTINELA_VIGIA_MIN || 'alta', backfillBytes = 4 << 20, pollMs = 1_000, tickMs = TICK_MS } = {}) {
  if (current) return current;
  const found = resolveSources(sources);
  if (!found.files.length && !found.journal) throw new Error('Nenhum log legível encontrado (adicione o usuário do Sentinela ao grupo adm)');
  const a = an.create({ name: `Vigia · ${name}`, origin: 'vigia' });
  a.status = 'live';
  a.files = found.files.map((p) => ({ name: basename(p), path: p, bytes: 0, owned: false }));
  a.parse_files = a.files;
  a.memory = found.journal ? { journald: new Map() } : {};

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
  };
  v.notifier = createNotifier({
    channels,
    link,
    minSeverity,
    onError: (canal, err) => {
      v.sendErrors.push({ canal, erro: String(err?.message ?? err).slice(0, 200), em: new Date().toISOString() });
      if (v.sendErrors.length > 20) v.sendErrors.shift();
    },
  });

  const onLines = (lines, { file, firstLine }) => {
    let parse = v.parsers.get(file);
    if (!parse) v.parsers.set(file, (parse = createLineParser(file)));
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
    a.result = v.engine.result({ lines: { lines: v.lines, records: v.engine.stats().events, bytes: v.followers.reduce((s, f) => s + f.stats.bytes, 0) }, sources });
    an.rebuildContext(a);
    a.updated_at = new Date().toISOString();
    // historico lido ao ligar: o notificador aprende, mas nao avisa
    const msgs = v.notifier.update(a.context, { analysisId: a.id, silent: !v.live });
    v.notices.push(...msgs);
    if (v.notices.length > 50) v.notices.splice(0, v.notices.length - 50);
  }

  function tick() {
    a.touched_at = Date.now(); // o faxineiro de analises nunca leva o vigia
    if (!v.pending.length || !v.engine) return;
    const batch = v.pending.splice(0, v.pending.length).sort((x, y) => x.ts_ms - y.ts_ms);
    for (const ev of batch) v.engine.feed(ev);
    snapshot();
  }

  async function boot() {
    const gen = ++v.generation;
    for (const f of v.followers) f.stop();
    v.followers = [];
    v.parsers.clear();
    v.pending.length = 0;
    v.engine = createEngine(an.guardRules());
    v.live = false;
    for (const p of found.files) v.followers.push(followFile(p, { onLines, backfillBytes, pollMs }));
    if (found.journal) v.followers.push(followJournal({ onLines, since: '12 hours ago', memory: a.memory.journald }));
    await Promise.all(v.followers.map((f) => f.ready));
    if (gen !== v.generation) return;
    tick();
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
  v.stop = () => {
    clearInterval(v.timer);
    clearInterval(v.restartTimer);
    for (const f of v.followers) f.stop();
    current = null;
  };
  current = v;
  return v;
}

export const getVigia = () => current;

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
