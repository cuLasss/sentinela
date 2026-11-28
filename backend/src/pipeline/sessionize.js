/**
 * RAJADAS OPERACIONAIS e ASSINATURAS.
 *
 * Nem todo incidente e ataque. Uma rajada de 502 no nginx porque o backend caiu,
 * uma excecao repetindo depois de um deploy: e a terceira familia de hipotese
 * (problema operacional), e ela precisa de evidencia propria para competir de
 * igual com "foi um invasor". O sessionizador por RAJADA recorta essas janelas:
 * abre no primeiro erro/aviso NAO-seguranca e se estende enquanto sinais
 * continuam chegando a menos de `gapMs` um do outro. As linhas comuns logo
 * antes entram como vizinhanca — e o que o sistema tentava fazer quando quebrou.
 *
 * O indice de ASSINATURAS agrega o lote inteiro por template: duas linhas que so
 * diferem em IP, porta, PID ou usuario sao o mesmo fato acontecendo N vezes.
 * Para caber em um milhao de linhas, o template e montado dos campos que o
 * normalizador ja extraiu (metodo + rota + classe de status; tipo + programa) e
 * so cai na mascara generica por regex quando o evento nao tem tipo.
 */

import { signature as maskedSignature } from '../reduce/signature.js';
import { normalizeEntities } from '../reduce/classify.js';

const KEEP_ERR = 120;
const KEEP_WARN = 30;
const RING = 6;

const counter = () => {
  let n = 0;
  return () => `rj_${String(++n).padStart(5, '0')}`;
};

function openBurst(ev, nextId) {
  return {
    session_id: nextId(),
    kind: 'rajada',
    host: ev.host ?? null,
    opened_at: ev.ts,
    opened_ms: ev.ts_ms,
    closed_at: null,
    last_ms: ev.ts_ms,
    last_signal_ms: ev.ts_ms,
    verdict: null,
    severity: null,
    events: 0,
    errors: 0,
    warnings: 0,
    kept: [],
    programs: new Set(),
    _ring: [],
    _warnKept: 0,
    _errKept: 0,
    files: new Set([ev.raw_ref.file]),
  };
}

function attach(s, ev) {
  s.events += 1;
  s.last_ms = ev.ts_ms;
  s.files.add(ev.raw_ref.file);
  if (ev.program) s.programs.add(ev.program);
  if (ev.level === 'err') {
    s.errors += 1;
    if (s._errKept < KEEP_ERR) {
      if (s._errKept === 0 && s._ring.length) s.kept.push(...s._ring);
      s._ring.length = 0;
      s.kept.push(ev);
      s._errKept += 1;
    }
    return;
  }
  if (ev.level === 'warning') {
    s.warnings += 1;
    if (s._warnKept < KEEP_WARN) {
      s.kept.push(ev);
      s._warnKept += 1;
    }
    return;
  }
  s._ring.push(ev);
  if (s._ring.length > RING) s._ring.shift();
}

function finalize(s) {
  s.closed_at = new Date(Math.floor(s.last_ms)).toISOString();
  s.duration_ms = Math.round(s.last_ms - s.opened_ms);
  s.verdict = s.errors > 0 ? 'falha' : 'ruido';
  s.severity = s.verdict === 'falha' ? (s.errors >= 50 ? 'alta' : s.errors >= 10 ? 'media' : 'baixa') : 'baixa';
  s.files = [...s.files];
  s.programs = [...s.programs];
  delete s._ring;
  delete s._warnKept;
  delete s._errKept;
  delete s.last_ms;
  delete s.last_signal_ms;
  delete s.opened_ms;
  return s;
}

/**
 * Alimente SO com eventos operacionais (sem familia de seguranca): falha de
 * senha nao e "rajada de erro do sistema", e o indice de atores ja cuida dela.
 */
export function createBurstSessionizer({ gapMs = 5 * 60_000, maxBursts = 2000 } = {}) {
  const sessions = [];
  let current = null;
  const outside = { events: 0, errors: 0, warnings: 0, kept: [] };
  const ring = [];
  const nextId = counter();
  let overflow = 0;

  function close() {
    if (!current) return;
    if (sessions.length < maxBursts) sessions.push(finalize(current));
    else overflow += 1;
    current = null;
  }

  return {
    feed(ev) {
      const signal = ev.level === 'err' || ev.level === 'warning';
      if (current && ev.ts_ms - current.last_signal_ms > gapMs) close();
      if (!current) {
        if (!signal) {
          outside.events += 1;
          ring.push(ev);
          if (ring.length > RING) ring.shift();
          return;
        }
        current = openBurst(ev, nextId);
        current._ring = [...ring];
        ring.length = 0;
      }
      attach(current, ev);
      if (signal) current.last_signal_ms = ev.ts_ms;
    },
    end() {
      close();
      return { sessions, outside, overflow };
    },
    /** Foto sem fechar nada: a rajada em curso entra como copia finalizada. */
    snapshot() {
      if (!current) return { sessions: [...sessions], outside, overflow };
      const copy = finalize({ ...current, files: new Set(current.files), programs: new Set(current.programs), kept: [...current.kept], _ring: [] });
      return { sessions: [...sessions, copy], outside, overflow };
    },
  };
}

// ─────────────────────────────── assinaturas ─────────────────────────────────

const pathTemplate = (p) => {
  const [path, query] = String(p ?? '').split('?', 2);
  const t = path
    .replace(/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '/<UUID>')
    .replace(/\/\d+(?=\/|$)/g, '/<N>')
    .replace(/[0-9a-f]{16,}/gi, '<HEX>')
    .slice(0, 90);
  return query !== undefined ? `${t}?…` : t;
};

const QUICK = [
  [/\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b/g, '<IP>'],
  [/\b[0-9a-f]{12,}\b/gi, '<HEX>'],
  [/\b\d+\b/g, '<N>'],
];
const quickMask = (s) => QUICK.reduce((acc, [re, tk]) => acc.replace(re, tk), s);

export function eventSignature(ev) {
  if (ev.kind === 'web') {
    const h = ev.http;
    const label = ev.event_type === 'web.request' ? '' : ` [${ev.event_type.replace('web.', '')}${ev.attack?.length ? `:${ev.attack.join('+')}` : ''}]`;
    return `${h.method ?? '?'} ${pathTemplate(h.path)} → ${Math.floor(h.status / 100)}xx${label}`;
  }
  const text = (ev.text ?? ev.message.split('\n', 1)[0]).slice(0, 400);
  if (ev.event_type) {
    // usuario so e mascarado na POSICAO de usuario: um login chamado "user"
    // nao pode transformar "invalid user" em "invalid <USER>"
    // no sudo, "USER=root" e o alvo da elevacao — evidencia, nao dado variavel
    const base = ev.program === 'sudo' ? text : normalizeEntities(text);
    let s = base.replace(/^(\s*)\S+ : (?=TTY=|\d+ incorrect|user NOT)/, '$1<USER> : ');
    if (ev.src_ip) s = s.split(ev.src_ip).join('<IP>');
    // comando executado e evidencia: o template preserva o comando, so mascara numeros soltos
    return `${ev.program ?? ev.event_type}: ${quickMask(s)}`.slice(0, 300);
  }
  // sem tipo: so o erro/aviso merece a mascara completa; info vai pela rapida
  if (ev.level === 'err' || ev.level === 'warning') return `${ev.program ? `${ev.program}: ` : ''}${maskedSignature(text)}`;
  return `${ev.program ? `${ev.program}: ` : ''}${quickMask(text)}`.slice(0, 300);
}

export function createSignatureIndex({ maxGroups = 25_000 } = {}) {
  const groups = new Map();
  let overflow = 0;

  return {
    feed(ev) {
      const sig = eventSignature(ev);
      const key = `${ev.level} ${sig}`;
      const g = groups.get(key);
      if (!g) {
        if (groups.size >= maxGroups) {
          overflow += 1;
          return;
        }
        groups.set(key, {
          ts: ev.ts,
          ts_last: ev.ts,
          severity: ev.level,
          signature: sig,
          event_type: ev.event_type ?? null,
          family: ev.family ?? null,
          message: ev.message.split('\n', 1)[0].slice(0, 300),
          count: 1,
          samples: [ev.raw_ref],
          // dias em que a assinatura apareceu: "isto nao existia ontem" e sinal
          days: new Set([ev.ts.slice(0, 10)]),
        });
        return;
      }
      g.count += 1;
      if (ev.ts > g.ts_last) g.ts_last = ev.ts;
      if (g.samples.length < 3) g.samples.push(ev.raw_ref);
      g.days.add(ev.ts.slice(0, 10));
    },
    groups: () => [...groups.values()].map((g) => ({ ...g, days: [...g.days].sort() })),
    overflow: () => overflow,
  };
}
