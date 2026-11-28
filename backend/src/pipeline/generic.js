/**
 * PARSERS — linha crua → evento com horario, nivel e coordenada da linha.
 *
 * Dois caminhos, decididos pelas primeiras linhas do arquivo:
 *
 *   csv      — cabecalho com coluna de tempo/nivel/mensagem; uma linha = um evento
 *   generic  — linha livre: syslog (ISO ou classico), journald, access log
 *              nginx/apache, log de aplicacao. Timestamp perto do inicio abre um
 *              evento; linha sem timestamp e continuacao (stack trace).
 *
 * Os parsers sao GERADORES: devolvem evento a evento, sem reter o arquivo em
 * memoria. Um access log de um milhao de linhas atravessa o pipeline com memoria
 * constante; so o que vira evidencia fica guardado, com a coordenada
 * arquivo:linha para reler a linha crua sob demanda.
 *
 * FUSO: todo horario vira UTC. Offset explicito (Z, -03:00, -0300, [... -0300])
 * e aplicado. Sem isso, um auth.log em UTC e um access.log em -0300 desalinham
 * tres horas, e a correlacao entre fontes inventa uma ordem que nao existiu.
 * Horario sem offset e tratado como UTC — e o contexto declara isso.
 *
 * O parser nao tenta ser esperto: arquivo sem timestamp nenhum vira eventos com
 * tempo sintetico (ordem do arquivo), e a lacuna e declarada.
 */

import { createReadStream, statSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { basename } from 'node:path';

const MONTHS = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };

const frac = (s) => {
  if (!s) return 0;
  const ms = Number(s.padEnd(3, '0').slice(0, 3));
  return ms + (s.length > 3 ? Number(`0.${s.slice(3, 6)}`) : 0);
};

/** "Z" | "+03:00" | "-0300" → deslocamento em ms a SUBTRAIR do horario local. */
const offsetMs = (tz) => {
  if (!tz || tz === 'Z') return 0;
  const m = /^([+-])(\d{2}):?(\d{2})$/.exec(tz);
  if (!m) return 0;
  const sign = m[1] === '-' ? -1 : 1;
  return sign * (Number(m[2]) * 60 + Number(m[3])) * 60_000;
};

// syslog classico nao tem ano: usa o corrente, e volta um ano se a data cair no
// futuro (log de dezembro lido em janeiro)
const syslogYear = (month, day) => {
  const now = new Date();
  const y = now.getUTCFullYear();
  return Date.UTC(y, month, day) > now.getTime() + 86_400_000 ? y - 1 : y;
};

// do mais especifico pro mais generico; todos exigem o timestamp perto do inicio
const TS_PATTERNS = [
  { // ISO: 2026-11-27T04:47:19.206Z · 2026-11-27 04:47:19,206 · 2026-11-27T04:47:19-03:00
    re: /(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,9}))?(Z|[+-]\d{2}:?\d{2})?/,
    ms: (m) => Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]) + frac(m[7]) - offsetMs(m[8]),
    tz: (m) => Boolean(m[8]),
  },
  { // apache/nginx: [27/Nov/2026:04:47:19 -0300]
    re: /\[(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\s*([+-]\d{4}))?\]/,
    ms: (m) => Date.UTC(+m[3], MONTHS[m[2].toLowerCase()] ?? 0, +m[1], +m[4], +m[5], +m[6]) - offsetMs(m[7]),
    tz: (m) => Boolean(m[7]),
  },
  { // dd/MM/yyyy HH:mm:ss(.ffff)
    re: /(\d{2})\/(\d{2})\/(\d{4})[ T](\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,7}))?/,
    ms: (m) => Date.UTC(+m[3], +m[2] - 1, +m[1], +m[4], +m[5], +m[6]) + frac(m[7]),
    tz: () => false,
  },
  { // syslog classico: Nov 27 04:47:19 (sem ano)
    re: /\b([A-Za-z]{3}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2})\b/,
    ms: (m) => {
      const mo = MONTHS[m[1].toLowerCase()];
      if (mo === undefined) return NaN;
      return Date.UTC(syslogYear(mo, +m[2]), mo, +m[2], +m[3], +m[4], +m[5]);
    },
    tz: () => false,
  },
];

/**
 * Procura o timestamp. `hint` guarda o padrao que casou na linha anterior do
 * mesmo arquivo: num arquivo homogeneo, a primeira tentativa ja acerta e as
 * outras tres regex nao rodam — e a diferenca entre 4 e 1 varredura por linha.
 */
function findTimestamp(text, hint, maxIndex = 64) {
  const order = hint.last >= 0 ? [hint.last, ...TS_PATTERNS.keys()] : TS_PATTERNS.keys();
  for (const i of order) {
    const p = TS_PATTERNS[i];
    const m = p.re.exec(text);
    if (m && m.index <= maxIndex) {
      const ms = p.ms(m);
      if (Number.isFinite(ms)) {
        hint.last = i;
        return { ms, index: m.index, length: m[0].length, tz: p.tz(m) };
      }
    }
  }
  return null;
}

// a mensagem nao carrega o timestamp: ele ja virou `ts`, e no texto so
// atrapalharia a assinatura
const stripTimestamp = (line, t) => (line.slice(0, t.index) + line.slice(t.index + t.length)).replace(/^[\s[\]:,;|-]+/, '').replace(/\s{2,}/g, ' ').trim();

const LEVEL_RE = /\b(FATAL|CRITICAL|CRIT|EMERG|ALERT|ERROR|ERR|SEVERE|WARN(?:ING)?|NOTICE|INFO(?:RMATION)?|DEBUG|TRACE|VERBOSE|FINE)\b/i;
const HTTP_STATUS_RE = /" (\d{3}) (?:\d+|-)/; // access log combined: "GET / HTTP/1.1" 500 1234

export function detectLevel(text) {
  const m = LEVEL_RE.exec(text.slice(0, 160));
  if (m) {
    const k = m[1].toLowerCase();
    if (/^(fatal|critical|crit|emerg|alert|error|err|severe)$/.test(k)) return 'err';
    if (k.startsWith('warn')) return 'warning';
    if (/^(debug|trace|verbose|fine)$/.test(k)) return 'debug';
    return 'info';
  }
  const h = HTTP_STATUS_RE.exec(text);
  if (h) return h[1][0] === '5' ? 'err' : 'info';
  return 'info';
}

const EXCEPTION_RE = /\b((?:[A-Za-z_]\w*\.)+\w*(?:Exception|Error|Fault))\b/;
const MAX_LINE = 4000; // linha absurda (payload de ataque) nao vira string de MB na memoria
const MAX_CONTINUATION = 40;

function makeEvent({ ts_ms, level, message, line, file, line_no, multiline = false }) {
  return {
    ts_ms,
    ts: new Date(Math.floor(ts_ms)).toISOString(),
    level,
    source_level: level,
    message,
    // a linha original (primeira linha do evento): o normalizador precisa da
    // estrutura completa — num access log, o timestamp fica NO MEIO da linha
    line,
    exception: level === 'err' ? (EXCEPTION_RE.exec(message)?.[1] ?? null) : null,
    raw_ref: { file, line_no },
    multiline,
  };
}

// ─────────────────────────────── deteccao ────────────────────────────────────

const CSV_HEADER_RE = /\b(time|date|timestamp|datetime|data|hora|level|severity|nivel|message|msg|mensagem)\b/i;

function splitCsv(line, sep) {
  const out = [];
  let cur = '';
  let q = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (q) {
      if (c === '"' && line[i + 1] === '"') { cur += '"'; i++; }
      else if (c === '"') q = false;
      else cur += c;
    } else if (c === '"') q = true;
    else if (c === sep) { out.push(cur); cur = ''; }
    else cur += c;
  }
  out.push(cur);
  return out;
}

function csvSeparator(line) {
  const counts = [[',', (line.match(/,/g) ?? []).length], [';', (line.match(/;/g) ?? []).length], ['\t', (line.match(/\t/g) ?? []).length]];
  counts.sort((a, b) => b[1] - a[1]);
  return counts[0][1] >= 2 ? counts[0][0] : null;
}

async function head(filePath, n = 60) {
  const lines = [];
  const input = createReadStream(filePath);
  const rl = createInterface({ input, crlfDelay: Infinity });
  for await (const line of rl) {
    lines.push(line);
    if (lines.length >= n) break;
  }
  rl.close();
  input.destroy();
  return lines;
}

export async function detectFormat(filePath) {
  const lines = await head(filePath);
  const first = lines.find((l) => l.trim());
  if (!first) return 'generic';
  // access log tambem tem virgula e aspas: so e CSV se o cabecalho parecer cabecalho
  if (/\.csv$/i.test(filePath) || (csvSeparator(first) && CSV_HEADER_RE.test(first) && !findTimestamp(first, { last: -1 }))) return 'csv';
  return 'generic';
}

// ──────────────────────────────── csv ────────────────────────────────────────

async function* iterateCsv(filePath, stats) {
  const file = basename(filePath);
  const input = createReadStream(filePath);
  const rl = createInterface({ input, crlfDelay: Infinity });
  const hint = { last: -1 };
  let header = null;
  let sep = ',';
  const idx = { ts: -1, level: -1, msg: -1 };
  let lineNo = 0;
  let base = null;

  for await (const raw of rl) {
    lineNo += 1;
    stats.lines += 1;
    stats.bytes_read += raw.length + 1;
    const line = raw.length > MAX_LINE ? raw.slice(0, MAX_LINE) : raw;
    if (!line.trim()) continue;
    if (!header) {
      sep = csvSeparator(line) ?? ',';
      header = splitCsv(line, sep).map((h) => h.trim());
      idx.ts = header.findIndex((h) => /time|date|data|hora/i.test(h));
      idx.level = header.findIndex((h) => /level|severity|nivel|^type$|^tipo$/i.test(h));
      idx.msg = header.findIndex((h) => /message|msg|text|description|mensagem|descricao/i.test(h));
      stats.preamble += 1;
      continue;
    }
    const cells = splitCsv(line, sep);
    const tsText = idx.ts >= 0 ? cells[idx.ts] ?? '' : line;
    const t = findTimestamp(tsText, hint, 200);
    let ts_ms = t?.ms ?? null;
    if (t?.tz) stats.with_tz = (stats.with_tz ?? 0) + 1;
    if (ts_ms === null) {
      base ??= statSync(filePath).mtimeMs;
      ts_ms = base + lineNo;
      stats.synthetic_timestamps = (stats.synthetic_timestamps ?? 0) + 1;
    }
    const msgCell = idx.msg >= 0 ? cells[idx.msg] ?? '' : null;
    const others = cells
      .map((c, i) => (i === idx.ts || i === idx.msg ? null : `${header[i] ?? `c${i}`}=${c}`))
      .filter(Boolean)
      .join(' ');
    const message = msgCell !== null ? `${msgCell}${others ? ` | ${others}` : ''}` : line;
    const level = idx.level >= 0 && cells[idx.level] ? detectLevel(`${cells[idx.level]} `) : detectLevel(message);
    stats.records += 1;
    yield makeEvent({ ts_ms, level, message, line: message, file, line_no: lineNo });
  }
}

// ─────────────────────────────── generico ────────────────────────────────────

async function* iterateGeneric(filePath, stats) {
  const file = basename(filePath);
  const input = createReadStream(filePath);
  const rl = createInterface({ input, crlfDelay: Infinity });
  const hint = { last: -1 };
  let open = null;
  let lineNo = 0;
  const untimed = []; // fallback: arquivo sem timestamp nenhum

  const close = () => {
    if (!open) return null;
    const ev = makeEvent({ ...open, message: open.lines.join('\n').trimEnd(), multiline: open.lines.length > 1 });
    open = null;
    return ev;
  };

  for await (const raw of rl) {
    lineNo += 1;
    stats.lines += 1;
    stats.bytes_read += raw.length + 1;
    if (!raw.trim()) continue;
    const line = raw.length > MAX_LINE ? raw.slice(0, MAX_LINE) : raw;
    const t = findTimestamp(line, hint);
    if (t !== null) {
      const done = close();
      if (done) yield done;
      if (t.tz) stats.with_tz = (stats.with_tz ?? 0) + 1;
      open = { ts_ms: t.ms, level: detectLevel(line), line, file, line_no: lineNo, lines: [stripTimestamp(line, t)] };
      stats.records += 1;
      continue;
    }
    if (open) {
      if (open.lines.length < MAX_CONTINUATION) open.lines.push(line);
    } else if (stats.records === 0 && untimed.length < 200_000) {
      stats.preamble += 1;
      untimed.push({ line, line_no: lineNo });
    } else stats.orphans += 1;
  }
  const last = close();
  if (last) yield last;

  if (stats.records === 0 && untimed.length) {
    // nenhuma linha tem timestamp: a ordem do arquivo vira o tempo, e isso e declarado
    const base = statSync(filePath).mtimeMs;
    stats.preamble = 0;
    for (const u of untimed) {
      stats.records += 1;
      stats.synthetic_timestamps = (stats.synthetic_timestamps ?? 0) + 1;
      yield makeEvent({ ts_ms: base + u.line_no, level: detectLevel(u.line), message: u.line, line: u.line, file, line_no: u.line_no });
    }
  }
}

/**
 * Ponto unico de entrada: detecta o formato e devolve o gerador de eventos.
 * `stats` e preenchido enquanto o gerador e consumido.
 */
export async function openSource(filePath) {
  const format = await detectFormat(filePath);
  const stats = { file: basename(filePath), format, lines: 0, records: 0, preamble: 0, orphans: 0, bytes_read: 0 };
  const events = format === 'csv' ? iterateCsv(filePath, stats) : iterateGeneric(filePath, stats);
  return { format, stats, events };
}

/** Conveniencia para teste e ferramenta de linha de comando: le o arquivo inteiro. */
export async function parseAnyFile(filePath) {
  const { stats, events } = await openSource(filePath);
  const out = [];
  for await (const ev of events) out.push(ev);
  return { events: out, stats };
}
