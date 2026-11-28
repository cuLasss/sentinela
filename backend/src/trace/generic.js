/**
 * Deteccao de formato e parsers de fallback — briefing §3.1 item 1:
 * "ler arquivos .txt, .log ou .csv".
 *
 * O trace industrial tem parser proprio (parse.js). Tudo o que nao for trace industrial
 * cai aqui, em dois caminhos:
 *
 *   csv      — cabecalho com coluna de tempo/nivel/mensagem; uma linha = um evento
 *   generic  — linha livre: timestamp no inicio abre um evento, linha sem
 *              timestamp e continuacao (stack trace), nivel por palavra-chave
 *
 * Os dois devolvem EXATAMENTE a forma de evento do parse.js, entao as etapas 2,
 * 3 e 4 nao sabem de onde o evento veio. Sem marcador de ciclo, a segmentacao
 * passa a ser por rajada (sessionize.js, createBurstSessionizer).
 *
 * Parser generico nao tenta ser esperto: o que nao tem timestamp nenhum vira
 * evento com tempo sintetico (ordem do arquivo) e a lacuna e declarada.
 */

import { createReadStream, statSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { basename } from 'node:path';
import { parseTraceFile } from './parse.js';

const REPLY_RE = /^\d{2}\/\d{2}\/\d{4} \d{2}:\d{2}:\d{2}\.\d{4}\s*\|/;

const MONTHS = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };
const frac = (s) => {
  if (!s) return 0;
  const ms = Number(s.padEnd(3, '0').slice(0, 3));
  return ms + (s.length > 3 ? Number(`0.${s.slice(3)}`) : 0);
};

// do mais especifico pro mais generico; todos exigem o timestamp perto do inicio
const TS_PATTERNS = [
  { // ISO: 2026-07-29T21:10:07.698Z · 2026-07-29 21:10:07,698
    re: /(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,7}))?(?:Z|[+-]\d{2}:?\d{2})?/,
    ms: (m) => Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]) + frac(m[7]),
  },
  { // dd/MM/yyyy HH:mm:ss(.ffff) — nao-Reply (sem o pipe)
    re: /(\d{2})\/(\d{2})\/(\d{4})[ T](\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,7}))?/,
    ms: (m) => Date.UTC(+m[3], +m[2] - 1, +m[1], +m[4], +m[5], +m[6]) + frac(m[7]),
  },
  { // apache/nginx: [29/Jul/2026:21:10:07 +0000]
    re: /\[(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})/,
    ms: (m) => Date.UTC(+m[3], MONTHS[m[2].toLowerCase()] ?? 0, +m[1], +m[4], +m[5], +m[6]),
  },
  { // syslog classico: Jul 29 21:10:07 (sem ano → ano corrente)
    re: /\b([A-Za-z]{3}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2})\b/,
    ms: (m) => Date.UTC(new Date().getUTCFullYear(), MONTHS[m[1].toLowerCase()] ?? 0, +m[2], +m[3], +m[4], +m[5]),
  },
];

function findTimestamp(text, maxIndex = 64) {
  for (const p of TS_PATTERNS) {
    const m = p.re.exec(text);
    if (m && m.index <= maxIndex) {
      const ms = p.ms(m);
      if (Number.isFinite(ms)) return { ms, index: m.index, length: m[0].length };
    }
  }
  return null;
}

// a mensagem nao precisa carregar o timestamp: ele ja virou `ts`, e dentro do
// texto so atrapalha a assinatura (viraria <TS> em toda linha)
const stripTimestamp = (line, t) => (line.slice(0, t.index) + line.slice(t.index + t.length)).replace(/^[\s[\]:,;|-]+/, '').trim();

const LEVEL_RE = /\b(FATAL|CRITICAL|CRIT|EMERG|ALERT|ERROR|ERR|SEVERE|WARN(?:ING)?|NOTICE|INFO(?:RMATION)?|DEBUG|TRACE|VERBOSE|FINE)\b/i;
const HTTP_STATUS_RE = /" (\d{3}) \d+/; // access log combined: "GET / HTTP/1.1" 500 1234

function detectLevel(text) {
  const m = LEVEL_RE.exec(text.slice(0, 160));
  if (m) {
    const k = m[1].toLowerCase();
    if (/^(fatal|critical|crit|emerg|alert|error|err|severe)$/.test(k)) return 'err';
    if (k.startsWith('warn')) return 'warning';
    if (/^(debug|trace|verbose|fine)$/.test(k)) return 'debug';
    return 'info';
  }
  const h = HTTP_STATUS_RE.exec(text);
  if (h) return h[1][0] === '5' ? 'err' : h[1][0] === '4' ? 'warning' : 'info';
  return 'info';
}

const EXCEPTION_RE = /\b((?:[A-Za-z_]\w*\.)+\w*(?:Exception|Error|Fault))\b/;

function makeEvent({ ts_ms, level, message, file, line_no, multiline = false }) {
  return {
    ts_ms,
    ts: new Date(Math.floor(ts_ms)).toISOString().replace('Z', ''),
    level,
    thread: null,
    message,
    method: null,
    host: null,
    user: null,
    station: null,
    device: null,
    exception: level === 'err' ? (EXCEPTION_RE.exec(message)?.[1] ?? null) : null,
    stack_head: null,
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
  if (lines.some((l) => REPLY_RE.test(l))) return 'reply';
  const first = lines.find((l) => l.trim());
  if (first && /\.csv$/i.test(filePath) || (first && csvSeparator(first) && CSV_HEADER_RE.test(first))) return 'csv';
  return 'generic';
}

// ──────────────────────────────── csv ────────────────────────────────────────

export async function parseCsvFile(filePath) {
  const file = basename(filePath);
  const events = [];
  const stats = { file, lines: 0, records: 0, preamble: 0, orphans: 0, format: 'csv' };

  const input = createReadStream(filePath);
  const rl = createInterface({ input, crlfDelay: Infinity });
  let header = null;
  let sep = ',';
  let idx = { ts: -1, level: -1, msg: -1 };
  let lineNo = 0;
  let synthetic = 0;

  for await (const line of rl) {
    lineNo += 1;
    stats.lines += 1;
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
    let ts_ms = findTimestamp(tsText, 200)?.ms ?? null;
    if (ts_ms === null) { ts_ms = statSync(filePath).mtimeMs + lineNo; synthetic += 1; }
    const msgCell = idx.msg >= 0 ? cells[idx.msg] ?? '' : null;
    const others = cells
      .map((c, i) => (i === idx.ts || i === idx.msg ? null : `${header[i] ?? `c${i}`}=${c}`))
      .filter(Boolean)
      .join(' ');
    const message = msgCell !== null ? `${msgCell}${others ? ` | ${others}` : ''}` : line;
    const level = idx.level >= 0 && cells[idx.level] ? detectLevel(`${cells[idx.level]} `) : detectLevel(message);
    events.push(makeEvent({ ts_ms, level, message, file, line_no: lineNo }));
    stats.records += 1;
  }
  if (synthetic) stats.synthetic_timestamps = synthetic;
  events.sort((a, b) => a.ts_ms - b.ts_ms);
  return { events, stats };
}

// ─────────────────────────────── generico ────────────────────────────────────

export async function parseGenericFile(filePath) {
  const file = basename(filePath);
  const events = [];
  const stats = { file, lines: 0, records: 0, preamble: 0, orphans: 0, format: 'generic' };

  const input = createReadStream(filePath);
  const rl = createInterface({ input, crlfDelay: Infinity });
  let open = null;
  let lineNo = 0;
  const untimed = []; // fallback: arquivo sem timestamp nenhum

  const close = () => {
    if (!open) return;
    events.push(makeEvent({ ...open, message: open.lines.join('\n').trimEnd(), multiline: open.lines.length > 1 }));
    open = null;
  };

  for await (const line of rl) {
    lineNo += 1;
    stats.lines += 1;
    if (!line.trim()) continue;
    const t = findTimestamp(line);
    if (t !== null) {
      close();
      open = { ts_ms: t.ms, level: detectLevel(line), file, line_no: lineNo, lines: [stripTimestamp(line, t)] };
      stats.records += 1;
      continue;
    }
    if (open) open.lines.push(line);
    else if (stats.records === 0) { stats.preamble += 1; untimed.push({ line, line_no: lineNo }); }
    else stats.orphans += 1;
  }
  close();

  if (stats.records === 0 && untimed.length) {
    // nenhuma linha tem timestamp: ordem do arquivo vira o tempo, e isso e declarado
    const base = statSync(filePath).mtimeMs;
    for (const u of untimed) {
      events.push(makeEvent({ ts_ms: base + u.line_no, level: detectLevel(u.line), message: u.line, file, line_no: u.line_no }));
    }
    stats.records = events.length;
    stats.preamble = 0;
    stats.synthetic_timestamps = events.length;
  }

  events.sort((a, b) => a.ts_ms - b.ts_ms);
  return { events, stats };
}

/** Ponto unico de entrada: detecta e despacha. Toda fonte passa por aqui. */
export async function parseAnyFile(filePath) {
  const format = await detectFormat(filePath);
  const r = format === 'reply' ? await parseTraceFile(filePath) : format === 'csv' ? await parseCsvFile(filePath) : await parseGenericFile(filePath);
  r.stats.format = format;
  return r;
}
