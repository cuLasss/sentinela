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
 * Horario sem offset: le no fuso que os outros arquivos do MESMO envio trazem
 * (o access.log do nginx com -0300 e o auth.log classico sem fuso saem da mesma
 * maquina, no mesmo relogio). Sem referencia, ou com arquivos discordando, fica
 * UTC. O contexto declara o que foi feito.
 *
 * O parser nao tenta ser esperto: arquivo sem timestamp nenhum vira eventos com
 * tempo sintetico (ordem do arquivo), e a lacuna e declarada.
 */

import { createReadStream, statSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { StringDecoder } from 'node:string_decoder';
import { basename } from 'node:path';

const MONTHS = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };

const frac = (s) => {
  if (!s) return 0;
  const ms = Number(s.padEnd(3, '0').slice(0, 3));
  return ms + (s.length > 3 ? Number(`0.${s.slice(3, 6)}`) : 0);
};

/** "Z" | "+03:00" | "-0300" → deslocamento em ms a SUBTRAIR do horario local. */
const OFFSETS = new Map();
const offsetMs = (tz) => {
  if (!tz || tz === 'Z') return 0;
  let v = OFFSETS.get(tz);
  if (v === undefined) {
    const m = /^([+-])(\d{2}):?(\d{2})$/.exec(tz);
    v = m ? (m[1] === '-' ? -1 : 1) * (Number(m[2]) * 60 + Number(m[3])) * 60_000 : 0;
    if (OFFSETS.size < 64) OFFSETS.set(tz, v);
  }
  return v;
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
    // so offset numerico diz o fuso da maquina: "Z" e quem escolheu gravar em UTC
    off: (m) => (m[8] && m[8] !== 'Z' ? offsetMs(m[8]) : null),
  },
  { // apache/nginx: [27/Nov/2026:04:47:19 -0300]
    re: /\[(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\s*([+-]\d{4}))?\]/,
    ms: (m) => Date.UTC(+m[3], MONTHS[m[2].toLowerCase()] ?? 0, +m[1], +m[4], +m[5], +m[6]) - offsetMs(m[7]),
    tz: (m) => Boolean(m[7]),
    off: (m) => (m[7] ? offsetMs(m[7]) : null),
  },
  { // nginx error log: 2026/11/27 04:47:19
    re: /(\d{4})\/(\d{2})\/(\d{2}) (\d{2}):(\d{2}):(\d{2})/,
    ms: (m) => Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]),
    tz: () => false,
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
function tryPattern(i, text, hint, maxIndex) {
  const p = TS_PATTERNS[i];
  const m = p.re.exec(text);
  if (!m || m.index > maxIndex) return null;
  const ms = p.ms(m);
  if (!Number.isFinite(ms)) return null;
  hint.last = i;
  return { ms, index: m.index, length: m[0].length, tz: p.tz(m) };
}

function findTimestamp(text, hint, maxIndex = 64) {
  if (hint.last >= 0) {
    const hit = tryPattern(hint.last, text, hint, maxIndex);
    if (hit) return hit;
  }
  for (let i = 0; i < TS_PATTERNS.length; i++) {
    if (i === hint.last) continue;
    const hit = tryPattern(i, text, hint, maxIndex);
    if (hit) return hit;
  }
  return null;
}

// a mensagem nao carrega o timestamp: ele ja virou `ts`, e no texto so
// atrapalharia a assinatura
// sem regex: roda uma vez por linha, num milhao de linhas
const LEAD = new Set([' ', '\t', '[', ']', ':', ',', ';', '|', '-']);
function stripTimestamp(line, t) {
  const before = line.slice(0, t.index).trimEnd();
  let i = t.index + t.length;
  while (i < line.length && LEAD.has(line[i]) && (before === '' || line[i] === ' ' || line[i] === '\t')) i += 1;
  const after = line.slice(i).trimEnd();
  if (!before) return after.replace(/^[\s[\]:,;|-]+/, '');
  return after ? `${before} ${after}` : before;
}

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
const MAX_LINE = 16_384; // linha absurda (payload de ataque) nao vira string de MB na memoria
const MAX_CONTINUATION = 40;

// horario em ISO custa caro num milhao de linhas; linhas do mesmo segundo
// reaproveitam o prefixo e so trocam os milissegundos
let tsSec = NaN;
let tsPrefix = '';
function isoOf(ms) {
  const whole = Math.floor(ms);
  const sec = Math.floor(whole / 1000);
  if (sec !== tsSec) {
    tsSec = sec;
    tsPrefix = new Date(sec * 1000).toISOString().slice(0, 19);
  }
  return `${tsPrefix}.${String(whole - sec * 1000).padStart(3, '0')}Z`;
}

export const findException = (message) => EXCEPTION_RE.exec(message)?.[1] ?? null;

/**
 * Todo evento nasce com o MESMO formato (todos os campos, ainda vazios): o V8
 * otimiza objeto de forma fixa, e o normalizador so preenche. `level` nulo =
 * decidido pelo normalizador (num access log o status ja diz tudo).
 */
function makeEvent({ ts_ms, level = null, message, line, file, line_no, multiline = false, forged = null }) {
  return {
    ts_ms,
    ts: isoOf(ts_ms),
    level,
    source_level: level,
    message,
    // a linha original (primeira linha do evento): o normalizador precisa da
    // estrutura completa — num access log, o timestamp fica NO MEIO da linha
    line,
    exception: null,
    raw_ref: { file, line_no },
    multiline,
    kind: null,
    host: null,
    program: null,
    pid: null,
    text: null,
    event_type: null,
    family: null,
    stage: null,
    mitre: null,
    src_ip: null,
    src_port: null,
    dst_port: null,
    user: null,
    invalid_user: false,
    auth_method: null,
    target_user: null,
    uid: null,
    cmd: null,
    cmd_type: null,
    repeat: null,
    run_as: null,
    tty: null,
    cwd: null,
    via: null,
    session: null,
    http: null,
    attack: null,
    injection: null,
    prior_type: null,
    login_id: null,
    login_ids: null,
    ambiguous_login: false,
    // journald: quem de fato escreveu a linha, quando nao e o programa que ela diz ser
    forged,
    event_id: null,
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

// journald exportado (journalctl -o json): um objeto JSON por linha. Tem virgula
// e a palavra MESSAGE, entao o teste de CSV o pegaria por engano
function isJournalLine(line) {
  const s = line.trim();
  if (!s.startsWith('{') || !s.endsWith('}')) return false;
  try {
    const j = JSON.parse(s);
    return j !== null && typeof j === 'object' && 'MESSAGE' in j && ('__REALTIME_TIMESTAMP' in j || '_SOURCE_REALTIME_TIMESTAMP' in j);
  } catch {
    return false;
  }
}

export async function detectFormat(filePath) {
  const lines = await head(filePath);
  const first = lines.find((l) => l.trim());
  if (!first) return 'generic';
  if (isJournalLine(first)) return 'journald';
  // access log tambem tem virgula e aspas: so e CSV se o cabecalho parecer cabecalho
  if (/\.csv$/i.test(filePath) || (csvSeparator(first) && CSV_HEADER_RE.test(first) && !findTimestamp(first, { last: -1 }))) return 'csv';
  return 'generic';
}

// ──────────────────────────────── fuso ───────────────────────────────────────

/** -10800000 → "-03:00" */
export function formatOffset(ms) {
  const min = Math.round(ms / 60_000);
  const a = Math.abs(min);
  return `${min < 0 ? '-' : '+'}${String(Math.floor(a / 60)).padStart(2, '0')}:${String(a % 60).padStart(2, '0')}`;
}

/** O comeco do arquivo: que offsets numericos aparecem e se ha horario sem fuso. */
async function sniffOffsets(filePath) {
  const out = { numeric: new Set(), naive: false };
  // journald e epoch (UTC por definicao): nao diz o fuso da maquina
  if ((await detectFormat(filePath)) === 'journald') return out;
  const hint = { last: -1 };
  for (const raw of await head(filePath, 200)) {
    const line = cleanLine(raw);
    // o mesmo alcance do leitor: so conta o horario que ele vai usar
    const t = findTimestamp(line, hint);
    if (!t) continue;
    if (!t.tz) {
      out.naive = true;
      continue;
    }
    const p = TS_PATTERNS[hint.last];
    const off = p.off?.(p.re.exec(line)) ?? null;
    if (off !== null) out.numeric.add(off);
  }
  return out;
}

/**
 * Fuso para as linhas SEM fuso de um envio. O auth.log classico ("Nov 24
 * 10:20:00") e o access.log do nginx ("[24/Nov/2026:10:11:20 -0300]") sao
 * gravados pelo mesmo relogio da maquina: ler o primeiro como UTC poe o cron
 * criado pelo web shell tres horas ANTES do proprio web shell. Se todo offset
 * numerico do envio concorda, ele vale para as linhas sem fuso; se discordam
 * (arquivos de maquinas diferentes, horario de verao no meio), fica UTC e a
 * lacuna diz por que.
 */
export async function inferNaiveOffset(paths) {
  const byOffset = new Map();
  let naive = false;
  for (const p of paths) {
    const s = await sniffOffsets(p).catch(() => ({ numeric: new Set(), naive: false }));
    naive ||= s.naive;
    for (const o of s.numeric) {
      if (!byOffset.has(o)) byOffset.set(o, new Set());
      byOffset.get(o).add(basename(p));
    }
  }
  if (!naive || !byOffset.size) return { offsetMs: 0, tz: null };
  if (byOffset.size > 1) return { offsetMs: 0, tz: { conflict: [...byOffset.keys()].sort((a, b) => a - b).map(formatOffset) } };
  const [[off, files]] = byOffset;
  if (off === 0) return { offsetMs: 0, tz: null };
  return { offsetMs: off, tz: { offset: formatOffset(off), from: [...files].slice(0, 5) } };
}

/** Fuso da propria maquina no instante dado (modo vigia: os arquivos sao dela). */
export const hostOffsetMs = (ms) => -new Date(ms).getTimezoneOffset() * 60_000;

// ─────────────────────────────── leitura ─────────────────────────────────────

/**
 * Linhas em LOTES: blocos de 1 MB divididos a mao. O readline assincrono custa
 * uma promessa por linha; num milhao de linhas isso e um quinto do tempo total.
 * Aqui sao ~200 esperas para o arquivo inteiro.
 */
async function* readLineBatches(filePath, stats) {
  const decoder = new StringDecoder('utf8');
  let rest = '';
  for await (const chunk of createReadStream(filePath, { highWaterMark: 1 << 18 })) {
    stats.bytes_read += chunk.length;
    const text = rest + decoder.write(chunk);
    const lines = text.split('\n');
    rest = lines.pop();
    // cada linha vira uma string PROPRIA: fatia de um bloco grande prenderia o
    // bloco inteiro na memoria enquanto qualquer pedaco dela (um IP usado como
    // chave, uma amostra de evidencia) continuasse vivo — medido: 935 → 660 MB
    for (let i = 0; i < lines.length; i++) lines[i] = (' ' + lines[i]).slice(1);
    yield lines;
  }
  rest += decoder.end();
  if (rest) yield [rest];
}

const cleanLine = (raw) => {
  const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw;
  return line.length > MAX_LINE ? line.slice(0, MAX_LINE) : line;
};

// ──────────────────────────────── csv ────────────────────────────────────────

async function* iterateCsv(filePath, stats, naiveOffsetMs = 0) {
  const file = basename(filePath);
  const hint = { last: -1 };
  let header = null;
  let sep = ',';
  const idx = { ts: -1, level: -1, msg: -1 };
  let lineNo = 0;
  let base = null;

  for await (const lines of readLineBatches(filePath, stats)) {
    const out = [];
    for (const raw of lines) {
      lineNo += 1;
      stats.lines += 1;
      const line = cleanLine(raw);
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
      else if (t && naiveOffsetMs) {
        ts_ms -= naiveOffsetMs;
        stats.tz_assumed = (stats.tz_assumed ?? 0) + 1;
      }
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
      out.push(makeEvent({ ts_ms, level, message, line: message, file, line_no: lineNo }));
    }
    if (out.length) yield out;
  }
}

// ─────────────────────────────── journald ────────────────────────────────────

// PRIORITY do syslog: 0-3 erro, 4 aviso, 5-6 info, 7 debug
const PRIORITY = ['err', 'err', 'err', 'err', 'warning', 'info', 'info', 'debug'];
// o nome do programa entra no lugar do "sshd[1201]:" do syslog: so o que a regex aceita
const SAFE_PROGRAM = /^[A-Za-z0-9_][\w./@-]{0,63}$/;
const SAFE_HOST = /^[A-Za-z0-9][\w.-]{0,253}$/;

/** MESSAGE vem como array de bytes quando a linha nao e UTF-8 limpo. */
const journalText = (m) => (typeof m === 'string' ? m : Array.isArray(m) ? Buffer.from(m).toString('utf8') : m === null || m === undefined ? '' : String(m));

// Programas cujas linhas viram evento de seguranca. SYSLOG_IDENTIFIER e escrito
// por quem manda a linha ("logger -t sshd" diz ser o sshd); _COMM e _EXE sao
// gravados pelo journald a partir do processo de verdade. Nome que nao bate =
// linha forjada. Sem _COMM nem _EXE (exportado com poucos campos): nao da para
// conferir, vale como antes
const TRUSTED_COMM = new Map([
  ...['sshd', 'sshd-session', 'sshd-auth'].map((k) => [k, /^sshd(?:-session|-auth)?$/]),
  ...['cron', 'CRON', 'crond'].map((k) => [k, /^crond?$/]),
  ...['sudo', 'su', 'systemd-logind', 'useradd', 'usermod', 'userdel', 'groupadd', 'gpasswd', 'passwd', 'chpasswd', 'chage'].map((k) => [k, new RegExp(`^${k}$`)]),
]);

// So denuncia forja a ferramenta feita para escrever no log em nome de outro
// ("logger -t sshd", "systemd-cat -t sudo"). Nome diferente por si so NAO prova
// nada: o journald le _COMM/_EXE do /proc quando a linha chega, e o cron e o sudo
// registram a linha e logo depois viram outro programa (o cron vira "sh", o sudo
// vira o comando que ele roda). Testado no journal de uma VM Ubuntu 24.04: sem
// esta trava, 17 linhas legitimas do CRON saiam como forjadas
const FORGERS = /^(?:logger|systemd-cat)$/;

/** Quem escreveu de fato a linha, quando nao e o programa que ela diz ser (ou null). */
function forgedBy(j, ident) {
  const want = TRUSTED_COMM.get(ident);
  if (!want) return null;
  const comm = j._COMM === undefined || j._COMM === null ? null : String(j._COMM);
  const exe = j._EXE === undefined || j._EXE === null ? null : String(j._EXE).split('/').pop();
  if (comm === null && exe === null) return null;
  if ((comm !== null && want.test(comm)) || (exe !== null && want.test(exe))) return null;
  if (!(comm !== null && FORGERS.test(comm)) && !(exe !== null && FORGERS.test(exe))) return null;
  const uid = /^\d{1,10}$/.test(String(j._UID ?? '')) ? Number(j._UID) : null;
  return { ident, comm: (comm ?? exe).slice(0, 64), uid };
}

/**
 * Uma linha de `journalctl -o json` vira a mesma linha que o rsyslog gravaria
 * ("web-01 sshd[1201]: Failed password ..."), e dali segue o caminho do syslog.
 * O horario e o __REALTIME_TIMESTAMP (microssegundos desde 1970, em UTC).
 */
function journalEvent(raw, file, lineNo, stats) {
  const line = cleanLine(raw);
  if (!line.trim()) return null;
  let j;
  try {
    j = JSON.parse(line);
  } catch {
    stats.orphans += 1; // linha cortada ou que nao e do journald
    return null;
  }
  const us = Number(j?.__REALTIME_TIMESTAMP ?? j?._SOURCE_REALTIME_TIMESTAMP);
  const msg = journalText(j?.MESSAGE).replace(/\s+$/, '');
  if (!Number.isFinite(us) || !msg) {
    stats.orphans += 1;
    return null;
  }
  const ident = String(j.SYSLOG_IDENTIFIER ?? j._COMM ?? 'journal');
  const program = SAFE_PROGRAM.test(ident) ? ident : 'journal';
  const pid = /^\d{1,10}$/.test(String(j._PID ?? j.SYSLOG_PID ?? '')) ? `[${j._PID ?? j.SYSLOG_PID}]` : '';
  const host = SAFE_HOST.test(String(j._HOSTNAME ?? '')) ? j._HOSTNAME : 'localhost';
  const prio = PRIORITY[Number(j.PRIORITY)] ?? null;
  stats.records += 1;
  // epoch e UTC por definicao: o fuso e explicito
  stats.with_tz = (stats.with_tz ?? 0) + 1;
  const message = `${host} ${program}${pid}: ${msg}`;
  // `line` e o texto da mensagem: um access log do nginx mandado ao journald
  // continua sendo lido como access log
  return makeEvent({ ts_ms: us / 1000, level: prio, message, line: msg.split('\n', 1)[0], file, line_no: lineNo, multiline: msg.includes('\n'), forged: forgedBy(j, ident) });
}

async function* iterateJournald(filePath, stats) {
  const file = basename(filePath);
  let lineNo = 0;
  for await (const lines of readLineBatches(filePath, stats)) {
    const out = [];
    for (const raw of lines) {
      lineNo += 1;
      stats.lines += 1;
      const ev = journalEvent(raw, file, lineNo, stats);
      if (ev) out.push(ev);
    }
    if (out.length) yield out;
  }
}

// ─────────────────────────────── generico ────────────────────────────────────

async function* iterateGeneric(filePath, stats, naiveOffsetMs = 0) {
  const file = basename(filePath);
  const hint = { last: -1 };
  let open = null;
  let lineNo = 0;
  const untimed = []; // fallback: arquivo sem timestamp nenhum

  const close = () => {
    if (!open) return null;
    const ev = makeEvent({ ts_ms: open.ts_ms, line: open.line, file, line_no: open.line_no, message: open.lines.length > 1 ? open.lines.join('\n').trimEnd() : open.lines[0], multiline: open.lines.length > 1 });
    open = null;
    return ev;
  };

  for await (const lines of readLineBatches(filePath, stats)) {
    const out = [];
    for (const raw of lines) {
      lineNo += 1;
      stats.lines += 1;
      const line = cleanLine(raw);
      if (!line || !line.trim()) continue;
      const t = findTimestamp(line, hint);
      if (t !== null) {
        const done = close();
        if (done) out.push(done);
        let ts_ms = t.ms;
        if (t.tz) stats.with_tz = (stats.with_tz ?? 0) + 1;
        else if (naiveOffsetMs) {
          ts_ms -= naiveOffsetMs;
          stats.tz_assumed = (stats.tz_assumed ?? 0) + 1;
        }
        open = { ts_ms, line, line_no: lineNo, lines: [stripTimestamp(line, t)] };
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
    if (out.length) yield out;
  }
  const last = close();
  if (last) yield [last];

  if (stats.records === 0 && untimed.length) {
    // nenhuma linha tem timestamp: a ordem do arquivo vira o tempo, e isso e declarado
    const base = statSync(filePath).mtimeMs;
    stats.preamble = 0;
    const out = [];
    for (const u of untimed) {
      stats.records += 1;
      stats.synthetic_timestamps = (stats.synthetic_timestamps ?? 0) + 1;
      out.push(makeEvent({ ts_ms: base + u.line_no, level: detectLevel(u.line), message: u.line, line: u.line, file, line_no: u.line_no }));
    }
    yield out;
  }
}

/**
 * Ponto unico de entrada: detecta o formato e devolve o gerador de LOTES de
 * eventos (arrays em ordem do arquivo). `stats` e preenchido durante o consumo.
 * `naiveOffsetMs`: fuso das linhas sem fuso (ver inferNaiveOffset); 0 = UTC.
 */
export async function openSource(filePath, { naiveOffsetMs = 0 } = {}) {
  const format = await detectFormat(filePath);
  const stats = { file: basename(filePath), format, lines: 0, records: 0, preamble: 0, orphans: 0, bytes_read: 0 };
  const batches = format === 'csv' ? iterateCsv(filePath, stats, naiveOffsetMs) : format === 'journald' ? iterateJournald(filePath, stats) : iterateGeneric(filePath, stats, naiveOffsetMs);
  return { format, stats, batches };
}

/**
 * Leitor LINHA A LINHA para o ao vivo (modo vigia): a mesma deteccao de data e a
 * mesma limpeza do lote, sem multilinha (log de seguranca e uma linha por fato)
 * e sem guardar nada. `startLine`: numero da primeira linha entregue — a
 * evidencia clicavel rele o arquivo por esse numero. Linha sem data devolve null.
 * `naiveOffset`: fuso da linha sem fuso, em ms (0 = UTC) ou funcao do instante
 * (o vigia passa hostOffsetMs: o arquivo e da propria maquina).
 */
export function createLineParser(file, { startLine = 0, format = 'texto', naiveOffset = 0 } = {}) {
  const hint = { last: -1 };
  let lineNo = startLine;
  const counts = { with_tz: 0, tz_assumed: 0 };
  // journald seguido em JSON: o mesmo leitor do arquivo exportado (confere _COMM)
  const jstats = { orphans: 0, records: 0 };
  const parse = (raw) => {
    lineNo += 1;
    if (format === 'journald') {
      const ev = journalEvent(raw, file, lineNo, jstats);
      if (ev) counts.with_tz += 1; // epoch: fuso explicito
      return ev;
    }
    const line = cleanLine(raw);
    if (!line || !line.trim()) return null;
    const t = findTimestamp(line, hint);
    if (t === null) return null;
    let ts_ms = t.ms;
    if (t.tz) counts.with_tz += 1;
    else {
      const off = typeof naiveOffset === 'function' ? naiveOffset(t.ms) : naiveOffset;
      if (off) {
        ts_ms -= off;
        counts.tz_assumed += 1;
      }
    }
    return makeEvent({ ts_ms, line, file, line_no: lineNo, message: stripTimestamp(line, t) });
  };
  parse.counts = counts;
  parse.reset = (n = 0) => {
    lineNo = n;
  };
  parse.lineNo = () => lineNo;
  return parse;
}

/** Conveniencia para teste e ferramenta de linha de comando: le o arquivo inteiro. */
export async function parseAnyFile(filePath) {
  const { stats, batches } = await openSource(filePath);
  const out = [];
  for await (const batch of batches) for (const ev of batch) out.push(ev);
  return { events: out, stats };
}
