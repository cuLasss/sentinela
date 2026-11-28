/**
 * Parser do trace industrial/PMS (Fpt.Srs.*) — etapa 2 do pipeline, primeira metade.
 *
 * Formato (SDD §2.1): cabecalho de ~7 linhas, depois registros delimitados por `|`:
 *
 *   Date & Time | Trace Type | Thread | Message | Method Name | Computer | User
 *
 * A regra que decide tudo: um registro COMECA numa linha que casa
 * `dd/MM/yyyy HH:mm:ss.ffff |`. Toda linha que nao casa e CONTINUACAO do campo
 * Message do registro anterior — e assim que os stack traces .NET entram. E as
 * tres colunas finais (Method | Computer | User) aparecem no fim da ULTIMA linha
 * do bloco, nao da primeira.
 *
 * Quem parseia linha a linha gera ~8 orfaos por excecao e perde o Method Name de
 * todo Error — que e exatamente o campo que aponta o MobyDevice.Write.
 *
 * Outra pegadinha medida nos dados: as linhas NAO estao ordenadas por timestamp.
 * Sao 6 worker threads escrevendo no mesmo trace server, e linhas vizinhas chegam
 * com alguns ms de inversao (01:10:02.9166 depois de .9176 no arquivo real).
 * Por isso o parse devolve o arquivo inteiro ORDENADO por ts antes de qualquer
 * segmentacao de sessao.
 */

import { createReadStream } from 'node:fs';
import { createInterface } from 'node:readline';
import { basename } from 'node:path';

const RECORD_RE = /^(\d{2})\/(\d{2})\/(\d{4}) (\d{2}):(\d{2}):(\d{2})\.(\d{4})\s*\|/;

// Trace Type → vocabulario syslog que o redutor ja usa (severityRank)
const LEVEL = new Map([
  ['information', 'info'],
  ['verbose', 'debug'],
  ['warning', 'warning'],
  ['error', 'err'],
]);

/**
 * Tenta extrair `| method | computer | user` do FIM de uma linha.
 * Valida o campo do meio (computer) como hostname simples — se nao parecer um,
 * a linha nao carrega o rodape e fica inteira como mensagem.
 */
function splitTail(line) {
  const i3 = line.lastIndexOf('|');
  if (i3 === -1) return null;
  const i2 = line.lastIndexOf('|', i3 - 1);
  if (i2 === -1) return null;
  const i1 = line.lastIndexOf('|', i2 - 1);
  if (i1 === -1) return null;

  const computer = line.slice(i2 + 1, i3).trim();
  if (!/^[A-Za-z0-9_-]{2,32}$/.test(computer)) return null;

  return {
    head: line.slice(0, i1),
    method: line.slice(i1 + 1, i2).trim() || null,
    computer,
    user: line.slice(i3 + 1).trim() || null,
  };
}

/** dd/MM/yyyy + frac de 4 digitos → epoch ms (float, decimo de ms preservado). */
function toEpochMs(m) {
  const [, dd, MM, yyyy, hh, mi, ss, frac] = m;
  return (
    Date.UTC(+yyyy, +MM - 1, +dd, +hh, +mi, +ss) + Number(frac) / 10
  );
}

const STATION_RE = /Station(?:\s*=\s*\[?|\s+with\s+Id:\[)(\d+)\]?/;
const DEVICE_RE = /\b(?:Plc|PLC|Moby)\s*(?:=|Name\s*=)\s*\[([^\]]+)\]/;
const EXCEPTION_RE = /(?:^|[\s(])((?:[A-Za-z_]\w*\.)+\w*(?:Exception|Fault))\b/;
const STACK_RE = /^\s+at\s+(Fpt\.[^\s(]+)/m;

function closeRecord(rec, lines) {
  // o rodape (method/computer/user) vive na ULTIMA linha do bloco
  const last = lines[lines.length - 1];
  const tail = splitTail(last);
  if (tail) lines[lines.length - 1] = tail.head;

  const message = lines.join('\n').trimEnd();

  return {
    ts_ms: rec.ts_ms,
    ts: new Date(Math.floor(rec.ts_ms)).toISOString().replace('Z', ''),
    level: rec.level,
    thread: rec.thread,
    service: rec.service,
    message,
    method: tail?.method ?? null,
    host: tail?.computer ?? null,
    user: tail?.user ?? null,
    station: STATION_RE.exec(message)?.[1] ?? null,
    device: DEVICE_RE.exec(message)?.[1] ?? null,
    exception: rec.level === 'err' ? (EXCEPTION_RE.exec(message)?.[1] ?? null) : null,
    stack_head: rec.level === 'err' ? (STACK_RE.exec(message)?.[1] ?? null) : null,
    raw_ref: { file: rec.file, line_no: rec.line_no },
    multiline: lines.length > 1,
  };
}

/**
 * Le UM arquivo de trace e devolve os eventos ordenados por timestamp.
 *
 * Um arquivo tem ~2 MB / ~8k linhas — cabe em memoria com folga. O que NAO cabe
 * e o lote (373 MB); quem processa o lote e o chamador, um arquivo por vez, em
 * ordem cronologica, descartando os eventos assim que reduz (SDD §7).
 */
// Fpt.Srs.<Servico>.GSE.Assembly.Main.Release <data>.txt → "Moby.CommunicationService"
// O lote zipado traz os traces do servico de comunicacao com o MOBY e com o PLC
// alem do ciclo; na sessao eles se intercalam por tempo, e saber de qual servico
// veio cada linha e o que faz a correlacao entre sistemas ser legivel.
const SERVICE_RE = /^Fpt\.Srs\.(.+?)\.GSE\./;

export async function parseTraceFile(filePath) {
  const file = basename(filePath);
  const service = SERVICE_RE.exec(file)?.[1] ?? null;
  const events = [];
  const stats = { file, service, lines: 0, records: 0, preamble: 0, orphans: 0 };

  let open = null; // registro em montagem
  let openLines = null;

  const rl = createInterface({
    input: createReadStream(filePath),
    crlfDelay: Infinity,
  });

  let lineNo = 0;
  for await (const line of rl) {
    lineNo += 1;
    stats.lines += 1;

    const m = RECORD_RE.exec(line);
    if (m) {
      if (open) events.push(closeRecord(open, openLines));

      // primeiros 3 campos nunca contem `|`; o resto e o inicio da mensagem
      const i1 = line.indexOf('|');
      const i2 = line.indexOf('|', i1 + 1);
      const i3 = line.indexOf('|', i2 + 1);

      open = {
        ts_ms: toEpochMs(m),
        level: LEVEL.get(line.slice(i1 + 1, i2).trim().toLowerCase()) ?? 'info',
        thread: line.slice(i2 + 1, i3).trim(),
        file,
        service,
        line_no: lineNo,
      };
      openLines = [line.slice(i3 + 1)];
      stats.records += 1;
      continue;
    }

    if (open) {
      // continuacao: stack trace ou mensagem multilinhas
      openLines.push(line);
    } else if (stats.records === 0) {
      // cabecalho do trace server, antes do primeiro registro
      stats.preamble += 1;
    } else {
      // linha solta depois de registros — nao deveria existir; reportar, nao esconder
      stats.orphans += 1;
    }
  }
  if (open) events.push(closeRecord(open, openLines));

  // sort ESTAVEL por ts: threads concorrentes invertem linhas vizinhas por ~ms
  events.sort((a, b) => a.ts_ms - b.ts_ms);

  return { events, stats };
}

/**
 * Ordena os arquivos do lote pela data no NOME (rotacao a 2000 KB / meia-noite).
 * Processar em ordem cronologica e o que permite tratar o lote como um stream
 * continuo — fronteira de arquivo NAO e fronteira de sessao (SDD §5.1).
 */
const FILE_TS_RE = /(\d{4})-(\d{2})-(\d{2}) (\d{2})\.(\d{2})\.(\d{2})\.(\d{4})/;

export function sortTraceFiles(paths) {
  const key = (p) => {
    const m = FILE_TS_RE.exec(basename(p));
    if (!m) return 0;
    const [, y, mo, d, h, mi, s, f] = m;
    return Date.UTC(+y, +mo - 1, +d, +h, +mi, +s) + Number(f) / 10;
  };
  return [...paths].sort((a, b) => key(a) - key(b));
}
