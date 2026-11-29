/**
 * SEGUIR O LOG — o "tail -F" do modo vigia.
 *
 * Le so o que foi acrescentado desde a ultima volta, aguenta rotacao (o
 * logrotate troca o arquivo: inode novo ou tamanho menor → recomeca do inicio
 * do novo) e nunca segura o arquivo aberto entre as voltas. Cada lote sai com o
 * numero ABSOLUTO da primeira linha: a evidencia clicavel rele o arquivo por ele.
 * Depois de uma rotacao, o arquivo novo ganha outro nome de evidencia
 * ("auth.log#2"): a linha 40 do arquivo de ontem nunca e confundida com a 40 do de hoje.
 *
 * Sem /var/log/auth.log (Debian 12+ so com journald), segue o journalctl em JSON:
 * o leitor confere _COMM/_EXE e marca a linha forjada ("logger -t sshd").
 */

import { open, stat } from 'node:fs/promises';
import { createReadStream } from 'node:fs';
import { StringDecoder } from 'node:string_decoder';
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { basename } from 'node:path';

const CHUNK = 1 << 20; // 1 MB por leitura

/** Quebras de linha ate `end`: o numero da linha onde a leitura comeca. */
async function countLines(path, end) {
  if (end <= 0) return 0;
  let n = 0;
  for await (const chunk of createReadStream(path, { start: 0, end: end - 1, highWaterMark: CHUNK })) {
    for (let i = chunk.indexOf(10); i !== -1; i = chunk.indexOf(10, i + 1)) n += 1;
  }
  return n;
}

/**
 * Segue um arquivo. `backfillBytes`: quanto do fim ja existente ler ao comecar
 * (contexto: a forca bruta que comecou antes do Sentinela ligar).
 */
export function followFile(path, { onLines, backfillBytes = 4 << 20, pollMs = 1_000, name = basename(path) } = {}) {
  const stats = { source: path, file: name, kind: 'arquivo', lines: 0, bytes: 0, rotations: 0, error: null, last_read: null };
  const fileName = () => (stats.rotations ? `${name}#${stats.rotations + 1}` : name);
  let decoder = new StringDecoder('utf8');
  let rest = '';
  let position = 0;
  let ino = null;
  let lineNo = 0;
  let timer = null;
  let busy = false;
  let stopped = false;

  async function init() {
    const s = await stat(path);
    ino = s.ino;
    let start = Math.max(0, s.size - backfillBytes);
    if (start > 0) {
      // comeca no inicio de uma linha, nunca no meio
      const fh = await open(path, 'r');
      try {
        const buf = Buffer.alloc(Math.min(64 * 1024, s.size - start));
        const { bytesRead } = await fh.read(buf, 0, buf.length, start);
        const nl = buf.subarray(0, bytesRead).indexOf(10);
        start = nl === -1 ? s.size : start + nl + 1;
      } finally {
        await fh.close();
      }
    }
    lineNo = await countLines(path, start);
    position = start;
  }

  async function poll() {
    if (busy || stopped) return;
    busy = true;
    try {
      let s;
      try {
        s = await stat(path);
      } catch (err) {
        stats.error = `arquivo indisponível (${err.code ?? err.message})`;
        return;
      }
      if (ino !== null && (s.ino !== ino || s.size < position)) {
        // rotacao ou truncamento: o arquivo de agora e outro — recomeca do inicio
        stats.rotations += 1;
        ino = s.ino;
        position = 0;
        lineNo = 0;
        rest = '';
        decoder = new StringDecoder('utf8');
      }
      if (ino === null) ino = s.ino;
      if (s.size > position) {
        const fh = await open(path, 'r');
        try {
          while (position < s.size && !stopped) {
            const len = Math.min(CHUNK, s.size - position);
            const buf = Buffer.alloc(len);
            const { bytesRead } = await fh.read(buf, 0, len, position);
            if (!bytesRead) break;
            position += bytesRead;
            stats.bytes += bytesRead;
            const parts = (rest + decoder.write(buf.subarray(0, bytesRead))).split('\n');
            rest = parts.pop();
            if (parts.length) {
              const firstLine = lineNo + 1;
              lineNo += parts.length;
              stats.lines += parts.length;
              onLines(parts, { file: fileName(), firstLine, source: path, generation: stats.rotations });
            }
          }
        } finally {
          await fh.close();
        }
      }
      stats.error = null;
      stats.last_read = new Date().toISOString();
    } catch (err) {
      stats.error = err.message;
    } finally {
      busy = false;
    }
  }

  const ready = init()
    .catch((err) => {
      stats.error = `não deu para abrir (${err.code ?? err.message})`;
    })
    .then(poll)
    .then(() => {
      if (!stopped) timer = setInterval(poll, pollMs);
    });
  return {
    stats,
    ready,
    poll,
    stop() {
      stopped = true;
      clearInterval(timer);
    },
  };
}

/** Segue o journald (distros sem auth.log). As linhas tambem ficam em `memory` para a evidencia. */
export function followJournal({ onLines, since = '6 hours ago', memory = null, maxMemory = 50_000 } = {}) {
  const stats = { source: 'journalctl', file: 'journald', kind: 'journald', lines: 0, bytes: 0, rotations: 0, error: null, last_read: null };
  let lineNo = 0;
  let stopped = false;
  // JSON e nao texto: o texto mostra so o nome que a linha DIZ ter ("logger -t sshd"
  // vira sshd); o JSON traz _COMM/_EXE, gravados pelo journald a partir do processo
  // de verdade. Poucos campos: a memoria de evidencia guarda dezenas de milhares
  const fields = 'MESSAGE,PRIORITY,SYSLOG_IDENTIFIER,SYSLOG_PID,_PID,_HOSTNAME,_COMM,_EXE,_UID';
  const child = spawn('journalctl', ['-f', '-q', '--no-pager', '-o', 'json', `--output-fields=${fields}`, '--since', since], { stdio: ['ignore', 'pipe', 'pipe'] });
  child.on('error', (err) => {
    stats.error = `journalctl indisponível (${err.code ?? err.message})`;
  });
  child.stderr.on('data', (d) => {
    stats.error = String(d).trim().slice(0, 200);
  });
  const rl = createInterface({ input: child.stdout, crlfDelay: Infinity });
  let batch = [];
  let first = 1;
  const flush = () => {
    if (!batch.length) return;
    onLines(batch, { file: 'journald', firstLine: first });
    batch = [];
  };
  rl.on('line', (line) => {
    lineNo += 1;
    stats.lines += 1;
    stats.bytes += line.length + 1;
    stats.last_read = new Date().toISOString();
    if (memory) {
      memory.set(lineNo, line);
      if (memory.size > maxMemory) memory.delete(memory.keys().next().value);
    }
    if (!batch.length) first = lineNo;
    batch.push(line);
    if (batch.length >= 2_000) flush();
  });
  const timer = setInterval(flush, 500);
  // o journalctl despeja o historico de uma vez: "pronto" quando ele para de despejar
  const ready = new Promise((resolve) => {
    let last = -1;
    const check = setInterval(() => {
      if (stopped || stats.lines === last || stats.error) {
        clearInterval(check);
        flush();
        resolve();
      }
      last = stats.lines;
    }, 1_500);
  });
  return {
    stats,
    ready,
    stop() {
      stopped = true;
      clearInterval(timer);
      rl.close();
      child.kill();
    },
  };
}
