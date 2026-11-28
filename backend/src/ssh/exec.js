import { randomBytes } from 'node:crypto';

/**
 * Execucao de comandos sobre a sessao SSH.
 *
 * BATCHED: abrir um canal exec por metrica custa um round-trip cada. Com poll de
 * 4s e 7 metricas isso seriam ~2 execs/s numa VPS de 1 vCPU. Um exec so.
 *
 * BASE64: a primeira versao delimitava a saida com um separador em texto puro e
 * fazia split. Quebrou de imediato — o probe `ps aux` capturou o proprio comando
 * do coletor, que continha os separadores, e o parser se picotou. Qualquer
 * separador pode aparecer no conteudo de um log. Codificando a saida de cada probe
 * em base64, o alfabeto da saida e disjunto do delimitador por construcao, e nao
 * por sorte. De quebra fica binary-safe: log com UTF-8 cortado no meio ou byte
 * nulo nao derruba o parse.
 *
 * RETRY COM RECONEXAO: o servidor de teste derrubou a conexao no meio de uma
 * coleta e uma fonte inteira voltou vazia com "Not connected" — numa demo isso e
 * a diferenca entre funcionar e nao. Falha de transporte agora reconecta e tenta
 * de novo uma vez; falha do comando em si nao, porque repetir nao ajudaria.
 */

const B64 = "base64 2>/dev/null | tr -d '\\n'";
const TRANSPORT_ERROR = /Not connected|ECONNRESET|EPIPE|Channel open failure|no response from server|socket hang up|closed by remote/i;

export function buildBatch(probes) {
  const marker = `X${randomBytes(9).toString('hex')}X`;
  const parts = Object.entries(probes).map(
    ([key, cmd]) => `printf '%s ' '${marker}${key}'; { ${cmd}; } 2>/dev/null | ${B64}; printf '\\n'`
  );
  return { script: parts.join('; '), marker };
}

export function parseBatch(stdout, marker) {
  const out = {};
  for (const line of stdout.split('\n')) {
    if (!line.startsWith(marker)) continue;
    const sp = line.indexOf(' ');
    if (sp === -1) continue;
    const key = line.slice(marker.length, sp);
    const payload = line.slice(sp + 1).trim();
    out[key] = payload ? Buffer.from(payload, 'base64').toString('utf8') : '';
  }
  return out;
}

/** Roda um objeto de probes e devolve { chave: saidaEmTexto }. */
export async function runProbes(target, probes, { timeoutMs = 30000 } = {}) {
  const { script, marker } = buildBatch(probes);
  const raw = await execRaw(target, script, { timeoutMs });
  return parseBatch(raw, marker);
}

/**
 * Um comando cru. Use quando a saida ja e grande e nao vale o overhead do batch.
 * `target` pode ser uma SshSession (permite reconexao) ou um Client cru do ssh2.
 */
export async function execRaw(target, command, opts = {}) {
  const session = target?.conn ? target : null;
  const conn = session ? session.conn : target;

  try {
    return await execOnce(conn, command, opts);
  } catch (err) {
    if (!session || !TRANSPORT_ERROR.test(String(err?.message ?? err))) throw err;
    const fresh = await session.reconnect();
    return execOnce(fresh, command, opts);
  }
}

function execOnce(conn, command, { timeoutMs = 60000, maxBytes = 32 * 1024 * 1024 } = {}) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const done = (fn, arg) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn(arg);
    };
    const timer = setTimeout(
      () => done(reject, new Error(`Timeout de ${timeoutMs}ms no comando SSH`)),
      timeoutMs
    );

    let stream;
    try {
      conn.exec(command, (err, s) => {
        if (err) return done(reject, err);
        stream = s;

        const chunks = [];
        let bytes = 0;
        let truncated = false;

        s.on('data', (d) => {
          bytes += d.length;
          if (bytes > maxBytes) {
            // corta em vez de estourar a heap do backend com um journal de 1 GB
            truncated = true;
            s.close();
            return;
          }
          chunks.push(d);
        });
        // stderr ja foi redirecionado nos probes; aqui so evitamos travar o fluxo
        s.stderr.on('data', () => {});
        s.on('close', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          done(resolve, truncated ? `${text}\n__TRUNCATED__` : text);
        });
        s.on('error', (e) => done(reject, e));
      });
    } catch (err) {
      // ssh2 lanca sincronamente quando a conexao ja morreu
      done(reject, err);
    }
  });
}
