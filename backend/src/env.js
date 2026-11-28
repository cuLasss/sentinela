/**
 * Carrega backend/.env.local no ambiente do processo — SEM sobrescrever o que
 * ja veio de fora (pm2 --update-env, export, variavel da CI).
 *
 * Ate aqui so os scripts de teste liam o arquivo; o servidor passou a precisar
 * dele por causa do MONGODB_URI (memoria de casos). Importado primeiro em
 * server.js, antes de qualquer modulo que leia process.env.
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export function loadEnvLocal(path = fileURLToPath(new URL('../.env.local', import.meta.url))) {
  let text;
  try {
    text = readFileSync(path, 'utf8');
  } catch {
    return 0;
  }
  let n = 0;
  for (const line of text.split('\n')) {
    if (line.trim().startsWith('#')) continue;
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/.exec(line);
    if (!m || process.env[m[1]] !== undefined) continue;
    process.env[m[1]] = m[2].replace(/^(["'])(.*)\1$/, '$2');
    n += 1;
  }
  return n;
}

loadEnvLocal();
