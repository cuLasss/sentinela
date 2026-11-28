/**
 * O segredo desta instalacao: SENTINELA_SECRET ou um aleatorio de 32 bytes
 * criado na primeira vez em SENTINELA_DATA/.secret (0600). Cada uso deriva a
 * propria chave (cifra dos perfis SSH, assinatura dos links de resultado):
 * uma chave vazada de um uso nao serve para o outro.
 */

import { readFileSync, writeFileSync, mkdirSync, renameSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';

export const DATA_DIR = process.env.SENTINELA_DATA ?? fileURLToPath(new URL('../../data/', import.meta.url));
const SECRET_FILE = join(DATA_DIR, '.secret');

let secret = null;

const MIN_ENV = 16;
const read = () => {
  try {
    return readFileSync(SECRET_FILE, 'utf8').trim();
  } catch {
    return '';
  }
};

export function appSecret() {
  if (secret) return secret;
  const env = process.env.SENTINELA_SECRET;
  if (env) {
    if (env.length < MIN_ENV) throw new Error(`SENTINELA_SECRET curto demais: use pelo menos ${MIN_ENV} caracteres`);
    return (secret = env);
  }
  mkdirSync(DATA_DIR, { recursive: true });
  // arquivo ausente, vazio ou cortado (queda no meio da gravacao): gera de novo.
  // Grava num temporario e renomeia: quem le nunca ve um segredo pela metade
  if (read().length < 64) {
    const tmp = `${SECRET_FILE}.${process.pid}.tmp`;
    writeFileSync(tmp, randomBytes(32).toString('hex'), { mode: 0o600 });
    // outro processo ganhou a corrida: vale o dele, e o temporario vai embora
    if (read().length < 64) renameSync(tmp, SECRET_FILE);
    else rmSync(tmp, { force: true });
  }
  const s = read();
  if (s.length < 64) throw new Error('Não foi possível criar o segredo desta instalação');
  return (secret = s);
}
