/**
 * O segredo desta instalacao: SENTINELA_SECRET ou um aleatorio de 32 bytes
 * criado na primeira vez em SENTINELA_DATA/.secret (0600). Cada uso deriva a
 * propria chave (cifra dos perfis SSH, assinatura dos links de resultado):
 * uma chave vazada de um uso nao serve para o outro.
 */

import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';

export const DATA_DIR = process.env.SENTINELA_DATA ?? fileURLToPath(new URL('../../data/', import.meta.url));
const SECRET_FILE = join(DATA_DIR, '.secret');

let secret = null;

export function appSecret() {
  if (secret) return secret;
  if (process.env.SENTINELA_SECRET) return (secret = process.env.SENTINELA_SECRET);
  mkdirSync(DATA_DIR, { recursive: true });
  if (!existsSync(SECRET_FILE)) {
    try {
      // 'wx': dois processos ao mesmo tempo nao sobrescrevem o segredo um do outro
      writeFileSync(SECRET_FILE, randomBytes(32).toString('hex'), { mode: 0o600, flag: 'wx' });
    } catch (err) {
      if (err.code !== 'EEXIST') throw err;
    }
  }
  return (secret = readFileSync(SECRET_FILE, 'utf8').trim());
}
