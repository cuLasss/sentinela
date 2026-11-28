import test from 'node:test';
import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

/**
 * Guarda de produto: o Sentinela e uma ferramenta de seguranca. Vocabulario de
 * outro dominio (chao de fabrica) ou identificador de terceiro no codigo, na
 * interface ou nas regras e regressao — este teste falha se algum voltar.
 */
const PROIBIDO = /pallet|\bmoby\b|\bPLC\b|\bRFID\b|Fpt\.|\bTDS\b|handshake de libera|planta industrial|planta de|\bISR\b|\bPMS\b|\bMES\b|Siemens|Betim|Stellantis|\bFiat\b|\bscrap\b/;

async function* arquivos(dir) {
  for (const e of await readdir(dir, { withFileTypes: true })) {
    if (e.name === 'node_modules' || e.name === 'dist') continue;
    const p = join(dir, e.name);
    if (e.isDirectory()) yield* arquivos(p);
    else if (/\.(js|jsx|mjs|json|ya?ml|md|css|html)$/.test(e.name)) yield p;
  }
}

for (const [nome, rel] of [
  ['backend', '../src/'],
  ['frontend', '../../frontend/src/'],
  ['regras da Guarda', '../rules/'],
]) {
  test(`${nome} sem vocabulario industrial nem identificador de terceiros`, async () => {
    const raiz = fileURLToPath(new URL(rel, import.meta.url));
    const achados = [];
    for await (const p of arquivos(raiz)) {
      const linhas = (await readFile(p, 'utf8')).split('\n');
      linhas.forEach((l, i) => {
        if (PROIBIDO.test(l)) achados.push(`${p.slice(raiz.length)}:${i + 1}: ${l.trim().slice(0, 100)}`);
      });
    }
    assert.deepEqual(achados, []);
  });
}
