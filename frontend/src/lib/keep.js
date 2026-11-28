import { useSyncExternalStore } from 'react';

/**
 * Estado que sobrevive a troca de pagina dentro do site: ir do teste para a analise
 * completa (ou do laboratorio para o caso) e voltar nao recomeca nada. Fica so na
 * memoria desta aba; recarregar a pagina comeca do zero, de proposito.
 *
 * Quem escreve pode nem estar mais na tela (uma analise que termina depois de a
 * pessoa sair, um relatorio ainda chegando): a escrita vai para a loja, e quem
 * voltar ja encontra o resultado.
 */
export function createStore(init) {
  let value = typeof init === 'function' ? init() : init;
  const subs = new Set();
  const store = {
    used: Date.now(),
    written: 0,
    get: () => value,
    set(update) {
      const next = typeof update === 'function' ? update(value) : update;
      if (Object.is(next, value)) return;
      value = next;
      store.written = store.used = Date.now();
      for (const f of [...subs]) f();
    },
    subscribe(f) {
      subs.add(f);
      return () => subs.delete(f);
    },
    watched: () => subs.size > 0,
  };
  return store;
}

export const useStore = (store) => useSyncExternalStore(store.subscribe, store.get);

/*
 * Lojas por nome, em grupos ("analise:<id>:aba" pertence ao grupo "analise:<id>").
 * Passando do teto de grupos, sai o grupo usado ha mais tempo, inteiro, e so se
 * ninguem o olha e nada escreve nele ha 2 min (um relatorio ainda chegando nao perde
 * o destino). O teste da pagina inicial nunca sai: e um so, e pequeno.
 */
const named = new Map();
const MAX_GROUPS = 16;
const BUSY_MS = 120_000;
const PINNED = new Set(['teste']);
const groupOf = (key) => key.slice(0, Math.max(0, key.lastIndexOf(':'))) || key;

function evict(keepGroup) {
  const now = Date.now();
  const groups = new Map();
  for (const [k, s] of named) {
    const g = groupOf(k);
    const x = groups.get(g) ?? { used: 0, keys: [], idle: true };
    x.used = Math.max(x.used, s.used);
    x.keys.push(k);
    if (s.watched() || now - s.written < BUSY_MS) x.idle = false;
    groups.set(g, x);
  }
  if (groups.size <= MAX_GROUPS) return;
  const victims = [...groups].filter(([g, x]) => x.idle && g !== keepGroup && !PINNED.has(g)).sort((a, b) => a[1].used - b[1].used);
  let left = groups.size;
  for (const [, x] of victims) {
    if (left <= MAX_GROUPS) break;
    for (const k of x.keys) named.delete(k);
    left -= 1;
  }
}

export function kept(key, init) {
  let s = named.get(key);
  if (s) {
    s.used = Date.now();
    return s;
  }
  s = createStore(init);
  named.set(key, s);
  evict(groupOf(key));
  return s;
}

/** Como useState, mas guardado pelo nome: volta igual quando a pagina monta de novo. */
export function useKept(key, init) {
  const s = kept(key, init);
  return [useStore(s), s.set];
}
