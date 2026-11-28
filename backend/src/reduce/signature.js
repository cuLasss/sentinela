/**
 * Reducao por assinatura — o coracao do dashboard.
 *
 * Ideia: duas linhas de log que so diferem em PID, IP, timestamp ou UUID sao o
 * MESMO evento. Mascarando as partes variaveis chegamos num template ("assinatura")
 * e agrupamos por ele.
 *
 * A ORDEM das mascaras e o que faz isso funcionar ou nao. A primeira versao
 * mascarava numeros e caminhos antes das horas, e `23:31:00` era capturado pela
 * regex de IPv6; o timestamp do access log virava `<NUM><PATH><IPV6>` e cada linha
 * gerava uma assinatura diferente. Resultado: nenhuma assinatura casava com o
 * baseline e 299 de 300 eventos apareciam como "novos" — ou seja, o sinal de
 * novidade, que e o mais importante do bundle, estava inutilizado.
 *
 * Regra: do mais especifico pro mais generico, e horas SEMPRE antes de IPv6.
 */

import { normalizeEntities } from './classify.js';

const MASKS = [
  // 1. timestamps completos — cada formato que aparece de fato em /var/log
  [/\[\d{1,2}\/[A-Za-z]{3}\/\d{4}:\d{2}:\d{2}:\d{2}\s*[+-]\d{4}\]/g, '[<TS>]'], // access log combined
  [/\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?/g, '<TS>'], // ISO
  [/\b\d{4}\/\d{2}\/\d{2}[ T]\d{2}:\d{2}:\d{2}\b/g, '<TS>'], // nginx error
  [/\b[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b/g, '<TS>'], // syslog classico

  // 2. hora solta — OBRIGATORIAMENTE antes de IPv6, senao 23:31:00 vira <IPV6>
  [/\b\d{1,2}:\d{2}:\d{2}(?:[.,]\d+)?\b/g, '<TIME>'],

  // 3. identificadores
  [/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, '<UUID>'],
  [/\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b/g, '<IP>'],
  [/\b(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}\b/gi, '<IPV6>'],
  [/(?:^|\s)::[0-9a-f:]+\b/gi, ' <IPV6>'],
  [/\b0x[0-9a-f]+\b/gi, '<HEX>'],
  [/\b[0-9a-f]{16,}\b/gi, '<HEX>'],
  [/\b[\w.+-]+@[\w-]+\.[\w.-]+\b/g, '<EMAIL>'],

  // 4. vhost/host sai da assinatura — vira dimensao `unit`, nao texto. Deixar aqui
  //    fragmentava a mesma varredura em 5 grupos (um por site) e ainda arriscava
  //    ser cortado pelo limite de 300 chars, escondendo o dado do modelo.
  [/\b(host|server|server_name|vhost|upstream):\s*"?[\w.*:-]+"?/gi, '$1: <VHOST>'],

  // 5. requisicao HTTP entre aspas: preserva o metodo, descarta a URL variavel
  [/"([A-Z]{3,7})\s+\S+\s+(HTTP\/[\d.]+)"/g, '"$1 <URL> $2"'],
  // user agent inteiro e ruido puro pra causa raiz e fragmenta a assinatura
  [/"Mozilla\/[^"]*"/g, '"<UA>"'],

  // 6. genericos
  [/\b\d+(?:\.\d+)?\s*(?:[kmgt]i?b)\b/gi, '<SIZE>'],
  [/(?:\/[\w.@%+~-]+){2,}\/?/g, '<PATH>'],
  [/\b\d+(?:\.\d+)?\b/g, '<NUM>'],
];

const NOISE_PREFIX = /^(?:\[\s*<NUM>\s*\]\s*)+/;

export function signature(message) {
  // entidades semanticas (usuario) primeiro: o mascarador generico nao tem como
  // saber que "ali" e um nome de usuario e nao uma palavra qualquer
  let s = normalizeEntities(message);
  for (const [re, token] of MASKS) s = s.replace(re, token);
  return s.replace(NOISE_PREFIX, '').replace(/\s+/g, ' ').trim().slice(0, 300);
}

const SEVERITY_ORDER = ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug'];
export const severityRank = (s) => {
  const i = SEVERITY_ORDER.indexOf(s);
  return i === -1 ? SEVERITY_ORDER.length : i;
};

/**
 * Agrupa eventos normalizados por (assinatura + fonte + severidade).
 * Preserva a primeira mensagem literal do grupo — o modelo precisa de um exemplo
 * concreto, nao so do template mascarado.
 */
export function groupBySignature(events) {
  const groups = new Map();

  for (const ev of events) {
    const sig = ev.signature ?? signature(ev.message);
    // unit faz parte da chave: duas varreduras identicas em vhosts diferentes sao
    // dois fatos ("varreram o site A" e "varreram o site B"), nao um so
    const key = `${ev.source} ${ev.unit ?? ''} ${ev.severity} ${sig}`;
    const g = groups.get(key);

    if (!g) {
      groups.set(key, {
        ts: ev.ts,
        ts_last: ev.ts,
        source: ev.source,
        unit: ev.unit ?? null,
        severity: ev.severity,
        message: ev.message,
        signature: sig,
        event_type: ev.event_type ?? null,
        count: 1,
        baseline_count: null,
        novelty: null,
        pid: ev.pid ?? null,
      });
      continue;
    }

    g.count += 1;
    if (ev.ts < g.ts) {
      g.ts = ev.ts;
      g.message = ev.message; // mensagem representativa = a primeira do grupo
    }
    if (ev.ts > g.ts_last) g.ts_last = ev.ts;
  }

  return [...groups.values()];
}

/**
 * Compara a janela do incidente com a janela de baseline e marca o que e NOVO.
 *
 * Este passo e o que separa "aqui estao 40 erros" de "estes 3 nunca tinham
 * acontecido antes". Numa maquina com 51 dias de uptime praticamente todo erro
 * recorrente e ruido de fundo; o sinal esta no delta.
 */
export function scoreNovelty(windowGroups, baselineGroups) {
  const base = new Map();
  for (const g of baselineGroups) {
    base.set(g.signature, (base.get(g.signature) ?? 0) + g.count);
  }

  for (const g of windowGroups) {
    const seen = base.get(g.signature) ?? 0;
    g.baseline_count = seen;
    if (seen === 0) {
      g.novelty = 1; // nunca visto no baseline
    } else {
      const ratio = g.count / seen;
      g.novelty = Number(Math.min(1, Math.max(0, (ratio - 1) / 4)).toFixed(3));
    }
  }
  return windowGroups;
}

/**
 * Ranqueia e corta pro orcamento de eventos.
 * Prioridade: severidade > novidade > volume. Severidade >= err nunca e cortada
 * antes do resto.
 */
export function rank(groups, { limit = 300 } = {}) {
  const scored = groups.map((g) => {
    const sevScore = Math.max(0, 8 - severityRank(g.severity)) / 8;
    const novelty = g.novelty ?? 0.5;
    const volume = Math.min(1, Math.log10(g.count + 1) / 3);
    return { g, score: sevScore * 0.5 + novelty * 0.35 + volume * 0.15 };
  });

  scored.sort((a, b) => b.score - a.score);

  const errRank = severityRank('err');
  const critical = scored.filter((s) => severityRank(s.g.severity) <= errRank);
  const rest = scored.filter((s) => severityRank(s.g.severity) > errRank);

  const kept = [...critical, ...rest].slice(0, limit).map((s) => s.g);
  // devolve em ordem cronologica: o agente monta timeline, nao ranking
  kept.sort((a, b) => (a.ts < b.ts ? -1 : a.ts > b.ts ? 1 : 0));

  return { events: kept, dropped: Math.max(0, groups.length - kept.length) };
}
