/**
 * MOTOR — o mesmo pipeline para o lote (upload) e para o ao vivo (laboratorio,
 * modo vigia).
 *
 *   feed(ev)  normaliza um evento ja parseado e alimenta todos os indices e a
 *             Guarda, em streaming (nada e guardado alem do que cada indice retem)
 *   result()  monta o resultado completo SEM destruir o estado: o ao vivo tira
 *             "fotos" enquanto as linhas chegam; o lote chama uma vez, no fim,
 *             com final=true
 *
 * Um motor so, de proposito: o que o jurado ve no laboratorio ao vivo e
 * exatamente o que o upload produziria com as mesmas linhas.
 */

import { createBurstSessionizer, createSignatureIndex } from './sessionize.js';
import { normalizeEvent, isSensitivePath, STAGES } from '../security/normalize.js';
import { createActorIndex } from '../security/entities.js';
import { createLoginTracker } from '../security/logins.js';
import { createGuard } from '../security/guard.js';

const NOT_SECURITY = new Set(['web', 'sistema', 'operacional', 'ruido']);
const iso = (ms) => (Number.isFinite(ms) ? new Date(Math.floor(ms)).toISOString() : null);
// login por chave: a senha adivinhada por robo nao abre esse tipo de sessao
const KEY_METHODS = new Set(['publickey', 'hostbased', 'gssapi-with-mic']);

export function createEngine(rules) {
  const index = createSignatureIndex();
  const actors = createActorIndex();
  const logins = createLoginTracker();
  const bursts = createBurstSessionizer();
  const guard = createGuard(rules);
  const counts = { by_family: {}, by_stage: {}, by_type: {}, web_requests: 0, web_status: { '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0 }, injections: 0 };
  const notable = [];
  const injections = [];
  // "pagina padrao": tamanho de resposta 200 dado a caminhos que nao existem
  // (/.env, /wp-login.php...). Tres caminhos assim com o MESMO tamanho = o site
  // devolve a mesma pagina para tudo (SPA), e 200 deixa de provar execucao
  const fallbackSizes = new Map(); // bytes → caminhos distintos
  const kinds = new Map(); // arquivo → { syslog, web, outro }: rotulo da fonte na tela
  let first = Infinity;
  let last = -Infinity;
  let n = 0;
  let security = 0;

  function feed(ev) {
    normalizeEvent(ev);
    n += 1;
    let k = kinds.get(ev.raw_ref.file);
    if (!k) kinds.set(ev.raw_ref.file, (k = { syslog: 0, web: 0, outro: 0 }));
    k[ev.kind] = (k[ev.kind] ?? 0) + 1;
    if (ev.ts_ms < first) first = ev.ts_ms;
    if (ev.ts_ms > last) last = ev.ts_ms;
    if (ev.family) {
      counts.by_family[ev.family] = (counts.by_family[ev.family] ?? 0) + 1;
      if (!NOT_SECURITY.has(ev.family)) security += 1;
    }
    if (ev.stage) counts.by_stage[ev.stage] = (counts.by_stage[ev.stage] ?? 0) + 1;
    if (ev.event_type) counts.by_type[ev.event_type] = (counts.by_type[ev.event_type] ?? 0) + 1;
    if (ev.kind === 'web') {
      counts.web_requests += 1;
      const h = ev.http;
      if (h.status >= 200 && h.status < 300 && h.bytes >= 200 && ev.event_type !== 'web.request' && ev.event_type !== 'web.crawler' && isSensitivePath(h.path)) {
        let paths = fallbackSizes.get(h.bytes);
        if (!paths && fallbackSizes.size < 2_000) fallbackSizes.set(h.bytes, (paths = new Set()));
        if (paths && paths.size < 10) paths.add(h.path.split('?')[0]);
      }
    }
    if (ev.injection) {
      counts.injections += 1;
      if (injections.length < 50) injections.push(ev);
    }
    // trafego web comum nao vira assinatura: e volume, nao sinal (a contagem
    // por status fica em totals); o indice guarda o que interessa a seguranca
    if (ev.event_type === 'web.request' || ev.event_type === 'web.crawler') counts.web_status[ev.http.status >= 500 ? '5xx' : ev.http.status >= 400 ? '4xx' : ev.http.status >= 300 ? '3xx' : '2xx'] += 1;
    else index.feed(ev);
    actors.feed(ev);
    logins.feed(ev);
    // a Guarda roda DEPOIS dos logins: o evento ja sabe a que sessao pertence
    guard.feed(ev);
    if (!ev.family || ev.family === 'operacional') bursts.feed(ev);
    if (ev.level === 'err' && ev.family && ev.family !== 'operacional' && notable.length < 300) notable.push(ev);
    return ev;
  }

  /**
   * `lines`: contagens do leitor (linhas, registros, orfas, fuso...) que o motor
   * nao enxerga. `final`: fecha as rajadas abertas (so o lote, uma vez).
   */
  function result({ lines = {}, sources = [], final = false } = {}) {
    // a Guarda fecha primeiro: IP com ACESSO provado num caso e invasor, mesmo
    // sem nenhuma falha de senha (ex.: quem entra pela porta dos fundos criada
    // antes). So estar no caso nao basta: robo que tentou e falhou nao "invadiu"
    const catchAll = new Set([...fallbackSizes].filter(([, paths]) => paths.size >= 3).map(([bytes]) => bytes));
    const loginsRes = logins.end();
    // sessao por chave de um IP que nao fez nada hostil no lote: o que a Guarda
    // achar ali sobe no maximo ate o teto da regra (rotina de administrador)
    const cleanLogins = new Set();
    for (const s of loginsRes.sessions) {
      s.clean = KEY_METHODS.has(s.method) && Boolean(s.ip) && actors.quiet(s.ip);
      if (s.clean) cleanLogins.add(s.id);
    }
    // sessao com comando suspeito: pos-invasao, o que confirma a forca bruta de
    // ritmo humano que entrou nela
    const busyLogins = new Set(loginsRes.sessions.filter((s) => s.suspicious > 0).map((s) => s.id));
    const g = guard.end({ catchAll, cleanLogins, busyLogins, browsed: actors.browsed });
    // as fases do caso incluem o que foi feito DENTRO das sessoes do invasor,
    // nao so o que disparou regra (um "id" de reconhecimento e descoberta)
    for (const c of g.cases) {
      const sessions = loginsRes.sessions.filter((s) => c.entities.logins.includes(s.id));
      const extra = sessions.flatMap((s) => s.stages);
      c.stages = STAGES.filter((st) => c.stages.includes(st) || extra.includes(st));
      // quem abriu a sessao onde o ataque rodou entra no caso, mesmo sem nenhuma
      // linha com IP nos alertas (login por CHAVE e o resto por sudo). Caso
      // critico com comando suspeito dentro da sessao: aquele login foi o acesso
      // do invasor — o IP vira invasor, entra no bloqueio e na contencao
      for (const s of sessions) {
        if (!s.ip) continue;
        if (!c.entities.ips.includes(s.ip)) c.entities.ips.push(s.ip);
        if (c.severity === 'critica' && s.suspicious > 0) {
          c.entities.access_ips ??= [];
          if (!c.entities.access_ips.includes(s.ip)) c.entities.access_ips.push(s.ip);
        }
      }
    }
    const caseIps = new Set(g.cases.flatMap((c) => c.entities.access_ips ?? []));
    return {
      totals: {
        lines: lines.lines ?? n,
        records: lines.records ?? n,
        orphans: lines.orphans ?? 0,
        bytes: lines.bytes ?? null,
        with_tz: lines.with_tz ?? 0,
        synthetic_timestamps: lines.synthetic_timestamps ?? 0,
        ...counts,
        // linhas lidas como syslog, como acesso web e como texto que nao sabemos ler
        kinds: [...kinds.values()].reduce((s, k) => ({ syslog: s.syslog + (k.syslog ?? 0), web: s.web + (k.web ?? 0), outro: s.outro + (k.outro ?? 0) }), { syslog: 0, web: 0, outro: 0 }),
      },
      sources,
      window: { from: iso(first), to: iso(last) },
      groups: index.groups(),
      actors: actors.result({ invaders: caseIps, suspects: new Set(g.suspects), catchAll }),
      logins: loginsRes,
      bursts: final ? bursts.end() : bursts.snapshot(),
      alerts: g.alerts,
      cases: g.cases,
      alerts_by_rule: g.by_rule,
      alerts_dropped: g.dropped,
      notable,
      injections,
    };
  }

  return {
    feed,
    result,
    kinds,
    highAlerts: () => guard.countHigh(),
    stats: () => ({ events: n, security_events: security, alerts: guard.count(), high_alerts: guard.countHigh(), first_ms: first, last_ms: last }),
  };
}
