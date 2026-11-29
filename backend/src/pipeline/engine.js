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
import { normalizeEvent, isSensitivePath, scriptRouteOf, STAGES } from '../security/normalize.js';
import { createActorIndex } from '../security/entities.js';
import { createLoginTracker } from '../security/logins.js';
import { createGuard, OFFICE } from '../security/guard.js';

const NOT_SECURITY = new Set(['web', 'sistema', 'operacional', 'ruido']);
const WEB_ATTACK_TYPES = new Set(['web.attack', 'web.webshell', 'web.scan', 'web.exfil']);
const iso = (ms) => (Number.isFinite(ms) ? new Date(Math.floor(ms)).toISOString() : null);
// login por chave: a senha adivinhada por robo nao abre esse tipo de sessao
const KEY_METHODS = new Set(['publickey', 'hostbased', 'gssapi-with-mic']);

// ───────────────────── prova de execucao do web shell ─────────────────────
// "?cmd=id → 200" so prova que o comando rodou quando a resposta veio de quem
// rodou: tamanho fora do que o mesmo script devolve sem o comando, comandos
// diferentes com respostas bem diferentes, ou script que chegou por upload. Robo
// mandando ?cmd=id para a home recebe a home de volta (mesmo tamanho): tentativa
const MAX_ROUTES = 50_000;
const MAX_SHELLS = 200;
// o formulario de envio da regra web-upload-executado
const UPLOAD_FORM_RE = /(upload|anexo|arquivo|documento|foto|imagem|avatar|importa|media)/i;
const PLUGIN_ROUTE_RE = /\/wp-content\/(?:plugins|themes)\//i;
const fmtB = (b) => `${b.toLocaleString('pt-BR')} bytes`;
const MB = 1_048_576;
const fmtBig = (b) => (b >= MB ? `${(b / MB).toFixed(1).replace('.', ',')} MB` : fmtB(b));

// ───────────────────── sessao com ato que admin nao faz ─────────────────────
// Login por chave de IP limpo costuma ser o admin (teto_sessao_por_chave). Mas
// tres coisas nenhum admin faz: apagar do log o IP ou as linhas de login da
// propria sessao, ler o /etc/shadow e logo baixar ou rodar algo, e deixar um
// binario escondido ou com SUID numa pasta temporaria. Com elas a sessao perde
// o teto e, no caso, o IP dela e o acesso do invasor
const LOGIN_LINE_RE = /\b(?:Accepted|session opened|publickey|sshd)\b/i;
const SED_LOGIN_RE = /\/[^/\s]*(?:Accepted|session opened|publickey|sshd)[^/]*\/d/i;
const SHADOW_RE = /\/etc\/g?shadow\b/i;
const RUN_TYPES = new Set(['exec.download', 'exec.tmp_binary', 'exec.reverse_shell', 'privesc.suid_shell']);
// arquivo ou pasta com ponto na frente dentro de /tmp, /var/tmp ou /dev/shm
const HIDDEN_TMP_RE = /\/(?:tmp|var\/tmp|dev\/shm)\/(?:[^\s/]+\/)*\.[\w.-]+/i;

/** O comando de log apaga o rastro desta sessao? Devolve o que ele apaga (ou null). */
function erasesOwnTrail(cmd, s) {
  // "203\.0\.113\.77" no sed e o mesmo IP
  const c = String(cmd ?? '').replace(/\\/g, '');
  if (s.ip && c.includes(s.ip)) return `o IP ${s.ip} desta sessão`;
  // sed '/Accepted/d', grep -v sshd > auth.log: as linhas de login
  if (/\bsed\b/.test(c) ? SED_LOGIN_RE.test(c) : LOGIN_LINE_RE.test(c)) return 'as linhas de login do sshd';
  return null;
}

/** Motivos de a sessao nao ser rotina de admin (vazio = nenhum). Marca o comando que apaga o proprio rastro. */
export function hostileOf(s) {
  const why = [];
  const add = (w) => why.includes(w) || why.push(w);
  let shadow = false;
  for (const c of s.commands) {
    // comando de duas sessoes abertas ao mesmo tempo nao acusa nenhuma delas
    if (c.ambiguous_login) continue;
    const t = c.event_type;
    if (t === 'defense.log_tamper') {
      const own = erasesOwnTrail(c.cmd, s);
      if (own) {
        c.self_erase = own;
        add('apagou_o_proprio_rastro');
      }
    }
    if (t === 'cred.file_read' && SHADOW_RE.test(c.cmd ?? '')) shadow = true;
    else if (shadow && RUN_TYPES.has(t)) add('leu_shadow_e_baixou');
    if (t === 'privesc.suid_shell' || ((t === 'exec.tmp_binary' || t === 'exec.download') && HIDDEN_TMP_RE.test(c.cmd ?? ''))) add('binario_oculto_ou_suid');
  }
  return why;
}

export function createShellProof() {
  const routes = new Map(); // rota do script → referencia (sem comando) e comandos
  const withShell = new Set();
  const uploaders = new Set(); // IPs que enviaram arquivo por formulario
  // ataque respondido (2xx): SQLi e traversal conferidos no fim contra a referencia
  const attacks = [];
  const ssrf = new Map(); // IP → porque (metadado da nuvem respondido)
  let pluginUpload = false;

  function feed(ev) {
    const h = ev.http;
    if (ev.event_type === 'web.attack' && h.status >= 200 && h.status < 300 && ev.src_ip && ev.attack_where !== 'cabecalho') {
      if (ev.attack.includes('ssrf_metadata') && h.bytes > 0) {
        if (!ssrf.has(ev.src_ip) && ssrf.size < 10_000) ssrf.set(ev.src_ip, `o servidor respondeu ${h.status} (${fmtB(h.bytes)}) a um pedido para o endereço de metadados da nuvem: pode ter entregado as credenciais da máquina`);
      } else if ((ev.attack.includes('sqli') || ev.attack.includes('traversal')) && attacks.length < 2_000) {
        attacks.push({ ip: ev.src_ip, route: h.path.split('?')[0], target: h.path, bytes: h.bytes, sqli: ev.attack.includes('sqli'), traversal: ev.attack.includes('traversal') });
      }
    }
    if (ev.event_type === 'web.plugin_upload') pluginUpload = true;
    else if (h.method === 'POST' && h.status >= 200 && h.status < 300 && ev.src_ip && uploaders.size < 10_000 && UPLOAD_FORM_RE.test(h.path)) uploaders.add(ev.src_ip);
    const route = scriptRouteOf(h.path);
    if (!route) return;
    const shell = ev.event_type === 'web.webshell' && ev.via === 'webshell' && h.status >= 200 && h.status < 300;
    // referencia: GET 200 comum no mesmo script (HEAD e 206 nao tem o corpo inteiro)
    const base = !shell && h.method === 'GET' && h.status === 200 && !ev.attack?.length;
    if (!shell && !base) return;
    let r = routes.get(route);
    if (!r) {
      if (routes.size >= MAX_ROUTES && !shell) return;
      r = { n: 0, min: Infinity, max: -Infinity, shells: null, uploaded: false, after_upload: false };
      routes.set(route, r);
    }
    if (base) {
      r.n += 1;
      if (h.bytes < r.min) r.min = h.bytes;
      if (h.bytes > r.max) r.max = h.bytes;
      return;
    }
    withShell.add(route);
    // script servido da pasta de uploads: alguem o enviou
    if (ev.attack?.includes('script_em_uploads')) r.uploaded = true;
    // plugin enviado pelo painel ou arquivo enviado por formulario ANTES do comando
    if ((pluginUpload && PLUGIN_ROUTE_RE.test(route)) || uploaders.has(ev.src_ip)) r.after_upload = true;
    r.shells ??= [];
    if (r.shells.length < MAX_SHELLS) r.shells.push({ ip: ev.src_ip, bytes: h.bytes, cmd: ev.cmd ?? '' });
  }

  /** Quem rodou comando de verdade: chaves "ip|rota", IPs, e o porque de cada rota sem prova. */
  function proven(catchAll = new Set()) {
    const keys = new Set();
    const ips = new Set();
    const why = new Map();
    for (const route of withShell) {
      const r = routes.get(route);
      // resposta do tamanho da pagina padrao do site (SPA) nunca e prova
      const real = r.shells.filter((x) => !catchAll.has(x.bytes));
      let ok = [];
      // o envio so prova para script NOVO: pagina que ja servia visitantes nao chegou agora
      if (r.uploaded || (r.after_upload && r.n === 0)) ok = real;
      else if (r.n > 0) {
        // fora da faixa do mesmo script sem o comando, com folga para a pagina que
        // repete o parametro e, com pouca referencia, para a pagina dinamica
        const slack = (x) => Math.max(32, 2 * x.cmd.length, r.n < 3 ? 0.05 * r.max : 0);
        ok = real.filter((x) => x.bytes < r.min - slack(x) || x.bytes > r.max + slack(x));
        if (!ok.length) why.set(route, r.min === r.max ? `a resposta tem o tamanho de ${route} sem o comando (${fmtB(r.min)})` : `a resposta cabe na faixa de ${route} sem o comando (${fmtB(r.min)} a ${fmtB(r.max)})`);
      } else {
        // sem referencia: comandos diferentes com respostas bem diferentes
        const sizes = real.map((x) => x.bytes);
        const lo = Math.min(...sizes);
        const hi = Math.max(...sizes);
        if (new Set(real.map((x) => x.cmd)).size >= 2 && hi - lo > Math.max(32, 0.05 * hi)) ok = real;
        else if (real.length) why.set(route, real.length > 1 && lo === hi ? `todas as respostas têm o mesmo tamanho (${fmtB(lo)}) e nada mostra que o script foi enviado ao site` : `nada mostra que o comando rodou (nenhuma resposta diferente da página, nenhum envio do script)`);
      }
      if (!real.length) why.set(route, 'a resposta tem o tamanho da página padrão do site');
      for (const x of ok) {
        keys.add(`${x.ip}|${route}`);
        ips.add(x.ip);
      }
    }
    return {
      ips,
      has: (ev) => keys.has(`${ev.src_ip}|${scriptRouteOf(ev.http?.path)}`),
      why: (ev) => why.get(scriptRouteOf(ev.http?.path)) ?? null,
    };
  }

  /**
   * Ataque respondido com resposta fora do normal, por IP: o metadado da nuvem
   * devolvido, UNION SELECT com megabytes, o mesmo script devolvendo tamanhos bem
   * diferentes para cada arquivo pedido (esta lendo os arquivos)
   */
  function abnormal(catchAll = new Set()) {
    const out = new Map(ssrf);
    const byRoute = new Map();
    for (const x of attacks) {
      if (catchAll.has(x.bytes)) continue;
      const base = routes.get(x.route);
      const ref = base && base.n >= 3 ? base : null;
      if (x.sqli && !out.has(x.ip) && (ref ? x.bytes >= 10 * ref.max && x.bytes - ref.max >= 256 * 1024 : x.bytes >= MB)) {
        out.set(x.ip, `a resposta à injeção de SQL teve ${fmtBig(x.bytes)}${ref ? `, mais de 10 vezes o maior tamanho normal de ${x.route} (${fmtB(ref.max)})` : ''}: os dados saíram na resposta`);
      }
      if (x.traversal) (byRoute.get(x.route) ?? byRoute.set(x.route, []).get(x.route)).push(x);
    }
    for (const [route, list] of byRoute) {
      const base = routes.get(route);
      // pagina de erro que repete o nome do arquivo muda poucos bytes: nao conta
      const outside = base?.n ? list.filter((x) => x.bytes < base.min - 32 || x.bytes > base.max + 32) : list;
      if (new Set(outside.map((x) => x.target)).size < 2) continue;
      const lo = Math.min(...outside.map((x) => x.bytes));
      const hi = Math.max(...outside.map((x) => x.bytes));
      if (hi - lo <= Math.max(32, 0.05 * hi)) continue;
      for (const x of outside) if (!out.has(x.ip)) out.set(x.ip, `${route} devolveu tamanhos bem diferentes para cada arquivo pedido (${fmtB(lo)} a ${fmtB(hi)}): está lendo os arquivos do servidor`);
    }
    return out;
  }

  return { feed, proven, abnormal };
}

export function createEngine(rules) {
  const index = createSignatureIndex();
  const actors = createActorIndex();
  const logins = createLoginTracker();
  const bursts = createBurstSessionizer();
  const guard = createGuard(rules);
  // web_attacks: requisicoes com padrao de ataque, web shell ou varredura (o site
  // mostra a parte: security_events segue so os eventos fora da familia web)
  const counts = { by_family: {}, by_stage: {}, by_type: {}, web_requests: 0, web_attacks: 0, web_status: { '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0 }, injections: 0 };
  const notable = [];
  const injections = [];
  // "pagina padrao": tamanho de resposta 200 dado a caminhos que nao existem
  // (/.env, /wp-login.php...). Tres caminhos assim com o MESMO tamanho = o site
  // devolve a mesma pagina para tudo (SPA), e 200 deixa de provar execucao
  const fallbackSizes = new Map(); // bytes → caminhos distintos
  const shellProof = createShellProof();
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
      if (WEB_ATTACK_TYPES.has(ev.event_type) || (ev.event_type === 'llm.prompt_injection' && WEB_ATTACK_TYPES.has(ev.prior_type))) counts.web_attacks += 1;
      const h = ev.http;
      if (h.status >= 200 && h.status < 300 && h.bytes >= 200 && ev.event_type !== 'web.request' && ev.event_type !== 'web.crawler' && isSensitivePath(h.path)) {
        let paths = fallbackSizes.get(h.bytes);
        if (!paths && fallbackSizes.size < 2_000) fallbackSizes.set(h.bytes, (paths = new Set()));
        if (paths && paths.size < 10) paths.add(h.path.split('?')[0]);
      }
      shellProof.feed(ev);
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
      s.hostile = hostileOf(s);
      s.clean = KEY_METHODS.has(s.method) && Boolean(s.ip) && actors.quiet(s.ip) && !s.hostile.length;
      if (s.clean) cleanLogins.add(s.id);
    }
    // sessao com comando suspeito: pos-invasao, o que confirma a forca bruta de
    // ritmo humano que entrou nela
    const busyLogins = new Set(loginsRes.sessions.filter((s) => s.suspicious > 0).map((s) => s.id));
    const shells = shellProof.proven(catchAll);
    // login aceito por IP e conta: a conta que errou e entrou com a propria senha
    // (sessao com comando suspeito nao entra: pos-invasao confirma a forca bruta)
    const okBy = new Map();
    for (const s of loginsRes.sessions) {
      if (!s.ip || !s.user || !Number.isFinite(s.start_event?.ts_ms)) continue;
      const k = `${s.ip}|${s.user}`;
      (okBy.get(k) ?? okBy.set(k, []).get(k)).push(s.suspicious > 0 ? -Infinity : s.start_event.ts_ms);
    }
    const successOf = (ip, user, after) => {
      const list = okBy.get(`${ip}|${user}`) ?? [];
      return !list.includes(-Infinity) && list.some((t) => t >= after && t - after <= OFFICE.withinMs);
    };
    const g = guard.end({ catchAll, cleanLogins, busyLogins, browsed: actors.browsed, shells, successOf, exploits: shellProof.abnormal(catchAll), panelOwner: actors.panelOwner });
    const byId = new Map(g.alerts.map((al) => [al.id, al]));
    // IP de sessao que so entrou no caso por comando ambiguo ou pelo nome da conta:
    // suspeito (confirme com o dono), nunca invasor nem bloqueio automatico
    const loose = new Map();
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
      const members = c.alerts.map((id) => byId.get(id)).filter(Boolean);
      // a sessao esta no caso por uma linha so dela, num alerta do nucleo do caso
      const firm = (s) => members.some((m) => !m.linked_by_account && m.evidence.some((e) => e.login_id === s.id || (e.login_ids?.includes(s.id) && !e.ambiguous_login)));
      for (const s of sessions) {
        if (!s.ip) continue;
        if (!firm(s)) {
          if (c.entities.ips.includes(s.ip) || c.entities.access_ips?.includes(s.ip)) continue;
          c.entities.ambiguous_ips ??= [];
          if (!c.entities.ambiguous_ips.includes(s.ip)) c.entities.ambiguous_ips.push(s.ip);
          const how = s.ambiguous ? `os comandos da conta ${s.user} caíram em duas sessões abertas ao mesmo tempo (a dele e a de outro IP)` : `a sessão só se liga ao caso pelo nome da conta ${s.user}`;
          if (!loose.has(s.ip)) loose.set(s.ip, `${s.ip} entrou como ${s.user} e ${how}: não dá para dizer quem rodou o quê — confirme com o dono da conta antes de bloquear`);
          continue;
        }
        if (!c.entities.ips.includes(s.ip)) c.entities.ips.push(s.ip);
        // caso critico, ou sessao com ato que admin nao faz (hostileOf)
        if ((c.severity === 'critica' || s.hostile.length) && s.suspicious > 0) {
          c.entities.access_ips ??= [];
          if (!c.entities.access_ips.includes(s.ip)) c.entities.access_ips.push(s.ip);
        }
      }
    }
    // o IP com acesso provado em algum caso continua invasor
    for (const c of g.cases) for (const ip of c.entities.access_ips ?? []) loose.delete(ip);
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
      actors: actors.result({ invaders: caseIps, suspects: new Set([...g.suspects, ...loose.keys()]), catchAll, shellIps: shells.ips, suspectWhy: loose }),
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
