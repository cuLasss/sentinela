/**
 * ATORES — quem fez o que, contado em codigo sobre o lote inteiro.
 *
 * Um IP que errou a senha uma vez e um IP que testou 23 usuarios e depois
 * entrou nao sao "dois eventos de autenticacao": sao um ruido e um invasor. O
 * analista humano pensa por ATOR; o indice faz o mesmo, em memoria constante
 * (contadores por IP, amostras limitadas), para que um access log de um milhao
 * de linhas vire algumas dezenas de linhas de contexto.
 *
 * O PAPEL de cada ator e decidido aqui, por regra explicita — nao pelo modelo:
 *   invasor   tentou (forca bruta ou exploracao) E o acesso esta PROVADO: a mesma
 *             rajada da regra critica da Guarda antes de um login por senha, web
 *             shell respondendo comando, ou acesso provado num caso
 *   suspeito  entrou e tambem errou senha ou atacou, sem prova de que foi o
 *             invasor (o admin errando a propria senha cai aqui, nao em invasor)
 *   atacante  tentou de forma sistematica e nao obteve acesso
 *   ruido     poucas tentativas soltas: a radiacao de fundo de qualquer IP publico
 *   crawler   robo de busca conhecido, sem sinal de ataque (operacional, benigno)
 *   legitimo  acesso aceito sem historico de tentativa
 *   normal    so trafego comum
 * E isso que alimenta as tres familias de hipotese sem chutar: o crawler e a
 * hipotese operacional, o ruido e a tentativa sem sucesso, o invasor e o caso.
 * O papel nao confirma incidente sozinho: quem confirma e o caso da Guarda.
 */

import { isPrivateIp } from './normalize.js';
import { ROBOT, OFFICE, officeLike, perUserFails } from './guard.js';

const MAX_USERS = 200;
const MAX_PATHS = 12;
const SAMPLE_PER_TYPE = 3;
const SAMPLE_ACCEPTED = 10;
const DAY_MS = 86_400_000;
// pagina do admin do WordPress (o admin-ajax e de todo visitante)
const WP_ADMIN_PAGE_RE = /^\/(?:[\w.-]+\/)?wp-admin\/(?!admin-ajax\.php)/i;
const PLUGIN_SCRIPT_RE = /^\/(?:[\w.-]+\/)?wp-content\/(?:plugins|themes)\/[^?#]+\.php$/i;
const MAX_PLUGIN_ROUTES = 20;

// pam_unix(sshd:auth) repete a MESMA tentativa que o sshd ja registrou como "Failed password":
// conta-la de novo dobraria o numero de tentativas
const SSH_FAIL = new Set(['auth.ssh.failed', 'auth.ssh.max_attempts']);
const ACCEPTED = new Set(['auth.ssh.accepted', 'auth.ssh.root_accepted']);
const WEB_ATTACK = new Set(['web.attack', 'web.webshell']);
// senha adivinhada so abre login por senha (o PAM do sshd aparece como keyboard-interactive)
export const PASSWORD_METHODS = new Set(['password', 'keyboard-interactive/pam']);
// os mesmos numeros de ssh-forca-bruta-com-acesso.yml: 8 senhas erradas nos 15 min
// antes do login, E sinal de robo (mais de uma conta, ritmo de maquina ou 20+
// falhas; ver ROBOT em guard.js). O papel e a regra concordam: o admin errando a
// propria senha (uma conta, uma tentativa a cada 6 s) e suspeito, nao invasor
const BURST_MIN = 8;
const BURST_WINDOW_MS = 15 * 60_000;
const KEEP_FAILS = Math.max(BURST_MIN, ROBOT.fails);

/** As falhas recentes (uma por linha) antes do login tem cara de robo? */
function robotBurst(lines, now) {
  const users = new Set();
  const gaps = [];
  let prev = null;
  for (const l of lines) {
    if (now - l.ts > BURST_WINDOW_MS) continue;
    if (l.user) users.add(l.user);
    if (prev !== null) gaps.push(l.ts - prev);
    prev = l.ts;
  }
  gaps.sort((x, y) => x - y);
  const median = gaps.length ? gaps[Math.floor(gaps.length / 2)] : null;
  return users.size >= ROBOT.users || (median !== null && median < ROBOT.medianGapMs);
}
/**
 * Escritorio atras do mesmo IP (as mesmas regras de officeLike em guard.js):
 * cada conta que errou poucas vezes entrou depois com a propria senha. Decidido
 * no fim do lote: os logins das outras pessoas chegam depois do primeiro
 */
function officeActor(a) {
  if (!a.ssh.burst_access || a.ssh.invalid_user || a.ssh.failed > KEEP_FAILS) return false;
  const per = perUserFails(a.ssh.lines.map((l) => ({ user: l.user, ts: l.ts, w: l.w ?? 1, invalid: false })));
  return officeLike(per, (user, after) => a.ssh.accepted.some((x) => x.user === user && x.ev?.ts_ms >= after && x.ev.ts_ms - after <= OFFICE.withinMs));
}

// e os de ssh-acesso-depois-de-erros.yml: 3 senhas erradas nos 30 min antes
const RETRY_MIN = 3;
const RETRY_WINDOW_MS = 30 * 60_000;
const MAX_TRIED = 16; // nomes tentados: so precisa saber se passou de 3

function newActor(ip) {
  return {
    ip,
    private: isPrivateIp(ip),
    first_ts: null,
    last_ts: null,
    events: 0,
    // recent: horarios das ultimas 20 falhas (8 em 15 min e a rajada; 20 e robo)
    // lines: as mesmas falhas, uma por linha, com a conta (ritmo e contas da rajada)
    ssh: { failed: 0, invalid_user: 0, root_attempts: 0, probes: 0, users: new Set(), users_overflow: 0, tried: new Set(), accepted: [], recent: [], lines: [], burst_access: false, human_burst: false, retry_access: 0 },
    web: { requests: 0, status: { '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0 }, attacks: {}, scans: 0, crawler: 0, ua: {}, ua_sample: null, paths: [], webshell_ok: 0, webshell_sizes: null, webshell_real: null, logins: 0, plugin_posts: 0, admin: 0, login_page: 0, panel_login: false, admin_before_login: false },
    injection: 0,
    firewall_blocks: 0,
    samples: [],
    _sampled: {},
    // historia do IP: visto em mais de um dia
    _day: null,
    multi_day: false,
    // scripts de plugin que o IP mandou POST e os que abriu com GET (painel do dono)
    _plugin_post: null,
    _plugin_get: null,
  };
}

const addBounded = (set, v) => (set.size < MAX_PLUGIN_ROUTES ? set.add(v) : set);

function sample(actor, ev, key, max = SAMPLE_PER_TYPE) {
  const n = actor._sampled[key] ?? 0;
  if (n >= max) return;
  actor._sampled[key] = n + 1;
  actor.samples.push(ev);
}

export function createActorIndex({ maxActors = 200_000 } = {}) {
  const actors = new Map();
  const accounts = new Map();
  const hosts = new Map();
  let overflow = 0;

  const actorOf = (ip) => {
    let a = actors.get(ip);
    if (!a) {
      if (actors.size >= maxActors) {
        overflow += 1;
        return null;
      }
      // copia propria da string: o IP veio fatiado de um bloco de leitura, e a
      // chave do Map prenderia o bloco inteiro na memoria
      const key = (' ' + ip).slice(1);
      a = newActor(key);
      actors.set(key, a);
    }
    return a;
  };

  const accountOf = (host, user) => {
    const key = `${host ?? '?'}|${user}`;
    let c = accounts.get(key);
    if (!c) {
      c = { host: host ?? null, user, failed_against: 0, invalid: false, logins: [], sudo: 0, suspicious_cmds: 0, created: null, first_ts: null, last_ts: null };
      accounts.set(key, c);
    }
    return c;
  };

  return {
    feed(ev) {
      if (ev.host) {
        let h = hosts.get(ev.host);
        if (!h) hosts.set(ev.host, (h = { host: ev.host, events: 0, programs: {}, first_ts: ev.ts, last_ts: ev.ts }));
        h.events += 1;
        h.last_ts = ev.ts;
        if (ev.program) h.programs[ev.program] = (h.programs[ev.program] ?? 0) + 1;
      }

      const t = ev.event_type;
      if (ev.src_ip) {
        const a = actorOf(ev.src_ip);
        if (a) {
          a.events += 1;
          a.first_ts ??= ev.ts;
          a.last_ts = ev.ts;
          if (!a.multi_day && Number.isFinite(ev.ts_ms)) {
            const day = Math.floor(ev.ts_ms / DAY_MS);
            if (a._day === null) a._day = day;
            else if (day !== a._day) a.multi_day = true;
          }

          if (SSH_FAIL.has(t)) {
            // "message repeated 5 times: [ Failed password ... ]" sao cinco tentativas
            const w = ev.repeat > 1 ? ev.repeat : 1;
            a.ssh.failed += w;
            if (ev.invalid_user) a.ssh.invalid_user += w;
            if (ev.user === 'root') a.ssh.root_attempts += w;
            // a ULTIMA falha antes do sucesso e o que fecha a rajada na linha do tempo
            a.ssh.last_fail = ev;
            // sem hora na linha: conta como a mesma rajada (a ordem do arquivo vale)
            const now = Number.isFinite(ev.ts_ms) ? ev.ts_ms : a.ssh.recent.at(-1) ?? 0;
            for (let k = 0; k < Math.min(w, KEEP_FAILS); k++) a.ssh.recent.push(now);
            if (a.ssh.recent.length > KEEP_FAILS) a.ssh.recent.splice(0, a.ssh.recent.length - KEEP_FAILS);
            a.ssh.lines.push({ ts: now, user: ev.user ?? null, w });
            if (a.ssh.lines.length > KEEP_FAILS) a.ssh.lines.shift();
            if (ev.user && a.ssh.tried.size < MAX_TRIED) a.ssh.tried.add(ev.user);
            sample(a, ev, t);
          } else if (t === 'auth.ssh.invalid_user') {
            if (ev.user && a.ssh.tried.size < MAX_TRIED) a.ssh.tried.add(ev.user);
            sample(a, ev, t, 1);
          } else if (ACCEPTED.has(t)) {
            const recent = a.ssh.recent;
            const now = Number.isFinite(ev.ts_ms) ? ev.ts_ms : recent.at(-1) ?? 0;
            // metodo nao registrado: como na regra, nao da para descartar a senha
            if ((!ev.auth_method || PASSWORD_METHODS.has(ev.auth_method)) && recent.length) {
              // a oitava falha mais recente cabe nos 15 min antes do login: rajada.
              // Invasao so com sinal de robo; sem ele, e o dono errando a senha
              if (recent.length >= BURST_MIN && now - recent[recent.length - BURST_MIN] <= BURST_WINDOW_MS) {
                const many = recent.length >= ROBOT.fails && now - recent[recent.length - ROBOT.fails] <= BURST_WINDOW_MS;
                if (many || robotBurst(a.ssh.lines, now)) a.ssh.burst_access = true;
                else a.ssh.human_burst = true;
              }
              let near = 0;
              for (const ts of recent) if (now - ts <= RETRY_WINDOW_MS) near += 1;
              a.ssh.retry_access = Math.max(a.ssh.retry_access, near);
            }
            if (a.ssh.accepted.length < SAMPLE_ACCEPTED) a.ssh.accepted.push({ user: ev.user, method: ev.auth_method, ts: ev.ts, ev });
            sample(a, ev, t, SAMPLE_ACCEPTED);
          } else if (t === 'net.ssh.probe' || t === 'auth.ssh.preauth_close') {
            a.ssh.probes += 1;
          } else if (t === 'net.firewall.block') {
            a.firewall_blocks += 1;
          }
          if (ev.user && (SSH_FAIL.has(t) || t === 'auth.ssh.invalid_user' || ACCEPTED.has(t))) {
            if (a.ssh.users.size < MAX_USERS) a.ssh.users.add(ev.user);
            else if (!a.ssh.users.has(ev.user)) a.ssh.users_overflow += 1;
          }

          if (ev.kind === 'web') {
            const w = a.web;
            w.requests += 1;
            const cls = `${Math.floor(ev.http.status / 100)}xx`;
            if (w.status[cls] !== undefined) w.status[cls] += 1;
            w.ua[ev.http.ua_class] = (w.ua[ev.http.ua_class] ?? 0) + 1;
            w.ua_sample ??= ev.http.ua;
            // senha errada no login do site (3xx costuma ser a certa; na API, o 2xx)
            if (t === 'web.login_attempt' && !(ev.http.status >= 300 && ev.http.status < 400) && !(ev.login?.kind === 'api' && ev.http.status < 300)) w.logins += 1;
            else if (t === 'web.plugin_post') w.plugin_posts += 1;
            // entrou no painel: login que redirecionou ou o admin aberto
            if (t === 'web.admin_panel' || (t === 'web.login_attempt' && ev.http.status >= 300 && ev.http.status < 400)) w.admin += 1;
            const route = ev.http.path.split('?')[0];
            const ok = ev.http.status >= 200 && ev.http.status < 300;
            if (t === 'web.login_attempt' && ev.http.status >= 300 && ev.http.status < 400) w.panel_login = true;
            // o admin aberto ANTES de qualquer login no lote: a sessao do dono ja existia
            else if (!w.panel_login && ev.http.method === 'GET' && ok && WP_ADMIN_PAGE_RE.test(route)) w.admin_before_login = true;
            if (PLUGIN_SCRIPT_RE.test(route) && ok) {
              if (ev.http.method === 'POST') addBounded((a._plugin_post ??= new Set()), route);
              else if (ev.http.method === 'GET') addBounded((a._plugin_get ??= new Set()), route);
            }
            // a tela de login do WordPress aberta pelo dono conta como varredura; aqui se separa
            // (e a pagina do proprio plugin, como config.php, respondida com 200)
            if (t === 'web.scan' && (/\/wp-login\.php$/i.test(ev.http.path.split('?')[0]) || (ev.http.status >= 200 && ev.http.status < 300 && /^\/(?:[\w.-]+\/)?wp-content\/(?:plugins|themes)\//i.test(ev.http.path)))) w.login_page += 1;
            if (t === 'web.scan') {
              w.scans += 1;
              sample(a, ev, t);
            } else if (WEB_ATTACK.has(t)) {
              for (const label of ev.attack ?? []) {
                w.attacks[label] = (w.attacks[label] ?? 0) + 1;
                sample(a, ev, `web:${label}`, 2);
              }
              // so conta como comando executado o 2xx com um comando de fato (?cmd=id)
              if (t === 'web.webshell' && ev.via === 'webshell' && ev.http.status >= 200 && ev.http.status < 300) {
                w.webshell_ok += 1;
                // o tamanho de cada resposta: no fim, as que tem o tamanho da
                // "pagina padrao" do site (SPA) deixam de contar como execucao
                const sizes = (w.webshell_sizes ??= new Map());
                if (sizes.size < 50 || sizes.has(ev.http.bytes)) sizes.set(ev.http.bytes, (sizes.get(ev.http.bytes) ?? 0) + 1);
              }
            } else if (t === 'web.crawler') {
              w.crawler += 1;
              sample(a, ev, t, 1);
            } else if (t === 'web.server_error') {
              sample(a, ev, t, 2);
            }
            if ((t === 'web.scan' || WEB_ATTACK.has(t)) && w.paths.length < MAX_PATHS) w.paths.push(ev.http.path.slice(0, 120));
          }

          if (ev.injection) {
            a.injection += 1;
            sample(a, ev, 'injection', 3);
          }
        }
      }

      // conta local: alvo da tentativa, quem entrou, quem executou
      if (ev.user && ev.kind === 'syslog') {
        const c = accountOf(ev.host, ev.user);
        c.first_ts ??= ev.ts;
        c.last_ts = ev.ts;
        if (SSH_FAIL.has(t)) {
          c.failed_against += 1;
          if (ev.invalid_user) c.invalid = true;
        } else if (ACCEPTED.has(t) && c.logins.length < 50) c.logins.push({ ip: ev.src_ip, method: ev.auth_method, ts: ev.ts });
        if (ev.via === 'sudo') {
          c.sudo += 1;
          if (ev.level === 'err' || ev.level === 'warning') c.suspicious_cmds += 1;
        }
        // conta criada: o nome vem do comando (useradd ... nome) ou da linha do useradd
        if (t === 'persistence.account' || t === 'privesc.uid0_account') {
          const created = ev.target_user;
          if (created) {
            const n = accountOf(ev.host, created);
            n.created = { ts: ev.ts, by: ev.via ? ev.user : null, uid0: t === 'privesc.uid0_account' };
          }
        }
      }
    },

    /** O IP pediu ao site algo alem de POST direto em script de plugin (navegou como gente). */
    browsed(ip) {
      const a = actors.get(ip);
      return Boolean(a) && a.web.requests > a.web.plugin_posts;
    },

    /**
     * Dono do painel: entrou sem errar senha no site, abriu o admin e nao fez nada
     * hostil (a tela de login nao conta como varredura). Senha roubada tambem entra
     * sem errar: sem historia do IP (outro dia no log, ou o admin aberto antes do
     * login), POST direto num script de plugin que ele nunca abriu e comando de
     * web shell, nao o dono usando o plugin
     */
    panelOwner(ip) {
      const a = actors.get(ip);
      if (!a || a.web.logins > 0 || !a.web.admin) return false;
      const webAttacks = Object.values(a.web.attacks).reduce((s, n) => s + n, 0);
      if (a.ssh.failed !== 0 || webAttacks !== 0 || a.web.scans !== a.web.login_page || a.injection !== 0) return false;
      if (a.multi_day || a.web.admin_before_login) return true;
      return ![...(a._plugin_post ?? [])].some((r) => !a._plugin_get?.has(r));
    },

    /** Senhas erradas no SSH vindas do IP, no lote inteiro. */
    sshFails(ip) {
      return actors.get(ip)?.ssh.failed ?? 0;
    },

    /** O IP atacou de forma sistematica (o mesmo criterio do papel "atacante", sem o recado para a IA). */
    systematic(ip) {
      const a = actors.get(ip);
      return Boolean(a) && isSystematic(a);
    },

    /** O IP nao fez nada hostil no lote (ate `maxFails` senhas erradas; nenhum usuario inexistente, ataque web, varredura ou injecao). */
    quiet(ip, maxFails = 0) {
      const a = actors.get(ip);
      if (!a) return true;
      const webAttacks = Object.values(a.web.attacks).reduce((s, n) => s + n, 0);
      return a.ssh.failed <= maxFails && a.ssh.invalid_user === 0 && webAttacks === 0 && a.web.scans === 0 && a.injection === 0;
    },

    result({ invaders = new Set(), suspects = new Set(), catchAll = new Set(), shellIps = null, suspectWhy = new Map() } = {}) {
      const list = [];
      const byRole = { invasor: 0, suspeito: 0, atacante: 0, ruido: 0, crawler: 0, legitimo: 0, normal: 0 };
      for (const a of actors.values()) {
        // "200" do web shell com o tamanho da pagina padrao do site nao prova execucao
        // (recalculado a cada chamada: no ao vivo, a pagina padrao pode surgir depois)
        a.web.webshell_real = null;
        if (a.web.webshell_sizes && catchAll.size) {
          let fake = 0;
          for (const [bytes, count] of a.web.webshell_sizes) if (catchAll.has(bytes)) fake += count;
          a.web.webshell_real = a.web.webshell_ok - fake;
        }
        // comando sem prova de que rodou (a home devolvida de novo, o mesmo tamanho
        // para todo mundo): tentativa, nunca invasor por si so
        if (shellIps && a.web.webshell_ok && !shellIps.has(a.ip)) a.web.webshell_real = 0;
        a.ssh.office = officeActor(a);
        const r = classifyActor(a);
        a.role_by_rule = null;
        // a regra por IP nao enxerga a historia inteira; a Guarda enxerga: quem
        // tem ACESSO provado num caso (login aceito, comando pelo web shell,
        // dados baixados) e invasor, mesmo que nunca tenha errado uma senha
        if (invaders.has(a.ip) && r.role !== 'invasor') {
          a.role_by_rule = r.role;
          r.role = 'invasor';
          r.score = 10_000 + r.score;
        } else if (suspects.has(a.ip) && r.role !== 'invasor' && r.role !== 'suspeito') {
          // o login dele e o que um alerta da Guarda apontou como acesso suspeito
          // (senha acertada de outro IP, depois de forca bruta distribuida)
          a.role_by_rule = r.role;
          r.role = 'suspeito';
          r.score = 5_000 + r.score;
        }
        a.suspect_why = r.role === 'suspeito' ? suspectWhy.get(a.ip) ?? null : null;
        a.role = r.role;
        a.score = r.score;
        byRole[r.role] += 1;
        list.push(a);
      }
      list.sort((x, y) => y.score - x.score || y.events - x.events);
      // lista variada: TODO invasor, os atacantes mais insistentes e uma amostra
      // de cada papel benigno — a hipotese operacional precisa de evidencia tambem
      const quota = { invasor: Infinity, suspeito: 25, atacante: 25, legitimo: 15, crawler: 8, ruido: 8, normal: 0 };
      const taken = {};
      const topList = list.filter((a) => (taken[a.role] = (taken[a.role] ?? 0) + 1) <= quota[a.role]);
      const view = (a) => ({
        ip: a.ip,
        private: a.private,
        role: a.role,
        role_by_rule: a.role_by_rule ?? null,
        score: a.score,
        first_ts: a.first_ts,
        last_ts: a.last_ts,
        events: a.events,
        ssh: {
          failed: a.ssh.failed,
          invalid_user: a.ssh.invalid_user,
          root_attempts: a.ssh.root_attempts,
          probes: a.ssh.probes,
          users_tried: a.ssh.users.size + a.ssh.users_overflow,
          users_sample: [...a.ssh.users].slice(0, 12),
          accepted: a.ssh.accepted,
          last_fail: a.ssh.last_fail ?? null,
          // varias contas no mesmo IP, cada uma errando pouco e entrando (escritorio)
          office: Boolean(a.ssh.office),
        },
        web: { ...a.web, ua: a.web.ua },
        injection: a.injection,
        firewall_blocks: a.firewall_blocks,
        samples: a.samples,
        // por que o motor deixou como suspeito (e nao invasor): a tela pede confirmacao
        suspect_why: a.suspect_why ?? null,
      });
      return {
        total: actors.size,
        overflow,
        by_role: byRole,
        top: topList.map(view),
        // os papeis "barulhentos" agregados: o contexto precisa do TAMANHO do
        // ruido, nao de cada IP
        background: summarizeBackground(list),
        accounts: [...accounts.values()].sort((x, y) => y.suspicious_cmds - x.suspicious_cmds || y.failed_against - x.failed_against).slice(0, 40),
        hosts: [...hosts.values()],
      };
    },
  };
}


/** Atacou de forma sistematica (sem contar o recado para a IA): senhas, nomes, ataques web, varredura. */
function isSystematic(a) {
  const webAttacks = Object.values(a.web.attacks).reduce((s, n) => s + n, 0);
  // nomes TENTADOS (falha, usuario inexistente): o admin que entra em tres contas
  // por chave nao esta varrendo nada
  return a.ssh.failed >= 5 || a.ssh.tried.size >= 3 || webAttacks >= 3 || a.web.scans >= 5 || a.web.logins >= 10;
}

export function classifyActor(a) {
  const attempts = a.ssh.failed;
  const users = a.ssh.users.size + a.ssh.users_overflow;
  const webAttacks = Object.values(a.web.attacks).reduce((s, n) => s + n, 0);
  const success = a.ssh.accepted.length > 0;
  const systematic = isSystematic(a);

  if ((a.ssh.burst_access && !a.ssh.office) || (a.web.webshell_real ?? a.web.webshell_ok) > 0) {
    return { role: 'invasor', score: 10_000 + attempts + webAttacks * 5 };
  }
  // entrou E tentou: nunca "atacante sem sucesso" (ele entrou), e invasor so com prova
  if (success && (a.ssh.retry_access >= RETRY_MIN || systematic || a.injection > 0)) {
    return { role: 'suspeito', score: 5_000 + attempts + users * 2 + webAttacks * 5 };
  }
  if (success) return { role: 'legitimo', score: 20 + a.ssh.accepted.length };
  if (systematic || a.injection > 0) {
    return { role: 'atacante', score: 1_000 + attempts + users * 2 + webAttacks * 5 + a.web.scans + a.injection * 50 };
  }
  if (a.web.crawler > 0 && webAttacks === 0 && a.web.scans === 0) return { role: 'crawler', score: 10 + Math.min(9, Math.log10(a.web.crawler + 1)) };
  if (attempts || a.ssh.probes || a.web.scans || webAttacks || a.firewall_blocks) return { role: 'ruido', score: 50 + attempts + a.web.scans };
  return { role: 'normal', score: Math.min(9, Math.log10(a.events + 1)) };
}

function summarizeBackground(list) {
  const out = { ruido: { actors: 0, ssh_failed: 0, probes: 0, scans: 0 }, atacante_sem_sucesso: { actors: 0, ssh_failed: 0, web_attacks: 0, scans: 0 }, crawler: { actors: 0, requests: 0, names: {} }, normal: { actors: 0, requests: 0 } };
  for (const a of list) {
    if (a.role === 'ruido') {
      out.ruido.actors += 1;
      out.ruido.ssh_failed += a.ssh.failed;
      out.ruido.probes += a.ssh.probes;
      out.ruido.scans += a.web.scans;
    } else if (a.role === 'atacante') {
      out.atacante_sem_sucesso.actors += 1;
      out.atacante_sem_sucesso.ssh_failed += a.ssh.failed;
      out.atacante_sem_sucesso.web_attacks += Object.values(a.web.attacks).reduce((s, n) => s + n, 0);
      out.atacante_sem_sucesso.scans += a.web.scans;
    } else if (a.role === 'crawler') {
      out.crawler.actors += 1;
      out.crawler.requests += a.web.requests;
      const name = /Googlebot|bingbot|DuckDuckBot|YandexBot|Baiduspider|Applebot|AhrefsBot|SemrushBot/i.exec(a.web.ua_sample ?? '')?.[0] ?? 'outro';
      out.crawler.names[name] = (out.crawler.names[name] ?? 0) + 1;
    } else if (a.role === 'normal') {
      out.normal.actors += 1;
      out.normal.requests += a.web.requests;
    }
  }
  return out;
}
