/**
 * SESSOES DE LOGIN — liga "quem entrou" a "o que foi feito depois".
 *
 * A linha do sudo nao tem IP: "deploy : TTY=pts/1 ; ... COMMAND=/usr/bin/wget".
 * Sem esta etapa, o relatorio sabe que alguem entrou de 203.0.113.47 e sabe que
 * alguem baixou um binario — mas nao pode afirmar que foi a MESMA pessoa. Aqui
 * isso vira fato verificavel: o sshd anuncia o login com PID, usuario e IP; o
 * login fica aberto ate o "Received disconnect" do mesmo PID; todo comando do
 * mesmo usuario, no mesmo host, dentro dessa janela, e atribuido a ele.
 *
 * Quando duas sessoes do mesmo usuario estao abertas ao mesmo tempo, o comando
 * e atribuido as duas e marcado como AMBIGUO — o relatorio nao pode escolher
 * por conveniencia.
 */

import { SSHD_PROGRAM } from './normalize.js';

const ACCEPTED = new Set(['auth.ssh.accepted', 'auth.ssh.root_accepted']);
const MAX_SESSIONS = 5000;
const MAX_COMMANDS = 200;
// A linha que o proprio useradd/usermod/passwd escreve ("new user: name=x, UID=0")
// nao tem usuario nem IP: e do sudo que rodou o programa, segundos antes, no
// mesmo host. Ligada a ele, a conta criada leva o caso ate a sessao (e o IP)
const ACCOUNT_PROGRAM = /^(?:useradd|adduser|usermod|gpasswd|passwd|chpasswd|chage)$/;
// o adduser chama o useradd e pergunta a senha: o comando e a linha podem distar um minuto
const ACCOUNT_CMD_RE = /\b(?:useradd|adduser|usermod|gpasswd|passwd|chpasswd|chage|newusers)\b/;
const RAN_BY_WINDOW_MS = 60_000;
const RECENT_SUDO = 20;
const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

const counter = () => {
  let n = 0;
  return () => `ss_${String(++n).padStart(5, '0')}`;
};

const toMs = (ts) => Date.parse(ts);

export function createLoginTracker() {
  const sessions = [];
  const byPid = new Map(); // host|pid → sessao aberta
  const openByUser = new Map(); // host|user → Set(sessao)
  const unattributed = [];
  const recentSudo = []; // ultimos comandos de sudo atribuidos (para a linha do useradd)
  const nextId = counter();
  let overflow = 0;

  const userKey = (host, user) => `${host ?? '?'}|${user}`;

  /** O sudo que rodou este programa: mesmo host, ate 1 min antes, comando de conta citando a mesma conta. */
  function ranBy(ev) {
    const acct = ev.target_user ?? ev.user;
    if (!acct) return null;
    const named = new RegExp(`(?:^|[\\s:'"])${escapeRe(acct)}(?:$|[\\s:'",])`);
    for (let i = recentSudo.length - 1; i >= 0; i--) {
      const s = recentSudo[i];
      if (s.host !== ev.host || ev.ts_ms < s.ts_ms || ev.ts_ms - s.ts_ms > RAN_BY_WINDOW_MS) continue;
      if (ACCOUNT_CMD_RE.test(s.cmd ?? '') && named.test(s.cmd)) return s;
    }
    return null;
  }

  function close(s, ev, reason) {
    if (s.end_ts) return;
    s.end_ts = ev?.ts ?? null;
    s.end_event = ev ?? null;
    s.end_reason = reason;
    if (s.pid !== null) byPid.delete(`${s.host}|${s.pid}`);
    openByUser.get(userKey(s.host, s.user))?.delete(s);
  }

  return {
    feed(ev) {
      const t = ev.event_type;
      if (ACCEPTED.has(t) && ev.user) {
        if (sessions.length >= MAX_SESSIONS) {
          overflow += 1;
          return;
        }
        const s = {
          id: nextId(),
          host: ev.host ?? null,
          user: ev.user,
          ip: ev.src_ip ?? null,
          method: ev.auth_method ?? null,
          pid: ev.pid ?? null,
          start_ts: ev.ts,
          start_event: ev,
          end_ts: null,
          end_event: null,
          end_reason: null,
          commands: [],
          commands_total: 0,
        };
        sessions.push(s);
        // o proprio login aceito carrega o id da sessao: e por ele que a Guarda
        // liga "a forca bruta deu certo" aos comandos que vieram depois
        ev.login_id = s.id;
        if (s.pid !== null) byPid.set(`${s.host}|${s.pid}`, s);
        const k = userKey(s.host, s.user);
        if (!openByUser.has(k)) openByUser.set(k, new Set());
        openByUser.get(k).add(s);
        return;
      }

      // fim do login: o mesmo PID do sshd que aceitou
      if ((t === 'auth.ssh.disconnect' || (t === 'auth.session.closed' && SSHD_PROGRAM.test(ev.program ?? ''))) && ev.pid !== null && ev.pid !== undefined) {
        const s = byPid.get(`${ev.host}|${ev.pid}`);
        if (s) close(s, ev, 'desconexao');
        return;
      }

      // sessao com uid=0 aberta pelo sshd: pertence ao login aceito do mesmo PID
      if (t === 'privesc.uid0_session' && ev.pid !== null && ev.pid !== undefined) {
        const s = byPid.get(`${ev.host}|${ev.pid}`);
        if (s) ev.login_ids = [s.id];
        return;
      }

      // linha do proprio useradd/usermod: herda a sessao do sudo que o rodou
      if (!ev.via && ACCOUNT_PROGRAM.test(ev.program ?? '') && ev.event_type) {
        const s = ranBy(ev);
        if (s) {
          ev.login_ids = s.login_ids;
          if (s.ambiguous_login) ev.ambiguous_login = true;
        }
        return;
      }

      // comando atribuivel: sudo/cron com usuario
      if (ev.via === 'sudo' && ev.user) {
        const open = [...(openByUser.get(userKey(ev.host, ev.user)) ?? [])].filter((s) => toMs(s.start_ts) <= ev.ts_ms);
        if (!open.length) {
          if (unattributed.length < 500) unattributed.push(ev);
          return;
        }
        ev.login_ids = open.map((s) => s.id);
        if (open.length > 1) ev.ambiguous_login = true;
        for (const s of open) {
          s.commands_total += 1;
          if (s.commands.length < MAX_COMMANDS) s.commands.push(ev);
        }
        recentSudo.push(ev);
        if (recentSudo.length > RECENT_SUDO) recentSudo.shift();
      }
    },

    end() {
      for (const s of sessions) {
        if (!s.end_ts) s.end_reason = 'aberta_no_fim_do_lote';
        s.duration_s = s.end_ts ? Math.round((toMs(s.end_ts) - toMs(s.start_ts)) / 1000) : null;
        // "id", "crontab -e", "tar czf backup" tem fase mas sao rotina de admin: so o nivel conta
        s.suspicious = s.commands.filter((c) => c.level === 'err' || c.level === 'warning').length;
        s.stages = [...new Set(s.commands.map((c) => c.stage).filter(Boolean))];
        s.ambiguous = s.commands.some((c) => c.ambiguous_login);
      }
      return { sessions, unattributed, overflow };
    },
  };
}
