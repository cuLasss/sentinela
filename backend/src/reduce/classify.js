/**
 * Classificacao semantica de evento.
 *
 * Existe por dois motivos que so ficaram visiveis testando contra o servidor real:
 *
 * 1. SEVERIDADE DA FONTE MENTE. O journald registra falha de autenticacao do sshd
 *    com PRIORITY=6 (info). Um ataque de credential spraying em andamento — dezenas
 *    de usuarios invalidos, varios IPs — chega ao ranking com a mesma prioridade de
 *    "Started Session 1488 of user root". Sem um piso de severidade por tipo de
 *    evento, o ataque e cortado pelo limite de eventos antes de chegar ao modelo.
 *
 * 2. O TIPO E MAIS ESTAVEL QUE O TEXTO. "Failed password for invalid user ali" e
 *    "...for invalid user asterisk" sao a mesma coisa acontecendo; agrupar por tipo
 *    + assinatura mascarada colapsa a rajada num evento com contagem, que e como o
 *    analista pensa.
 *
 * O campo `event_type` casa com o CanonicalEvent do SDD (secao 9.1), entao o mesmo
 * vocabulario serve pro guarda de regras (secao 10.3) e pro bundle do dashboard.
 */

const SEVERITY_ORDER = ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug'];
const rankOf = (s) => {
  const i = SEVERITY_ORDER.indexOf(s);
  return i === -1 ? SEVERITY_ORDER.length : i;
};

/**
 * `floor` = severidade MINIMA. Nunca rebaixa o que a fonte declarou; so eleva
 * quando a fonte subestima. Um [crit] do nginx continua crit.
 */
const RULES = [
  // --- recursos: quase sempre a causa raiz de verdade ---
  { type: 'kernel.oom_kill', re: /Out of memory: Killed? process|oom[-_]kill|invoked oom-killer/i, floor: 'crit' },
  { type: 'systemd.oomd_kill', re: /systemd-oomd.*[Kk]illed|Killed .* due to memory pressure/i, floor: 'crit' },
  { type: 'disk.no_space', re: /No space left on device|Read-only file system|disk quota exceeded/i, floor: 'crit' },
  { type: 'disk.io_error', re: /I\/O error|Buffer I\/O error|blk_update_request/i, floor: 'err' },

  // --- systemd: ciclo de vida de servico ---
  { type: 'systemd.unit_failed', re: /Failed to start |entered failed state|Failed with result|Main process exited, code=(?:exited|killed), status=(?!0\b)/i, floor: 'err' },
  { type: 'systemd.unit_restart', re: /Scheduled restart job|Stopped .*\.service|Starting .*\.\.\./i, floor: 'info' },

  // --- autenticacao: severidade da fonte e sempre baixa demais ---
  { type: 'auth.ssh.root_accepted', re: /Accepted (?:password|publickey|keyboard-interactive) for root /i, floor: 'warning' },
  { type: 'auth.ssh.accepted', re: /Accepted (?:password|publickey|keyboard-interactive) for /i, floor: 'notice' },
  { type: 'auth.ssh.invalid_user', re: /Invalid user |for invalid user /i, floor: 'warning' },
  { type: 'auth.ssh.failed', re: /Failed password for|Failed publickey for|authentication failure/i, floor: 'warning' },
  { type: 'auth.sudo', re: /sudo:.*COMMAND=/i, floor: 'notice' },
  { type: 'auth.pam_fail', re: /pam_unix\([^)]*\): authentication failure/i, floor: 'warning' },
  { type: 'net.ssh.preauth_reset', re: /kex_exchange_identification|Connection (?:closed|reset) by .*\[preauth\]/i, floor: 'info' },

  // --- web ---
  { type: 'web.bind_failed', re: /bind\(\) to .+ failed/i, floor: 'emerg' },
  { type: 'web.upstream_failed', re: /upstream (?:timed out|prematurely closed)|connect\(\) failed .* upstream|no live upstreams/i, floor: 'err' },
  { type: 'web.forbidden_by_rule', re: /access forbidden by rule/i, floor: 'notice' },
  { type: 'web.tls_error', re: /SSL_read\(\) failed|SSL_do_handshake\(\) failed|SSL_write\(\) failed/i, floor: 'notice' },
  { type: 'web.worker_exit', re: /worker process \d+ exited on signal/i, floor: 'err' },

  // --- aplicacao ---
  { type: 'app.exception', re: /Traceback \(most recent call last\)|Unhandled (?:exception|rejection)|panic:|FATAL ERROR:/i, floor: 'err' },
  { type: 'app.db_error', re: /could not connect to server|too many connections|deadlock detected|connection refused.*(?:5432|3306|6379)/i, floor: 'err' },
];

export function classify(message, sourceSeverity = 'info') {
  for (const rule of RULES) {
    if (rule.re.test(message)) {
      const severity = rankOf(rule.floor) < rankOf(sourceSeverity) ? rule.floor : sourceSeverity;
      return { event_type: rule.type, severity };
    }
  }
  return { event_type: null, severity: sourceSeverity };
}

/**
 * Normalizacao semantica ANTES do mascaramento generico.
 *
 * Nomes de usuario numa rajada de spray sao dados variaveis, exatamente como PID
 * ou IP — mas o mascarador generico nao tem como saber que "ali" e um usuario e
 * nao uma palavra. Sem isso, `Failed password for invalid user ali` e
 * `...for invalid user asterisk` viram assinaturas diferentes, o baseline nao casa
 * com nada e 290 de 300 eventos aparecem como "novos", que e o mesmo que nenhum.
 */
export function normalizeEntities(message) {
  return String(message)
    .replace(/\b((?:invalid|authenticating|illegal) user)\s+[^\s]+/gi, '$1 <USER>')
    .replace(/\b(password|publickey|keyboard-interactive) for\s+(?!invalid\b|authenticating\b|illegal\b)[^\s]+/gi, '$1 for <USER>')
    .replace(/\bfor user\s+[^\s]+/gi, 'for user <USER>')
    .replace(/\buser=[^\s]+/gi, 'user=<USER>')
    .replace(/\bruser=[^\s]*/gi, 'ruser=<USER>')
    .replace(/\blogname=[^\s]*/gi, 'logname=<USER>');
}
