import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

/**
 * Contas e sessoes: o dono da conta entrando no meio de um spray, as variantes
 * de UID 0 (--uid 0, -ou0, a linha do usermod, a sessao com uid=0), log
 * sobrescrito com cp/mv, a linha do useradd ligada ao sudo que a rodou, a conta
 * da colega criada pelo admin e o robo que acerta a senha do root em poucas.
 */
const an = await import('../src/pipeline/analysis.js');
const { classifyCommand, normalizeEvent, createdAccount } = await import('../src/security/normalize.js');

async function analyze(name, lines) {
  const dir = await mkdtemp(join(tmpdir(), 'sentinela-teste-'));
  const p = join(dir, name);
  await writeFile(p, lines.join('\n'));
  const a = an.create({ name, origin: 'upload' });
  await an.addServerFile(a, p, { owned: false });
  await an.run(a);
  assert.equal(a.status, 'ready', a.error);
  const o = an.overview(a);
  await an.remove(a.id);
  await rm(dir, { recursive: true, force: true });
  return o;
}
const alert = (o, id) => o.alerts.find((x) => x.rule_id === id);
const actor = (o, ip) => o.actors.find((x) => x.ip === ip);
const pad = (n) => String(n).padStart(2, '0');

const SUDO = (d, t, user, cmd) => `Nov ${d} ${t} web01 sudo:   ${user} : TTY=pts/0 ; PWD=/home/${user} ; USER=root ; COMMAND=${cmd}`;
const LOGIN = (d, t, pid, user, ip, method = 'password', uid = 1000) => [
  `Nov ${d} ${t} web01 sshd[${pid}]: Accepted ${method} for ${user} from ${ip} port 51000 ssh2${method === 'publickey' ? ': ED25519 SHA256:AbCdEf0123456789' : ''}`,
  `Nov ${d} ${t} web01 sshd[${pid}]: pam_unix(sshd:session): session opened for user ${user}(uid=${uid}) by (uid=0)`,
];

// ─────────── 1. o dono da conta no meio do spray ───────────

const ANA = '198.51.100.20';
const HISTORY = [20, 21, 22, 23, 24, 25].flatMap((d, i) => LOGIN(d, '09:00:00', 6020 + i, 'ana', ANA));
const SPRAY = Array.from({ length: 30 }, (_, i) => `Nov 26 05:${pad(Math.floor(i / 6))}:${pad((i % 6) * 2 + 2)} web01 sshd[${8001 + i}]: Failed password for ana from 203.0.113.${101 + i} port ${50001 + i} ssh2`);
const ANA_ENTERS = [
  `Nov 26 05:06:50 web01 sshd[9000]: Failed password for ana from ${ANA} port 51000 ssh2`,
  ...LOGIN(26, '05:07:00', 9001, 'ana', ANA),
  SUDO(26, '05:07:30', 'ana', '/usr/bin/apt -y upgrade'),
];

test('spray de 30 IPs na conta ana e ela (6 dias de historia no mesmo IP) erra uma vez e entra: o ataque fica no caso, o IP dela fica suspeito e fora do bloqueio', async () => {
  const o = await analyze('auth.log', [...HISTORY, ...SPRAY, ...ANA_ENTERS]);
  const spray = alert(o, 'ssh-spray-distribuido-com-acesso');
  assert.equal(spray.severity, 'alta');
  assert.equal(spray.capped, 'dono_da_conta');
  assert.match(spray.reason, /já tinha entrado como ana antes.*errou a senha só 1 vez/);
  assert.notEqual(o.assessment.verdict, 'incidente_confirmado');
  const c = o.cases[0];
  assert.ok(c, 'o spray continua visivel como ataque');
  assert.deepEqual(c.entities.access_ips, []);
  assert.ok(!c.entities.ips.includes(ANA), 'fora da lista que vira "ufw deny"');
  assert.deepEqual(c.entities.ambiguous_ips, [ANA]);
  assert.equal(actor(o, ANA).role, 'suspeito');
  assert.match(actor(o, ANA).suspect_why, /mesmo IP de onde a conta já entrava antes.*confirme com ele antes de bloquear/);
});

test('o mesmo spray sem a historia (ou com o IP errando mais que duas vezes) continua invasao comprovada', async () => {
  const fresh = await analyze('auth.log', [...SPRAY, ...ANA_ENTERS]);
  assert.equal(alert(fresh, 'ssh-spray-distribuido-com-acesso').severity, 'critica');
  assert.equal(fresh.assessment.verdict, 'incidente_confirmado');
  assert.equal(actor(fresh, ANA).role, 'invasor');

  const more = [1, 2].map((k) => `Nov 26 05:06:4${k} web01 sshd[900${k}]: Failed password for ana from ${ANA} port 5100${k} ssh2`);
  const o = await analyze('auth.log', [...HISTORY, ...SPRAY, ...more, ...ANA_ENTERS]);
  assert.equal(alert(o, 'ssh-spray-distribuido-com-acesso').severity, 'critica');
});

// ─────────── 2. UID 0 e log sobrescrito ───────────

test('UID 0 em todas as formas do useradd/usermod; o resto continua conta comum', () => {
  for (const c of ['/usr/sbin/usermod --non-unique --uid 0 backup', '/usr/sbin/usermod --uid=0 backup', '/usr/sbin/useradd -ou0 -g0 -M sysmon', '/usr/sbin/useradd -o -u0 x', '/usr/sbin/useradd -o -u 0 -g 0 -M sysupd', '/usr/sbin/adduser --uid 0 --gecos x y'])
    assert.equal(classifyCommand(c)?.type, 'privesc.uid0_account', c);
  for (const c of ['/usr/sbin/useradd -u 1000 bob', '/usr/sbin/useradd -m -u 1003 -U joao', '/usr/sbin/usermod -U bob', '/usr/sbin/useradd -m -c "user 0" bob'])
    assert.notEqual(classifyCommand(c)?.type, 'privesc.uid0_account', c);
  assert.equal(createdAccount('/usr/sbin/usermod --uid 0 --shell /bin/bash backup'), 'backup');
  assert.equal(createdAccount('/usr/sbin/useradd -ou0 -g0 -M sysmon'), 'sysmon');
});

test('cp, mv e install POR CIMA do log do sistema sao adulteracao; copiar o log para outro lugar nao', () => {
  for (const c of ['/usr/bin/mv /tmp/clean /var/log/auth.log', '/usr/bin/cp /tmp/x /var/log/syslog', '/usr/bin/install -m 640 /dev/null /var/log/wtmp', 'sh -c "cp /tmp/a /var/log/secure && echo ok"'])
    assert.equal(classifyCommand(c)?.type, 'defense.log_tamper', c);
  for (const c of ['/usr/bin/cp /var/log/auth.log /root/auth.bak', '/usr/bin/mv /var/log/auth.log.1 /tmp/', '/usr/bin/cp /var/log/syslog /var/log/syslog.bak'])
    assert.notEqual(classifyCommand(c)?.type, 'defense.log_tamper', c);
});

test('linha do usermod trocando o UID para 0 e sessao com uid=0 de conta que nao e root viram eventos de UID 0', () => {
  const ev = (msg) => normalizeEvent({ line: `Nov 26 03:13:31 ${msg}`, message: msg, level: null, multiline: false, raw_ref: { file: 'x', line_no: 1 } });
  const mod = ev("web01 usermod[6200]: change user 'backup' UID from '34' to '0'");
  assert.equal(mod.event_type, 'privesc.uid0_account');
  assert.equal(mod.target_user, 'backup');
  assert.equal(ev("web01 usermod[6200]: change user 'backup' UID from '34' to '1034'").event_type, null);
  const s = ev('web01 sshd[6301]: pam_unix(sshd:session): session opened for user backup(uid=0) by (uid=0)');
  assert.equal(s.event_type, 'privesc.uid0_session');
  assert.equal(s.target_user, 'backup');
  assert.equal(ev('web01 sshd[6301]: pam_unix(sshd:session): session opened for user root(uid=0) by (uid=0)').event_type, 'auth.session.opened');
});

test('usermod --non-unique --uid 0, a linha do usermod, mv por cima do auth.log e login da conta com uid=0 de outro IP: incidente com os dois IPs', async () => {
  const o = await analyze('auth.log', [
    ...LOGIN(26, '03:12:44', 6101, 'deploy', '203.0.113.79', 'password', 1002),
    SUDO(26, '03:13:30', 'deploy', '/usr/sbin/usermod --non-unique --uid 0 backup'),
    "Nov 26 03:13:31 web01 usermod[6200]: change user 'backup' UID from '34' to '0'",
    SUDO(26, '03:13:50', 'deploy', '/usr/bin/chsh -s /bin/bash backup'),
    SUDO(26, '03:14:10', 'deploy', '/usr/bin/mv /tmp/clean /var/log/auth.log'),
    'Nov 26 03:14:30 web01 sshd[6101]: pam_unix(sshd:session): session closed for user deploy',
    ...LOGIN(26, '09:00:00', 6301, 'backup', '198.51.100.77', 'password', 0),
  ]);
  assert.equal(alert(o, 'conta-uid0').severity, 'critica');
  assert.ok(alert(o, 'adulteracao-de-log'));
  assert.equal(o.assessment.verdict, 'incidente_confirmado');
  assert.deepEqual([...o.cases[0].entities.access_ips].sort(), ['198.51.100.77', '203.0.113.79']);
  assert.equal(actor(o, '203.0.113.79').role, 'invasor');
  assert.equal(actor(o, '198.51.100.77').role, 'invasor');
});

test('so a sessao com uid=0 de uma conta que nao e root ja e critica', async () => {
  const o = await analyze('auth.log', LOGIN(26, '09:00:00', 6301, 'backup', '198.51.100.77', 'password', 0));
  assert.equal(alert(o, 'conta-uid0').severity, 'critica');
  assert.equal(o.assessment.verdict, 'incidente_confirmado');
});

test('useradd -ou0 por sudo: a linha do useradd herda a sessao, e o caso leva o IP de quem rodou', async () => {
  const o = await analyze('auth.log', [
    ...LOGIN(26, '03:12:44', 6101, 'deploy', '203.0.113.79', 'password', 1002),
    SUDO(26, '03:13:30', 'deploy', '/usr/sbin/useradd -ou0 -g0 -M sysmon'),
    'Nov 26 03:13:30 web01 useradd[6200]: new user: name=sysmon, UID=0, GID=0, home=/home/sysmon, shell=/bin/sh, from=/dev/pts/0',
    'Nov 26 03:14:30 web01 sshd[6101]: pam_unix(sshd:session): session closed for user deploy',
  ]);
  const c = o.cases[0];
  assert.equal(c.severity, 'critica');
  assert.deepEqual(c.entities.ips, ['203.0.113.79']);
  assert.deepEqual(c.entities.access_ips, ['203.0.113.79']);
  assert.equal(actor(o, '203.0.113.79').role, 'invasor');
  assert.ok(Object.values(o.events).some((e) => e.program === 'useradd' && e.login_ids?.length), 'a linha do useradd herdou a sessao do sudo');
});

test('a linha do useradd so herda a sessao do sudo que cita a mesma conta (outra conta ou outro host nao)', async () => {
  const o = await analyze('auth.log', [
    ...LOGIN(26, '03:12:44', 6101, 'deploy', '203.0.113.79', 'publickey', 1002),
    SUDO(26, '03:13:30', 'deploy', '/usr/sbin/useradd -m maria'),
    'Nov 26 03:13:31 web01 useradd[6200]: new user: name=sysmon, UID=0, GID=0, home=/home/sysmon, shell=/bin/sh, from=none',
  ]);
  // o UID 0 aparece, mas sem sessao: nenhum IP no caso
  assert.deepEqual(o.cases[0].entities.ips, []);
});

// ─────────── 3. a conta da colega ───────────

const ONBOARD = [
  ...LOGIN(24, '08:59:58', 2101, 'ana', ANA, 'publickey'),
  SUDO(24, '09:12:30', 'ana', '/usr/sbin/adduser joao'),
  'Nov 24 09:12:30 web01 useradd[3301]: new user: name=joao, UID=1003, GID=1003, home=/home/joao, shell=/bin/bash, from=/dev/pts/0',
  'Nov 24 09:13:05 web01 passwd[3320]: pam_unix(passwd:chauthtok): password changed for joao',
  'Nov 24 09:31:00 web01 sshd[2101]: pam_unix(sshd:session): session closed for user ana',
  ...LOGIN(24, '10:02:19', 4101, 'joao', '198.51.100.21', 'password', 1003),
];

test('admin por chave cria a conta da colega e ela entra 1 h depois, por senha, de outro IP: "Conta nova usada", media, sem caso', async () => {
  const o = await analyze('auth.log', ONBOARD);
  const al = alert(o, 'conta-criada-usada');
  assert.equal(al.severity, 'media');
  assert.equal(al.capped, 'sessao_por_chave');
  assert.equal(al.title, 'Conta nova usada');
  assert.equal(o.cases.length, 0);
  assert.notEqual(o.assessment.verdict, 'incidente_confirmado');
  assert.notEqual(actor(o, '198.51.100.21').role, 'invasor');
});

test('a mesma conta criada com UID 0, ou por sessao de senha, continua porta dos fundos (alta ou mais)', async () => {
  const uid0 = await analyze('auth.log', ONBOARD.map((l) => l.replace('/usr/sbin/adduser joao', '/usr/sbin/useradd -o -u 0 joao').replace('UID=1003', 'UID=0')));
  assert.ok(['alta', 'critica'].includes(alert(uid0, 'conta-criada-usada').severity));
  assert.equal(uid0.assessment.verdict, 'incidente_confirmado');

  const pw = await analyze('auth.log', ONBOARD.map((l) => l.replace('Accepted publickey for ana', 'Accepted password for ana').replace(': ED25519 SHA256:AbCdEf0123456789', '')));
  assert.equal(alert(pw, 'conta-criada-usada').severity, 'alta');
  assert.equal(alert(pw, 'conta-criada-usada').title, 'Conta criada recentemente foi usada para entrar');
});

// ─────────── 4. robo que acerta a senha do root ───────────

const ROOT = (gapS) => {
  const t0 = Date.UTC(2026, 10, 26, 2, 0, 1);
  const at = (k) => new Date(t0 + k * gapS * 1000).toISOString().slice(11, 19);
  return [
    ...Array.from({ length: 6 }, (_, i) => `Nov 26 ${at(i)} web01 sshd[${7001 + i}]: Failed password for root from 203.0.113.50 port ${40001 + i} ssh2`),
    `Nov 26 ${at(6)} web01 sshd[7010]: Accepted password for root from 203.0.113.50 port 40010 ssh2`,
  ];
};

test('seis senhas erradas no root em 15 s e o login como root do mesmo IP: ritmo de maquina, incidente confirmado', async () => {
  const o = await analyze('auth.log', ROOT(3));
  const al = alert(o, 'ssh-acesso-depois-de-erros');
  assert.equal(al.severity, 'critica');
  assert.equal(al.raised, 'robo_no_root');
  assert.equal(o.assessment.verdict, 'incidente_confirmado');
  assert.equal(actor(o, '203.0.113.50').role, 'invasor');
});

test('as mesmas seis no root em ritmo de gente (uma a cada 8 s) continuam suspeita, nao incidente', async () => {
  const o = await analyze('auth.log', ROOT(8));
  assert.equal(alert(o, 'ssh-acesso-depois-de-erros').severity, 'media');
  assert.notEqual(o.assessment.verdict, 'incidente_confirmado');
  assert.notEqual(actor(o, '203.0.113.50').role, 'invasor');
});
