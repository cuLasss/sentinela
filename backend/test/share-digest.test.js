import test from 'node:test';
import assert from 'node:assert/strict';

process.env.SENTINELA_SECRET = 'segredo-de-teste-que-nao-vale-nada';

const { signResult, openResult } = await import('../src/live/share.js');
const { createDigest, nextDue } = await import('../src/live/digest.js');
const { createMeter, snapshot, recordRun } = await import('../src/stats.js');
const { normalizeEvent } = await import('../src/security/normalize.js');
const { createLineParser } = await import('../src/pipeline/generic.js');

test('link de resultado: abre o que foi assinado e recusa qualquer letra trocada', () => {
  const summary = { cenario: { id: 'x', titulo: 'Invasão pelo site' }, linhas: 129924, avisos: [{ titulo: '🚨 Web shell', prova: [{ id: 'ev_00001', ref: 'access.log:42' }] }] };
  const token = signResult(summary);
  assert.match(token, /^[\w-]+\.[\w-]+$/, 'so caracteres que sobrevivem num link');
  const back = openResult(token);
  assert.equal(back.linhas, 129924);
  assert.equal(back.avisos[0].prova[0].ref, 'access.log:42');

  // conteudo trocado (mesmo comprimento) com a assinatura antiga: recusado antes de ser lido
  const [body, sig] = token.split('.');
  const forged = `${body.slice(0, 10)}${body[10] === 'A' ? 'B' : 'A'}${body.slice(11)}.${sig}`;
  assert.throws(() => openResult(forged), (e) => e.status === 403);
  // conteudo novo assinado por outro segredo nao passa
  const other = signResult({ linhas: 1 });
  assert.throws(() => openResult(`${other.split('.')[0]}.${sig}`), (e) => e.status === 403);
  // cortado ao copiar, vazio ou gigante: mensagem clara, nunca exceção crua
  assert.throws(() => openResult(body), (e) => e.status === 400);
  assert.throws(() => openResult(''), (e) => e.status === 400);
  assert.throws(() => openResult('a'.repeat(20_000)), (e) => e.status === 400);
});

const parse = createLineParser('auth.log');
const ev = (line) => {
  const e = parse(line);
  return e ? normalizeEvent(e) : null;
};

test('resumo da semana: conta tentativas sem contar duas vezes a mesma, IPs, contas e caminhos', () => {
  let now = Date.parse('2026-11-17T12:00:00Z');
  const d = createDigest({ now: () => now });
  const lines = [
    'Nov 17 09:00:01 web01 sshd[100]: Invalid user admin from 198.51.100.7 port 40001',
    'Nov 17 09:00:01 web01 sshd[100]: Failed password for invalid user admin from 198.51.100.7 port 40001 ssh2',
    'Nov 17 09:00:03 web01 sshd[100]: Failed password for invalid user admin from 198.51.100.7 port 40001 ssh2',
    'Nov 17 09:00:05 web01 sshd[101]: Failed password for root from 203.0.113.9 port 50000 ssh2',
    'Nov 17 09:00:06 web01 sshd[101]: Failed password for root from 203.0.113.9 port 50000 ssh2',
    'Nov 17 09:00:07 web01 sshd[102]: Invalid user oracle from 203.0.113.9 port 50002',
    'Nov 17 09:00:09 web01 sshd[103]: Accepted publickey for deploy from 10.0.0.5 port 51000 ssh2',
  ];
  for (const l of lines) d.feed(ev(l));
  const web = createLineParser('access.log');
  for (const l of [
    '192.0.2.44 - - [17/Nov/2026:09:01:00 +0000] "GET /.env HTTP/1.1" 404 162 "-" "Mozilla/5.0 zgrab/0.x"',
    '192.0.2.44 - - [17/Nov/2026:09:01:01 +0000] "GET /.env HTTP/1.1" 404 162 "-" "Mozilla/5.0 zgrab/0.x"',
    '192.0.2.45 - - [17/Nov/2026:09:01:02 +0000] "GET /wp-login.php HTTP/1.1" 404 162 "-" "Mozilla/5.0 zgrab/0.x"',
    '10.0.0.8 - - [17/Nov/2026:09:01:03 +0000] "GET / HTTP/1.1" 200 5120 "-" "Mozilla/5.0"',
  ]) {
    const e = web(l);
    if (e) d.feed(normalizeEvent(e));
  }
  const x = d.numbers();
  // admin: "Invalid user" + 2 senhas = 2 tentativas; root: 2; oracle (so Invalid user): 1
  assert.equal(x.tentativas_ssh, 5);
  assert.equal(x.varreduras_web, 3);
  assert.equal(x.ips_hostis, 4, 'o login legitimo e o acesso comum nao contam');
  assert.deepEqual(x.contas_mais_tentadas[0], { conta: 'admin', vezes: 2 });
  assert.equal(x.caminhos_mais_procurados[0].caminho, '/.env');
  assert.equal(x.linhas, 11);

  now = Date.parse('2026-11-24T12:00:00Z');
  const msg = d.build({ host: 'web01', usage: { cpu_media: 0.4, memoria_pico_mb: 96 }, tz: 'UTC' });
  assert.equal(msg.kind, 'resumo');
  assert.equal(msg.severity, 'info');
  assert.match(msg.title, /Resumo da semana · web01/);
  assert.match(msg.body, /5 tentativas de login no SSH/);
  assert.match(msg.body, /vindas de 4 IPs diferentes/);
  assert.match(msg.body, /nenhum caso aberto: foi tudo ruído de robô, sem acesso/);
  assert.match(msg.body, /0,4% de um núcleo e no máximo 96 MB/);
  assert.deepEqual(msg.actions, []);

  // aviso no periodo: o resumo cita e sobe a severidade
  d.noteNotice({ kind: 'invasao', severity: 'critica', title: '🚨 Invasão pelo SSH · web01', ts_log: '2026-11-19T03:12:00Z' });
  d.noteNotice({ kind: 'resumo', severity: 'info', title: 'nao conta' });
  const hot = d.build({ host: 'web01', tz: 'UTC' });
  assert.equal(hot.severity, 'critica');
  assert.match(hot.body, /1 aviso enviado:\n {3}🚨 Invasão pelo SSH · web01 \(qui 19\/11 03:12\)/);
  assert.equal(hot.actions.length, 1);

  d.reset(now);
  assert.equal(d.numbers().tentativas_ssh, 0);
  assert.equal(d.numbers().avisos, 0);
});

test('resumo: proximo envio na segunda 9h (ou amanha 9h no diario)', () => {
  const wed = new Date(2026, 10, 18, 15, 30).getTime(); // quarta 18/11 15:30 local
  const due = new Date(nextDue(wed));
  assert.equal(due.getDay(), 1);
  assert.equal(due.getDate(), 23);
  assert.equal(due.getHours(), 9);
  // na hora exata: o proximo e da semana que vem, nao o mesmo instante
  assert.equal(new Date(nextDue(due.getTime())).getDate(), 30);
  // segunda 8h: ainda hoje
  assert.equal(new Date(nextDue(new Date(2026, 10, 23, 8, 0).getTime())).getDate(), 23);
  const daily = new Date(nextDue(wed, { period: 'diario', hour: 7 }));
  assert.equal(daily.getDate(), 19);
  assert.equal(daily.getHours(), 7);
});

test('transparencia: medidor e foto publica so com numeros agregados', () => {
  const m = createMeter();
  let s = 0;
  for (let i = 0; i < 2e6; i++) s += Math.sqrt(i);
  assert.ok(s > 0);
  const r = m.read();
  assert.ok(r.cpu_media >= 0 && r.memoria_pico_mb > 0);
  m.stop();
  recordRun({ lines: 200_000, ms: 2_000, benchmark: true });
  // arquivo de visitante (51 milhoes de linhas em branco "em 2 s") conta no total, nunca no recorde
  recordRun({ lines: 51_000_000, ms: 2_000 });
  const snap = snapshot({ analysesOpen: 2, labsRunning: 1 });
  assert.equal(snap.agora.analises_abertas, 2);
  assert.equal(snap.recorde.lines_per_s, 100_000);
  assert.equal(snap.ultima, undefined, 'a ultima analise de um visitante nao aparece');
  assert.ok(snap.total.lines >= 200_000);
  // nada que identifique a maquina ou quem visita
  const text = JSON.stringify(snap);
  assert.doesNotMatch(text, /hostname|\b\d{1,3}(\.\d{1,3}){3}\b|\/home|\/var/);
});
