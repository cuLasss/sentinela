import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

/**
 * Login de app e de API (/api/auth/login, /oauth/token, /session): o robo
 * recebe 401 sessenta vezes e um 200 no mesmo endpoint, e logo exporta MB da
 * API. O 2xx depois da rajada de 4xx e a senha certa; os MB depois desse login
 * sao os dados saindo. E o que nao pode virar incidente: o usuario que erra a
 * senha 3 vezes, o token vencido do app, a renovacao do token, o formulario
 * que devolve 200 a senha errada e o escritorio atras de um IP.
 */
const an = await import('../src/pipeline/analysis.js');
const { normalizeEvent } = await import('../src/security/normalize.js');
const { compileRule } = await import('../src/security/guard.js');
const { buildRuleReport } = await import('../src/report/deterministic.js');

async function run(name, lines) {
  const dir = await mkdtemp(join(tmpdir(), 'sentinela-teste-'));
  const p = join(dir, name);
  await writeFile(p, lines.join('\n'));
  const a = an.create({ name, origin: 'upload' });
  await an.addServerFile(a, p, { owned: false });
  await an.run(a);
  assert.equal(a.status, 'ready', a.error);
  const o = an.overview(a);
  const report = buildRuleReport(a.context).markdown;
  await an.remove(a.id);
  await rm(dir, { recursive: true, force: true });
  return { o, report };
}
const analyze = async (name, lines) => (await run(name, lines)).o;
const rules = (o) => o.alerts.map((x) => x.rule_id);
const alert = (o, id) => o.alerts.find((x) => x.rule_id === id);
const actor = (o, ip) => o.actors.find((x) => x.ip === ip);

const UA = 'Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0';
const BOT = 'python-requests/2.31.0';
// segundos desde meia-noite → linha do access log
const hms = (s) => [Math.floor(s / 3600), Math.floor(s / 60) % 60, s % 60].map((x) => String(x).padStart(2, '0')).join(':');
const W = (ip, s, req, st, bytes, ua = UA) => `${ip} - - [26/Nov/2026:${hms(s)} +0000] "${req} HTTP/1.1" ${st} ${bytes} "-" "${ua}"`;
const T0 = 2 * 3600;
// o site de fundo: o painel servido a 30 IPs (paginas de 12 KB)
const SITE = Array.from({ length: 30 }, (_, i) => W(`198.51.100.${30 + i}`, T0 + i, 'GET /painel', 200, 12000));

const ATK = '203.0.113.33';
const STUFFING = [
  ...SITE,
  ...Array.from({ length: 60 }, (_, i) => W(ATK, T0 + 120 + i, 'POST /api/auth/login', 401, 45, BOT)),
  W(ATK, T0 + 181, 'POST /api/auth/login', 200, 512, BOT),
  ...Array.from({ length: 5 }, (_, i) => W(ATK, T0 + 182 + i, `GET /api/contribuintes/export?page=${i}`, 200, 9_000_000, BOT)),
];

// ─────────────── 1. o ataque: 401 x 60, um 200 e a exportacao ───────────────

test('credential stuffing na API: 60 recusas, um 200 no mesmo endpoint e 43 MB exportados sao invasao confirmada, num caso so', async () => {
  const { o, report } = await run('access.log', STUFFING);
  assert.equal(o.assessment.verdict, 'incidente_confirmado');
  const login = alert(o, 'web-login-app-depois-de-forca-bruta');
  assert.equal(login.severity, 'alta');
  assert.equal(login.access_proof, 'sempre');
  assert.match(login.reason, /^60 senhas recusadas em \/api\/auth\/login vindas de 203\.0\.113\.33.*\(\/api\/auth\/login → 200\)$/);
  const coleta = alert(o, 'web-coleta-depois-do-login');
  assert.equal(coleta.severity, 'alta');
  assert.equal(coleta.count, 5);
  assert.match(coleta.reason, /baixou 42,9 MB de rotas de dados \(5 respostas/);
  // o mesmo caso: o login prova o acesso, a exportacao e a fase de exfiltracao
  assert.equal(o.cases.length, 1);
  assert.equal(login.case_id, coleta.case_id);
  assert.ok(o.cases[0].stages.includes('acesso_inicial') && o.cases[0].stages.includes('exfiltracao'), o.cases[0].stages.join(','));
  assert.deepEqual(o.cases[0].entities.access_ips, [ATK]);
  assert.equal(actor(o, ATK).role, 'invasor');
  // o 200 da API nao e mais uma senha errada
  assert.match(alert(o, 'web-forca-bruta-login').reason, /tentou 60 senhas/);
  assert.match(report, /errou a senha no login do site várias vezes.*POST `\/api\/auth\/login` → 200/);
  assert.match(report, /Dados saíram do servidor: 203\.0\.113\.33 baixou 42,9 MB/);
});

test('login de app e de API pelo nome do endpoint; renovar token e rota que so termina em "session" nao sao login', () => {
  const kind = (req, st = 401) => {
    const line = W(ATK, T0, req, st, 45, BOT);
    const ev = normalizeEvent({ line, message: line, level: null, multiline: false, raw_ref: { file: 'access.log', line_no: 1 } });
    return ev.event_type === 'web.login_attempt' ? ev.login.kind : ev.event_type;
  };
  for (const r of ['/api/auth/login', '/v1/login', '/api/v1/auth/token', '/oauth/token', '/api/sessions', '/v1/authenticate', '/api/auth', '/connect/token']) assert.equal(kind(`POST ${r}`), 'api', r);
  for (const r of ['/login', '/signin', '/sign-in', '/users/sign_in', '/auth', '/session', '/sessions', '/authenticate', '/auth/login']) assert.equal(kind(`POST ${r}`), 'form', r);
  for (const r of ['/wp-login.php', '/blog/xmlrpc.php']) assert.equal(kind(`POST ${r}`, 200), 'wordpress', r);
  for (const r of ['/api/auth/refresh', '/api/token/refresh', '/oauth/token?grant_type=refresh_token', '/api/upload/session', '/payments/token', '/api/chat/sessions']) assert.equal(kind(`POST ${r}`), 'web.request', r);
  // GET na tela de login e 404 de robo procurando o login nao sao tentativa
  assert.equal(kind('GET /api/auth/login', 200), 'web.request');
  assert.equal(kind('POST /api/auth/login', 404), 'web.request');
});

// ─────────────── 2. WordPress continua como era ───────────────

test('WordPress: 200 no wp-login.php e a senha errada; o 302 prova o acesso, e o 200 depois do bloqueio (403) nao', async () => {
  const BR = '203.0.113.71';
  const ok = await analyze('access.log', [
    ...SITE,
    ...Array.from({ length: 12 }, (_, i) => W(BR, T0 + 100 + i * 2, 'POST /wp-login.php', 200, 4300, BOT)),
    W(BR, T0 + 130, 'POST /wp-login.php', 302, 0, BOT),
    W(BR, T0 + 131, 'GET /wp-admin/', 200, 51234, BOT),
  ]);
  assert.equal(alert(ok, 'web-login-depois-de-forca-bruta').severity, 'alta');
  assert.ok(!rules(ok).includes('web-login-app-depois-de-forca-bruta'), rules(ok).join(','));
  assert.equal(ok.assessment.verdict, 'incidente_confirmado');

  const locked = await analyze('access.log', [
    ...SITE,
    ...Array.from({ length: 15 }, (_, i) => W(BR, T0 + 100 + i * 2, 'POST /wp-login.php', 403, 220, BOT)),
    W(BR, T0 + 140, 'POST /wp-login.php', 200, 4300, BOT),
  ]);
  assert.ok(rules(locked).includes('web-forca-bruta-login'));
  assert.ok(!rules(locked).some((r) => r.startsWith('web-login-')), rules(locked).join(','));
  assert.equal(locked.assessment.verdict, 'tentativa_sem_sucesso');
});

// ─────────────── 3. o que nao pode virar incidente ───────────────

test('usuario erra a senha 3 vezes, entra e usa o app (ate exporta um relatorio grande): nenhum alerta', async () => {
  const U = '198.51.100.90';
  const o = await analyze('access.log', [
    ...SITE,
    W(U, T0 + 100, 'POST /api/auth/login', 401, 45),
    W(U, T0 + 107, 'POST /api/auth/login', 401, 45),
    W(U, T0 + 115, 'POST /api/auth/login', 401, 45),
    W(U, T0 + 124, 'POST /api/auth/login', 200, 512),
    ...Array.from({ length: 8 }, (_, i) => W(U, T0 + 130 + i * 20, `GET /api/pedidos?pagina=${i}`, 200, 18_000)),
    // download grande de quem nao invadiu nada e uso do site
    W(U, T0 + 400, 'GET /api/relatorios/export?mes=11', 200, 9_000_000),
  ]);
  assert.deepEqual(rules(o), []);
  assert.equal(o.cases.length, 0);
  assert.equal(o.assessment.verdict, 'sem_sinal');
});

test('trafego normal de API com 401 de token vencido, renovacao e login de volta: nenhum alerta', async () => {
  const lines = [...SITE];
  for (let u = 0; u < 6; u++) {
    const ip = `198.51.100.${100 + u}`;
    const t = T0 + 60 + u * 7;
    lines.push(W(ip, t, 'GET /api/pedidos', 200, 15_000), W(ip, t + 300, 'GET /api/pedidos', 401, 60));
    // metade renova o token; a outra metade tem o refresh vencido e entra de novo
    if (u % 2) lines.push(W(ip, t + 301, 'POST /api/auth/refresh', 200, 480));
    else lines.push(W(ip, t + 301, 'POST /api/auth/refresh', 401, 60), W(ip, t + 340, 'POST /api/auth/login', 200, 512));
    lines.push(W(ip, t + 345, 'GET /api/pedidos', 200, 15_000), W(ip, t + 360, 'POST /api/pedidos', 201, 900));
  }
  const o = await analyze('access.log', lines.sort((x, y) => x.slice(x.indexOf('[')).localeCompare(y.slice(y.indexOf('[')))));
  assert.deepEqual(rules(o), []);
  assert.equal(o.assessment.verdict, 'sem_sinal');
});

test('app em laco renovando token vencido (30 x 401 no refresh) e o usuario entrando de novo: nao e forca bruta', async () => {
  const C = '198.51.100.120';
  const o = await analyze('access.log', [
    ...SITE,
    ...Array.from({ length: 30 }, (_, i) => W(C, T0 + 100 + i, 'POST /api/auth/refresh', 401, 60)),
    W(C, T0 + 150, 'POST /api/auth/login', 200, 512),
    ...Array.from({ length: 15 }, (_, i) => W(C, T0 + 200 + i, 'POST /oauth/token?grant_type=refresh_token', 401, 70)),
    W(C, T0 + 240, 'POST /oauth/token', 200, 900),
  ]);
  assert.deepEqual(rules(o), []);
  assert.equal(o.assessment.verdict, 'sem_sinal');
});

test('formulario que devolve 200 a senha errada e 429 no limite: o 200 depois dos 429 nao prova acesso', async () => {
  const R = '203.0.113.80';
  const o = await analyze('access.log', [
    ...SITE,
    ...Array.from({ length: 4 }, (_, i) => W(R, T0 + 100 + i, 'POST /login', 200, 5100, BOT)),
    ...Array.from({ length: 15 }, (_, i) => W(R, T0 + 110 + i, 'POST /login', 429, 160, BOT)),
    W(R, T0 + 130, 'POST /login', 200, 5100, BOT),
  ]);
  assert.ok(!rules(o).includes('web-login-app-depois-de-forca-bruta'), rules(o).join(','));
  assert.ok(rules(o).includes('web-forca-bruta-login'));
  assert.equal(o.cases.length, 0);
  assert.equal(o.assessment.verdict, 'tentativa_sem_sucesso');
});

test('escritorio atras de um IP: muita gente entrando na API, com 401 no meio dos 200, nao e invasao', async () => {
  const NAT = '198.51.100.200';
  const lines = [...SITE];
  for (let i = 0; i < 16; i++) {
    lines.push(W(NAT, T0 + 100 + i * 30, 'POST /api/auth/login', 401, 45));
    if (i % 3 === 2) lines.push(W(NAT, T0 + 110 + i * 30, 'POST /api/auth/login', 200, 512));
  }
  const o = await analyze('access.log', lines);
  assert.ok(!rules(o).includes('web-login-app-depois-de-forca-bruta'), rules(o).join(','));
  assert.equal(o.cases.length, 0);
});

test('12 senhas erradas em ritmo de gente, login e exportacao: suspeita, a exportacao fica so auditavel', async () => {
  const H = '198.51.100.150';
  const o = await analyze('access.log', [
    ...SITE,
    ...Array.from({ length: 12 }, (_, i) => W(H, T0 + 100 + i * 9, 'POST /api/auth/login', 401, 45)),
    W(H, T0 + 220, 'POST /api/auth/login', 200, 512),
    W(H, T0 + 260, 'GET /api/relatorios/export', 200, 9_000_000),
  ]);
  const login = alert(o, 'web-login-app-depois-de-forca-bruta');
  assert.equal(login.severity, 'media');
  assert.equal(login.capped, 'ritmo_humano');
  const coleta = alert(o, 'web-coleta-depois-do-login');
  assert.equal(coleta.severity, 'baixa');
  assert.equal(coleta.capped, 'acesso_sem_prova');
  assert.equal(o.cases.length, 0);
  assert.notEqual(o.assessment.verdict, 'incidente_confirmado');
});

test('value_sum precisa do campo que soma; acesso-inedito so aceita duracao', () => {
  const base = { id: 'x', title: 'x', level: 'low', detection: { a: { event_type: 'web.request' } } };
  assert.throws(() => compileRule({ ...base, correlation: { type: 'value_sum', condition: { gte: 1 } } }, 'x.yml'), /value_sum precisa de correlation.field/);
  assert.throws(() => compileRule({ ...base, detection: { a: { event_type: 'y' }, b: { event_type: 'z' } }, correlation: { type: 'temporal_ordered', rules: ['a', 'b'], 'acesso-inedito': 'um dia' } }, 'x.yml'), /acesso-inedito/);
});
