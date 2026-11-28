import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';

import { loadRules, compileRule, createGuard } from '../src/security/guard.js';
import * as an from '../src/pipeline/analysis.js';

const SAMPLE = fileURLToPath(new URL('../../samples/ssh-bruteforce.log', import.meta.url));
const GERADOR = fileURLToPath(new URL('../scripts/gerar-cenario.mjs', import.meta.url));

const ev = (ms, fields) => ({ ts_ms: ms, ts: new Date(ms).toISOString(), raw_ref: { file: 't.log', line_no: ms }, level: 'warning', mitre: [], ...fields });

test('todas as regras YAML carregam, com id unico e tecnica ATT&CK ou categoria operacional', () => {
  const rules = loadRules();
  assert.ok(rules.length >= 15);
  assert.equal(new Set(rules.map((r) => r.id)).size, rules.length);
  for (const r of rules) assert.ok(r.mitre.length || r.category === 'operacional', `${r.id} sem tecnica`);
});

test('regra invalida falha com mensagem que aponta o problema', () => {
  assert.throws(() => compileRule({ id: 'x', title: 'x', level: 'urgente', detection: { a: { event_type: 'y' } } }, 'x.yml'), /level "urgente" invalido/);
  assert.throws(() => compileRule({ id: 'x', title: 'x', level: 'low', detection: { a: { event_type: 'y' }, condition: 'a and b' } }, 'x.yml'), /"b", que nao e uma selecao/);
  assert.throws(() => compileRule({ id: 'x', title: 'x', level: 'low', detection: { a: { 'campo|inventado': 1 } } }, 'x.yml'), /modificador desconhecido/);
  assert.throws(() => compileRule({ id: 'x', title: 'x', level: 'low', detection: { a: { event_type: 'y' } }, correlation: { type: 'event_count', timespan: '10 minutos' } }, 'x.yml'), /timespan invalido/);
});

test('limiar de contagem: 4 varreduras nao alertam, a quinta alerta', () => {
  const rule = loadRules().find((r) => r.id === 'web-varredura');
  const g = createGuard([rule]);
  const t = Date.UTC(2026, 10, 27, 4, 0, 0);
  for (let i = 0; i < 4; i++) g.feed(ev(t + i * 1000, { event_type: 'web.scan', src_ip: '203.0.113.9', http: { path: '/.env', status: 404 } }));
  assert.equal(g.end().alerts.length, 0);
  const g2 = createGuard([rule]);
  for (let i = 0; i < 5; i++) g2.feed(ev(t + i * 1000, { event_type: 'web.scan', src_ip: '203.0.113.9', http: { path: '/.env', status: 404 } }));
  const { alerts } = g2.end();
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].count, 5);
});

test('sequencia exige ordem: login ANTES das falhas nao vira forca bruta com acesso', () => {
  const rule = loadRules().find((r) => r.id === 'ssh-forca-bruta-com-acesso');
  const t = Date.UTC(2026, 10, 27, 4, 0, 0);
  const ok = ev(t, { event_type: 'auth.ssh.accepted', src_ip: '203.0.113.9', user: 'deploy', host: 'h' });
  const fails = Array.from({ length: 10 }, (_, i) => ev(t + (i + 1) * 1000, { event_type: 'auth.ssh.failed', src_ip: '203.0.113.9', user: 'root', host: 'h' }));
  const antes = createGuard([rule]);
  [ok, ...fails].forEach((e) => antes.feed(e));
  assert.equal(antes.end().alerts.length, 0);
  const depois = createGuard([rule]);
  [...fails, { ...ok, ts_ms: t + 20_000, ts: new Date(t + 20_000).toISOString() }].forEach((e) => depois.feed(e));
  const { alerts } = depois.end();
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].severity, 'critica');
});

test('amostra: a Guarda abre um caso com a cadeia do ataque em ordem', async () => {
  const a = an.create({ name: 'guarda' });
  await an.addServerFile(a, SAMPLE);
  await an.run(a);
  const o = an.overview(a);
  const regras = new Set(o.alerts.map((al) => al.rule_id));
  for (const r of ['ssh-forca-bruta-com-acesso', 'ferramenta-baixada', 'conta-uid0', 'adulteracao-de-log']) assert.ok(regras.has(r), `regra ${r} nao disparou`);
  assert.equal(o.cases.length, 1);
  const c = o.cases[0];
  assert.equal(c.severity, 'critica');
  assert.deepEqual(c.stages, ['acesso_inicial', 'execucao', 'descoberta', 'escalada', 'evasao']);
  assert.deepEqual(c.entities.ips, ['203.0.113.47']);
  assert.deepEqual(c.entities.users.sort(), ['deploy', 'sysupd']);
  // o alerta de forca bruta cita o login aceito como evidencia
  const fb = o.alerts.find((al) => al.rule_id === 'ssh-forca-bruta-com-acesso');
  assert.ok(fb.evidence.some((id) => o.events[id].type === 'auth.ssh.accepted'));
  assert.ok(a.context.known_sources.includes('casos'));
  await an.remove(a.id);
});

test('cenario completo (versao rapida): ataque, porta dos fundos e ruido separados', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'sentinela-cenario-'));
  execFileSync(process.execPath, [GERADOR, dir, '--pequeno'], { stdio: 'ignore' });
  const a = an.create({ name: 'cenario' });
  await an.addServerFile(a, join(dir, 'auth.log'));
  await an.addServerFile(a, join(dir, 'access.log'));
  await an.run(a);
  const o = an.overview(a);

  assert.equal(o.assessment.verdict, 'incidente_confirmado');
  assert.equal(o.cases.length, 1, 'o ruido nao pode abrir caso');
  const c = o.cases[0];
  assert.deepEqual(c.entities.ips.sort(), ['198.51.100.77', '203.0.113.47']);
  assert.deepEqual(c.stages, ['reconhecimento', 'acesso_inicial', 'execucao', 'descoberta', 'escalada', 'persistencia', 'evasao']);
  const noCaso = new Set(c.alerts.map((id) => o.alerts.find((al) => al.id === id).rule_id));
  for (const r of ['prompt-injection', 'conta-criada-usada', 'ssh-forca-bruta-com-acesso']) assert.ok(noCaso.has(r), `${r} fora do caso`);
  // a rajada de 502 do deploy e operacional e fica fora do caso
  const rajada = o.alerts.find((al) => al.rule_id === 'web-rajada-5xx');
  assert.ok(rajada && !rajada.case_id);
  // quem usou a porta dos fundos nao errou senha nenhuma: a Guarda o promove
  const back = o.actors.find((x) => x.ip === '198.51.100.77');
  assert.equal(back.role, 'invasor');
  assert.equal(back.role_by_rule, 'legitimo');
  assert.ok(o.background.crawler.actors > 0);
  assert.equal(o.injections.length, 1);

  await an.remove(a.id);
  await rm(dir, { recursive: true, force: true });
});
