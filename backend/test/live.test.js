import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';

import { createNotifier, plainText, channelsFromEnv } from '../src/live/notify.js';

const GERADOR = fileURLToPath(new URL('../scripts/gerar-cenario.mjs', import.meta.url));

/** Cliente SSE de mentira: junta os eventos que o laboratorio manda. */
function fakeClient() {
  const events = [];
  let resolveEnd;
  const ended = new Promise((r) => (resolveEnd = r));
  const res = {
    write(chunk) {
      for (const block of chunk.split('\n\n')) {
        if (!block.startsWith('data: ')) continue;
        const m = JSON.parse(block.slice(6));
        events.push(m);
        if (m.type === 'fim') resolveEnd(m);
      }
    },
    end() {},
    on() {},
  };
  return { res, events, ended };
}

test('laboratorio ao vivo: o cenario chega linha a linha e termina igual ao upload, com avisos da historia', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'sentinela-lab-'));
  execFileSync(process.execPath, [GERADOR, join(dir, 'cenario-portal'), '--web'], { stdio: 'ignore' });
  process.env.SENTINELA_SAMPLES = dir;
  const lab = await import('../src/live/lab.js');
  const an = await import('../src/pipeline/analysis.js');

  const L = await lab.startLab('invasao-pelo-site');
  const client = fakeClient();
  lab.subscribe(L, client.res);
  lab.control(L, { acao: 'velocidade', valor: 36000 }); // 10 h de log por segundo
  const fim = await client.ended;

  assert.equal(fim.motivo, 'concluido');
  assert.equal(fim.lab.lines, 129_924);
  const kinds = client.events.filter((e) => e.type === 'aviso').map((e) => e.aviso.kind);
  assert.ok(kinds.includes('caso') || kinds.includes('invasao'), `avisos: ${kinds}`);
  assert.ok(kinds.includes('dados'), 'a saida dos documentos tem aviso proprio');
  assert.ok(kinds.length <= 10, 'um aviso por historia, nao por linha');
  const avisos = client.events.filter((e) => e.type === 'aviso').map((e) => e.aviso);
  assert.ok(avisos.every((a) => a.actions.length >= 2 && a.evidence.length >= 1));
  // o diario mostra o que NAO virou aviso: ruido e a pane operacional
  const notas = client.events.filter((e) => e.type === 'nota').map((e) => e.nota.tipo);
  assert.ok(notas.includes('operacional') && notas.includes('ruido'));
  // linhas: todo ataque aparece; o ruido vem em amostra
  const linhas = client.events.flatMap((e) => e.linhas ?? []);
  assert.ok(linhas.some((l) => l.k === 'ataque' && l.x.includes('cmd=')));

  // o laboratorio vira uma analise comum: mesmo resultado do upload
  const a = an.get(L.id);
  assert.equal(a.status, 'ready');
  const o = an.overview(a);
  assert.equal(o.assessment.verdict, 'incidente_confirmado');
  assert.equal(o.cases.length, 1);
  assert.equal(o.cases[0].stages.length, 8);
  assert.equal(o.alerts.length, 219);

  await an.remove(L.id);
  await rm(dir, { recursive: true, force: true });
});

test('modo vigia: segue arquivos que crescem, le o historico em silencio, avisa o novo e aguenta rotacao', async () => {
  const { readFile, writeFile, appendFile, rename } = await import('node:fs/promises');
  const dir = await mkdtemp(join(tmpdir(), 'sentinela-vigia-'));
  execFileSync(process.execPath, [GERADOR, join(dir, 'gerado'), '--web'], { stdio: 'ignore' });
  const read = async (f) => (await readFile(join(dir, 'gerado', f), 'utf8')).split('\n').filter(Boolean);
  const [access, auth, syslog] = await Promise.all([read('access.log'), read('auth.log'), read('syslog')]);
  // historico: o dia 23 inteiro ja estava nos arquivos quando o vigia ligou
  const day = (l) => /2026-11-23|23\/Nov\/2026/.test(l);
  const attack = (l) => /2026-11-24T1[0-6]:|24\/Nov\/2026:1[0-6]:/.test(l);
  const files = { 'access.log': access, 'auth.log': auth, syslog };
  for (const [name, lines] of Object.entries(files)) await writeFile(join(dir, name), `${lines.filter(day).join('\n')}\n`);

  const { startVigia, vigiaStatus } = await import('../src/live/vigia.js');
  const got = [];
  const v = startVigia({ sources: Object.keys(files).map((f) => join(dir, f)).join(','), channels: [{ name: 'teste', send: async (m) => got.push(m) }], name: 'portal-teste', pollMs: 100, tickMs: 150 });
  await v.ready;
  assert.equal(got.length, 0, 'historico lido ao ligar nao vira aviso');
  assert.ok(vigiaStatus().linhas > 10_000);

  // o ataque chega aos poucos, como num servidor de verdade
  for (const [name, lines] of Object.entries(files)) await appendFile(join(dir, name), `${lines.filter(attack).join('\n')}\n`);
  const until = async (cond, ms = 15_000) => {
    const t = Date.now();
    while (!cond() && Date.now() - t < ms) await new Promise((r) => setTimeout(r, 100));
  };
  await until(() => got.some((m) => m.kind === 'invasao' || (m.kind === 'caso' && m.title.startsWith('🚨'))));
  assert.ok(got.some((m) => m.title.includes('Invasão pelo site')), `avisos: ${got.map((m) => m.title).join(' | ')}`);

  // logrotate: o auth.log vira auth.log.1 e nasce um novo; o vigia segue o novo
  await rename(join(dir, 'auth.log'), join(dir, 'auth.log.1'));
  await writeFile(join(dir, 'auth.log'), `${auth.filter((l) => /2026-11-24T19:/.test(l)).join('\n')}\n`);
  await until(() => vigiaStatus().fontes.find((f) => f.fonte.endsWith('auth.log')).rotacoes > 0);
  assert.equal(vigiaStatus().fontes.find((f) => f.fonte.endsWith('auth.log')).rotacoes, 1);
  assert.ok(vigiaStatus().avisos.length >= 1);

  v.stop();
  await rm(dir, { recursive: true, force: true });
});

test('aviso: texto completo para canais de texto e canais lidos do ambiente', async () => {
  const ctx = {
    events: { ev_1: { ts: '2026-11-24T13:11:20Z', src_ip: '203.0.113.88', http: { path: '/up/a.php?cmd=id', status: 200 } } },
    alerts: [{ id: 'al_1', rule_id: 'web-shell', title: 'Acesso a possível web shell', severity: 'critica', stage: 'persistencia', stages: ['persistencia'], reason: '203.0.113.88 rodou 1 comando(s)', evidence: ['ev_1'], last_ts: '2026-11-24T13:11:20Z' }],
    cases: [{ id: 'cs_001', title: 'Invasão pelo site (web shell)', severity: 'critica', stages: ['persistencia'], alerts: ['al_1'], lead_alert: 'al_1', entities: { ips: ['203.0.113.88'], users: ['www-data'], hosts: ['portal-01'], logins: [], iocs: [], access_ips: ['203.0.113.88'] } }],
  };
  const got = [];
  const n = createNotifier({ channels: [{ name: 'teste', send: async (m) => got.push(m) }] });
  const [msg] = n.update(ctx);
  assert.equal(msg.kind, 'caso');
  assert.match(msg.title, /^🚨 Invasão pelo site/);
  assert.ok(msg.actions.some((a) => /Tire do ar \/up\/a\.php/.test(a)));
  assert.ok(!msg.actions.some((a) => /Trave a conta www-data/.test(a)), 'conta de servico nao se trava');
  assert.equal(n.update(ctx).length, 0, 'a mesma foto nao gera aviso de novo');
  await new Promise((r) => setImmediate(r));
  assert.equal(got.length, 1);
  const text = plainText(msg);
  assert.match(text, /Faça agora:\n1\. /);
  assert.match(text, /Prova: ev_1/);
  assert.deepEqual(channelsFromEnv({}).map((c) => c.name), []);
  assert.deepEqual(
    channelsFromEnv({ SENTINELA_NTFY_URL: 'https://ntfy.sh/topico-secreto', SENTINELA_WEBHOOK_URL: 'https://exemplo.invalid/hook', SENTINELA_WEBHOOK_FORMATO: 'discord' }).map((c) => c.name),
    ['ntfy', 'webhook:discord'],
  );
});
