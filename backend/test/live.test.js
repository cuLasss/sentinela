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
  const todos = client.events.filter((e) => e.type === 'aviso').map((e) => e.aviso);
  // o ultimo e o resumo do periodo (o que o modo vigia manda toda segunda)
  const resumo = todos.at(-1);
  assert.equal(resumo.kind, 'resumo');
  assert.match(resumo.title, /Resumo do período/);
  assert.match(resumo.body, /linhas de log analisadas/);
  assert.match(resumo.body, /tentativas? de login no SSH/);
  assert.match(resumo.body, /avisos? enviados?:/);
  assert.equal(resumo.severity, 'critica', 'o periodo teve invasao: o resumo nao diz que esta tudo bem');
  const avisos = todos.filter((a) => a.kind !== 'resumo');
  const kinds = avisos.map((a) => a.kind);
  assert.ok(kinds.includes('caso') || kinds.includes('invasao'), `avisos: ${kinds}`);
  assert.ok(kinds.includes('dados'), 'a saida dos documentos tem aviso proprio');
  assert.ok(kinds.length <= 10, 'um aviso por historia, nao por linha');
  assert.ok(avisos.every((a) => a.actions.length >= 2 && a.evidence.length >= 1));

  // o link do resultado: assinado, abre igual, sem log cru e sem nada guardado
  const { labSummary, signResult, openResult } = await import('../src/live/share.js');
  const token = signResult(labSummary(L));
  assert.ok(token.length < 6_000, `link de ${token.length} caracteres`);
  const r = openResult(token);
  assert.equal(r.linhas, 129_924);
  assert.equal(r.alertas, 221);
  assert.equal(r.avisos_total, avisos.length);
  assert.equal(r.veredito.tipo, 'incidente_confirmado');
  assert.ok(r.avisos.every((a) => a.prova.every((p) => /^[\w./-]+:\d+$/.test(p.ref))));
  assert.equal(r.caso.fases.length, 8);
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
  // 221: inclui a leitura do .env e o cron que baixa codigo, pelo web shell
  assert.equal(o.alerts.length, 221);

  await an.remove(L.id);
  await rm(dir, { recursive: true, force: true });
});

test('laboratorio: vaga reservada na hora, dois por visitante, encerrar libera e quem chega depois do fim recebe o fim', async () => {
  // o modulo ja leu SENTINELA_SAMPLES no teste anterior: o cenario volta para la
  const dir = process.env.SENTINELA_SAMPLES ?? (await mkdtemp(join(tmpdir(), 'sentinela-lab2-')));
  process.env.SENTINELA_SAMPLES = dir;
  execFileSync(process.execPath, [GERADOR, join(dir, 'cenario-portal'), '--web'], { stdio: 'ignore' });
  const lab = await import('../src/live/lab.js');
  const an = await import('../src/pipeline/analysis.js');
  const quem = '198.51.100.7';
  // tres cliques ao mesmo tempo do mesmo visitante: dois entram, o terceiro e recusado
  const tries = await Promise.allSettled([1, 2, 3].map(() => lab.startLab('invasao-pelo-site', { owner: quem })));
  const labs = tries.filter((t) => t.status === 'fulfilled').map((t) => t.value);
  assert.equal(labs.length, 2);
  assert.equal(tries.find((t) => t.status === 'rejected').reason.status, 429);
  // ninguem encerra o laboratorio dos outros
  await assert.rejects(lab.control(labs[0], { acao: 'encerrar' }, { client: '203.0.113.5' }), /Só quem abriu/);
  // encerrar no meio: maquina e analise liberadas na hora
  await lab.control(labs[0], { acao: 'encerrar' }, { client: quem });
  assert.throws(() => an.get(labs[0].id), /não encontrada/);
  assert.throws(() => lab.getLab(labs[0].id), /não encontrado/);
  // o outro vai ate o fim; quem conecta depois recebe a foto E o fim
  await lab.control(labs[1], { acao: 'fim' });
  const c1 = fakeClient();
  lab.subscribe(labs[1], c1.res);
  await c1.ended;
  const late = fakeClient();
  lab.subscribe(labs[1], late.res);
  assert.deepEqual(late.events.map((e) => e.type), ['estado', 'fim']);
  const elapsed = late.events[1].lab.elapsed_ms;
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(lab.describeLab(labs[1]).elapsed_ms, elapsed, 'cronometro parado no fim');
  // terminado, encerrar nao apaga o relatorio daquele laboratorio
  await lab.control(labs[1], { acao: 'encerrar' }, { client: quem });
  assert.equal(an.get(labs[1].id).status, 'ready');
  // resposta ja encerrada nunca recebe escrita (escrever depois do fim derrubaria o servidor)
  const dead = { writableEnded: true, write() { throw new Error('escreveu depois do fim'); }, end() {}, on() {} };
  lab.subscribe(labs[1], dead);
  await an.remove(labs[1].id);
});

test('aviso: casos que se juntam nao repetem o que ja foi avisado; historico antigo so ensina', () => {
  const al = (id, rule, sev, stage, ip, ts) => ({ id, rule_id: rule, title: rule, severity: sev, stage, stages: [stage], reason: `${rule} de ${ip}`, evidence: [`ev_${id}`], entity: `src_ip=${ip}`, first_ts: ts, last_ts: ts });
  const events = { ev_a: { ts: '2026-11-24T13:00:00Z', src_ip: '203.0.113.1', raw_ref: { file: 'auth.log', line_no: 10 } }, ev_b: { ts: '2026-11-24T13:00:30Z', src_ip: '203.0.113.2', raw_ref: { file: 'auth.log', line_no: 20 } } };
  const A = al('a', 'shell-reverso', 'alta', 'execucao', '203.0.113.1', '2026-11-24T13:00:00Z');
  const B = al('b', 'ferramenta-baixada', 'alta', 'persistencia', '203.0.113.2', '2026-11-24T13:00:30Z');
  const kase = (id, alerts, stages, ips) => ({ id, title: 'Caso', severity: 'alta', stages, alerts: alerts.map((x) => x.id), lead_alert: alerts[0].id, entities: { ips, users: [], hosts: ['web-01'], logins: [], iocs: [], access_ips: [] } });
  const n = createNotifier();
  const window = { to: '2026-11-24T13:01:00Z' };
  const first = n.update({ events, window, alerts: [A, B], cases: [kase('cs_1', [A], ['execucao'], ['203.0.113.1']), kase('cs_2', [B], ['persistencia'], ['203.0.113.2'])] });
  assert.equal(first.length, 2);
  assert.equal(first[0].proof[0].ref, 'auth.log:10');
  // os dois viraram um caso so: nada novo para contar
  const merged = n.update({ events, window: { to: '2026-11-24T13:10:00Z' }, alerts: [A, B], cases: [kase('cs_1', [A, B], ['execucao', 'persistencia'], ['203.0.113.1', '203.0.113.2'])] });
  assert.deepEqual(merged.map((m) => m.kind), []);
  // silentBefore: caso que acabou antes do corte so e aprendido
  const n2 = createNotifier();
  const one = () => ({ events, window, alerts: [A], cases: [kase('cs_1', [A], ['execucao'], ['203.0.113.1'])] });
  assert.equal(n2.update(one(), { silentBefore: Date.parse('2026-11-24T14:00:00Z') }).length, 0);
  assert.equal(n2.update(one()).length, 0, 'aprendido em silencio, nao repete depois');
});

test('vigia: nomes de evidencia unicos por arquivo', async () => {
  const { evidenceNames } = await import('../src/live/vigia.js');
  assert.deepEqual(evidenceNames(['/var/log/auth.log', '/var/log/nginx/access.log', '/var/log/apache2/access.log']), ['auth.log', 'nginx/access.log', 'apache2/access.log']);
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
  try {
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
    // a evidencia de antes da rotacao continua mostrando a linha de antes (da memoria),
    // e a do arquivo novo tem outro nome
    const an = await import('../src/pipeline/analysis.js');
    await until(() => v.a.memory['auth.log#2']?.size > 0);
    const histAuth = auth.filter(day);
    const old = await an.rawLines(v.a, { file: 'auth.log', line_no: histAuth.length, around: 0 });
    assert.equal(old.lines[0].text, histAuth.at(-1));
    const fresh = await an.rawLines(v.a, { file: 'auth.log#2', line_no: 1, around: 0 });
    assert.match(fresh.lines[0].text, /2026-11-24T19:/);
  } finally {
    // falhou no meio: sem parar o vigia, os timers prendem o processo de teste
    v.stop();
    await rm(dir, { recursive: true, force: true });
  }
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
