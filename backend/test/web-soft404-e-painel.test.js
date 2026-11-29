import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

/**
 * Site que responde 200 com a pagina de "nao encontrado" (soft-404) a robo
 * pedindo /uploads/shell.php?cmd=id, painel do WordPress com senha roubada
 * (login limpo de IP novo, plugin enviado, POST so no script dele), o veredito
 * com alerta medio na fila e o recado para a IA sozinho.
 */
const an = await import('../src/pipeline/analysis.js');
const { EXAMPLES } = await import('../../frontend/src/components/landing/examples.js');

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
const invaders = (o) => o.actors.filter((x) => x.role === 'invasor').map((x) => x.ip);

const UA = 'Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0';
const W = (ip, t, req, st, bytes, ua = UA, day = '25') => `${ip} - - [${day}/Nov/2026:${t} +0000] "${req} HTTP/1.1" ${st} ${bytes} "-" "${ua}"`;
// o site: home de 15 KB e produto de 18 KB, nenhuma pagina pequena
const SITE = [
  ...Array.from({ length: 5 }, (_, i) => W('198.51.100.43', `14:00:0${i}`, 'GET /', 200, 15230)),
  ...Array.from({ length: 5 }, (_, i) => W('198.51.100.44', `14:01:0${i}`, 'GET /produtos/123', 200, 18120)),
];

// ─────────── 1. soft-404: a pasta de uploads sozinha nao prova envio ───────────

test('robo pede /uploads/shell.php?cmd=whoami e recebe a pagina de "nao encontrado" (200, ~4,9 KB): tentativa, nunca invasor', async () => {
  const o = await analyze('access.log', [
    ...SITE,
    W('203.0.113.40', '14:02:10', 'GET /uploads/shell.php?cmd=whoami', 200, 4902, 'Mozilla/5.0 zgrab/0.x'),
    W('203.0.113.40', '14:02:15', 'GET /wp-content/uploads/up.php?cmd=id', 200, 4911, 'Mozilla/5.0 zgrab/0.x'),
  ]);
  assert.ok(o.alerts.filter((x) => x.rule_id === 'web-shell').every((x) => x.severity === 'media' && x.unproven));
  assert.match(alert(o, 'web-shell').reason, /nenhum envio de arquivo aparece no log antes do comando.*tamanho de página do site/);
  assert.equal(o.cases.length, 0);
  assert.deepEqual(invaders(o), []);
  assert.equal(o.assessment.verdict, 'tentativa_sem_sucesso');
});

test('o mesmo script na pasta de uploads com o envio no log antes, ou com a saida do comando (54 bytes num site de paginas de 15 KB), e web shell', async () => {
  const sent = await analyze('access.log', [
    ...SITE,
    W('198.51.100.60', '14:02:00', 'POST /contato/anexo', 200, 310),
    W('203.0.113.40', '14:02:10', 'GET /uploads/shell.php?cmd=whoami', 200, 4902, 'curl/8.5.0'),
  ]);
  assert.equal(alert(sent, 'web-shell').severity, 'critica');
  assert.deepEqual(invaders(sent), ['203.0.113.40']);

  const out = await analyze('access.log', [...SITE, W('203.0.113.41', '14:02:10', 'GET /uploads/x.php?cmd=id', 200, 54, 'curl/8.5.0')]);
  assert.equal(alert(out, 'web-shell').severity, 'critica');
  assert.equal(out.assessment.verdict, 'incidente_confirmado');
});

test('exemplo do web shell do "teste aqui" continua confirmado (o envio pelo formulario da matricula aparece antes)', async () => {
  const o = await analyze('colado.log', EXAMPLES.find((x) => x.id === 'webshell').text.split('\n'));
  assert.equal(o.assessment.verdict, 'incidente_confirmado');
  assert.equal(alert(o, 'web-shell').severity, 'critica');
});

// ─────────── 2. painel do WordPress: um login limpo so nao faz o dono ───────────

const THIEF = '203.0.113.30';
const STOLEN = [
  W(THIEF, '14:03:35', 'GET /wp-login.php', 200, 4500),
  W(THIEF, '14:03:40', 'POST /wp-login.php', 302, 0),
  W(THIEF, '14:03:45', 'GET /wp-admin/plugin-install.php?tab=upload', 200, 30000),
  W(THIEF, '14:03:50', 'POST /wp-admin/update.php?action=upload-plugin', 200, 9000),
  W(THIEF, '14:03:55', 'GET /wp-admin/plugins.php?action=activate&plugin=seo-helper%2Fseo-helper.php&_wpnonce=abc', 302, 0),
  ...Array.from({ length: 12 }, (_, i) => W(THIEF, `14:04:${String(i * 5).padStart(2, '0')}`, 'POST /wp-content/plugins/seo-helper/seo-helper.php', 200, 1532)),
];

test('senha do painel roubada: login sem erro de IP novo, plugin enviado e so POST no script dele abrem caso; o IP e suspeito', async () => {
  const o = await analyze('access.log', [...SITE, ...STOLEN]);
  assert.equal(alert(o, 'web-shell-plugin').severity, 'alta');
  assert.equal(alert(o, 'web-shell-plugin').capped, undefined);
  assert.equal(alert(o, 'web-plugin-enviado').severity, 'media');
  assert.equal(o.cases[0]?.title, 'Invasão pelo site (plugin com web shell)');
  assert.equal(o.assessment.verdict, 'atividade_suspeita');
  assert.equal(o.assessment.severity, 'alta');
  assert.equal(actor(o, THIEF).role, 'suspeito');
  assert.match(actor(o, THIEF).suspect_why, /entrou \(no painel do site\).*sem prova de invasão/);
});

test('o mesmo fluxo do dono com historia (visto em outro dia, ou o admin aberto antes do login) continua rotina, sem caso', async () => {
  const day = W(THIEF, '09:00:00', 'GET /wp-admin/', 200, 52000, UA, '24');
  const before = W(THIEF, '14:03:30', 'GET /wp-admin/', 200, 52000);
  for (const extra of [day, before]) {
    const o = await analyze('access.log', [...SITE, extra, ...STOLEN]);
    assert.equal(alert(o, 'web-shell-plugin').capped, 'dono_do_painel', extra);
    assert.equal(o.cases.length, 0, extra);
    assert.notEqual(o.assessment.verdict, 'incidente_confirmado');
  }
});

test('alerta medio na fila, sem caso nem atacante: atividade suspeita media, nunca "sem sinal"', async () => {
  // plugin enviado depois de uma senha errada no painel (nao e o dono), sem POST no plugin
  const o = await analyze('access.log', [
    ...SITE,
    W(THIEF, '14:03:38', 'POST /wp-login.php', 200, 4500),
    ...STOLEN.slice(0, 5),
  ]);
  assert.equal(alert(o, 'web-plugin-enviado').severity, 'media');
  assert.equal(o.cases.length, 0);
  assert.equal(o.assessment.verdict, 'atividade_suspeita');
  assert.equal(o.assessment.severity, 'media');
  assert.match(o.assessment.why.join(' '), /alerta de severidade média ou maior na fila de triagem.*Plugin ou tema enviado/);
});

// ─────────── 3. recado para a IA sozinho ───────────

test('recado para a IA no User-Agent, sozinho, e media (fila de triagem), nao caso alto', async () => {
  const o = await analyze('colado.log', EXAMPLES.find((x) => x.id === 'injecao').text.split('\n'));
  assert.equal(o.injections.length, 1);
  assert.equal(alert(o, 'prompt-injection').severity, 'media');
  assert.equal(o.cases.length, 0);
  assert.equal(o.assessment.severity, 'media');
  assert.notEqual(o.assessment.verdict, 'incidente_confirmado');
});
