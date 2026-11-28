import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';

const express = (await import('express')).default;
const { accessGuard } = await import('../src/routes/acesso.js');

test('instalado com chave: sem ela, a API recusa; com ela, libera (e a configuracao continua aberta)', async () => {
  const chave = 'chave-de-teste-com-tamanho-suficiente';
  const access = accessGuard({ chave });
  const app = express();
  app.use(express.json());
  app.use(access.middleware);
  access.mount(app);
  app.get('/api/config', (req, res) => res.json({ ok: true, acesso: req.acesso }));
  app.get('/api/vigia', (_req, res) => res.json({ ok: true, segredo: 'auth.log' }));
  const srv = createServer(app);
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    let r = await fetch(`${base}/api/vigia`);
    assert.equal(r.status, 401, 'quem ja esta na maquina, sem a chave, nao le nada');
    assert.equal((await r.json()).entrar, true);

    r = await fetch(`${base}/api/config`);
    assert.deepEqual((await r.json()).acesso, { exige: true, liberado: false });

    r = await fetch(`${base}/api/entrar`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ chave: 'errada-errada-errada-errada' }) });
    assert.equal(r.status, 403);

    r = await fetch(`${base}/api/entrar`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ chave }) });
    assert.equal(r.status, 200);
    const cookie = r.headers.get('set-cookie');
    assert.match(cookie, /HttpOnly/);
    assert.match(cookie, /SameSite=Strict/);
    assert.ok(!cookie.includes(chave), 'o cookie nao e a chave');

    r = await fetch(`${base}/api/vigia`, { headers: { cookie: cookie.split(';')[0] } });
    assert.equal(r.status, 200);
    r = await fetch(`${base}/api/config`, { headers: { cookie: cookie.split(';')[0] } });
    assert.deepEqual((await r.json()).acesso, { exige: true, liberado: true });
  } finally {
    srv.close();
  }
  // sem chave configurada (demonstracao publica): tudo aberto, como antes
  assert.equal(accessGuard({}).required, false);
  assert.throws(() => accessGuard({ chave: 'curta' }), /curta demais/);
});
