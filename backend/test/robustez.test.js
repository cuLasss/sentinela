import test from 'node:test';
import assert from 'node:assert/strict';
import { deflateRawSync } from 'node:zlib';
import { writeFileSync, mkdtempSync, readdirSync, statSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createServer } from 'node:http';

// demonstracao publica de verdade: qualquer um envia qualquer coisa
process.env.SENTINELA_MAX_EXTRACT_MB = '1';
const express = (await import('express')).default;
const an = await import('../src/pipeline/analysis.js');
const { mountAnalysisRoutes } = await import('../src/routes/analysis.js');
const { createLineParser } = await import('../src/pipeline/generic.js');
const { normalizeEvent } = await import('../src/security/normalize.js');

/** Zip que MENTE o tamanho: bit 3 (descritor de dados) e "10 bytes" declarados para 4 MB reais. */
function lyingZip(mb = 4) {
  const line = 'Nov 17 09:00:01 web01 sshd[100]: Failed password for root from 203.0.113.9 port 50000 ssh2\n';
  const comp = deflateRawSync(Buffer.from(line.repeat(Math.ceil((mb * 1048576) / line.length))), { level: 9 });
  const name = Buffer.from('auth.log');
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0);
  local.writeUInt16LE(20, 4);
  local.writeUInt16LE(0x0008, 6);
  local.writeUInt16LE(8, 8);
  local.writeUInt16LE(name.length, 26);
  const dd = Buffer.alloc(16);
  dd.writeUInt32LE(0x08074b50, 0);
  dd.writeUInt32LE(comp.length, 8);
  dd.writeUInt32LE(10, 12);
  const cen = Buffer.alloc(46);
  cen.writeUInt32LE(0x02014b50, 0);
  cen.writeUInt16LE(20, 4);
  cen.writeUInt16LE(20, 6);
  cen.writeUInt16LE(0x0008, 8);
  cen.writeUInt16LE(8, 10);
  cen.writeUInt32LE(comp.length, 20);
  cen.writeUInt32LE(10, 24);
  cen.writeUInt16LE(name.length, 28);
  const body = Buffer.concat([local, name, comp, dd]);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(1, 8);
  end.writeUInt16LE(1, 10);
  end.writeUInt32LE(cen.length + name.length, 12);
  end.writeUInt32LE(body.length, 16);
  return Buffer.concat([body, cen, name, end]);
}

const walk = (d) => readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(d, e.name)) : [join(d, e.name)]));

test('zip que mente o tamanho nao passa do teto de extracao (conta o que sai de verdade)', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sentinela-zip-'));
  const zipPath = join(dir, 'mentira.zip');
  writeFileSync(zipPath, lyingZip(4));
  const a = an.create({ name: 'zip', origin: 'upload' });
  await an.addServerFile(a, zipPath, { owned: false });
  await an.run(a);
  const rec = Object.values(a.archives)[0];
  assert.match(rec.error ?? '', /acima de 1 MB/);
  let onDisk = 0;
  try {
    for (const f of walk(join(a.dir, 'extraido'))) onDisk += statSync(f).size;
  } catch {
    /* nada extraido */
  }
  assert.ok(onDisk <= 1.2 * 1048576, `extraiu ${onDisk} bytes com teto de 1 MB`);
  await an.remove(a.id);
  rmSync(dir, { recursive: true, force: true });
});

test('upload cortado no meio responde 400, nao derruba o servidor e nao deixa analise presa', async () => {
  const app = express();
  app.use((req, _res, next) => {
    req.clientId = 'visitante-de-teste';
    next();
  });
  app.use(express.json());
  mountAnalysisRoutes(app);
  const srv = createServer(app);
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;
  const before = an.count();
  try {
    const boundary = 'corteNoMeio';
    // sem o "--corteNoMeio--" final: o busboy emite "error" e depois "close"
    const body = `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="a.log"\r\nContent-Type: text/plain\r\n\r\nNov 1 00:00:00 h sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2\r\n`;
    for (let i = 0; i < 3; i++) {
      const res = await fetch(`http://127.0.0.1:${port}/api/analysis`, { method: 'POST', headers: { 'content-type': `multipart/form-data; boundary=${boundary}` }, body });
      assert.equal(res.status, 400);
    }
    await new Promise((r) => setTimeout(r, 300));
    assert.equal(an.count(), before, 'as analises dos envios cortados sairam');
    // o servidor continua de pe e atende
    const ok = await fetch(`http://127.0.0.1:${port}/api/rules`);
    assert.equal(ok.status, 200);
  } finally {
    srv.close();
  }
});

test('linha de log feita para travar as expressoes regulares e lida em milissegundos', () => {
  const web = createLineParser('access.log');
  const slow = [];
  for (const payload of ['<svg'.repeat(4000), '/uploads/a'.repeat(1600), '.php?&'.repeat(2700), '<img x'.repeat(2700)]) {
    const line = `198.51.100.7 - - [17/Nov/2026:09:01:00 +0000] "GET /p?q=${payload} HTTP/1.1" 404 162 "-" "curl/8"`;
    const t = performance.now();
    const ev = web(line);
    if (ev) normalizeEvent(ev);
    slow.push(Math.round(performance.now() - t));
  }
  assert.ok(Math.max(...slow) < 40, `ms por linha: ${slow.join(', ')}`);
});
