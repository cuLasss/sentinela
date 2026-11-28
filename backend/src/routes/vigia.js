/**
 * Rotas do modo vigia (Sentinela instalado no proprio servidor).
 *
 *   GET  /api/vigia         estado: fontes seguidas, contadores, ultimos avisos
 *   POST /api/vigia/teste   manda um aviso de teste aos canais configurados
 *
 * Na demonstracao publica o modo vigia nao existe: o servidor da demo nunca
 * le os proprios logs para quem visita.
 */

import { vigiaStatus, testNotice } from '../live/vigia.js';

const ok = (res, data) => res.json({ ok: true, ...data });
const fail = (res, code, message) => res.status(code).json({ ok: false, error: message });
const PUBLIC_DEMO = process.env.SENTINELA_PUBLIC_DEMO === '1';

export function mountVigiaRoutes(app) {
  app.get('/api/vigia', (_req, res) => ok(res, { vigia: PUBLIC_DEMO ? { ativo: false, publico: true } : vigiaStatus() }));

  app.post('/api/vigia/teste', async (_req, res) => {
    if (PUBLIC_DEMO) return fail(res, 404, 'O modo vigia não existe na demonstração pública.');
    try {
      ok(res, { resultados: await testNotice() });
    } catch (err) {
      fail(res, err.status ?? 400, err.message);
    }
  });
}
