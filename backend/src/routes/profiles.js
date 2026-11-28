import * as profiles from '../ssh/profiles.js';

const ok = (res, data) => res.json({ ok: true, ...data });
const fail = (res, code, message) => res.status(code).json({ ok: false, error: message });

/** Perfis de servidor salvos (SDD §4.2 — "sessoes salvas"). Segredo nunca sai daqui. */
export function mountProfileRoutes(app) {
  app.get('/api/profiles', async (_req, res) => {
    try {
      ok(res, { profiles: await profiles.list() });
    } catch (err) {
      fail(res, 500, err.message);
    }
  });

  /** Salva sem conectar (ex.: cadastrar o servidor antes). */
  app.post('/api/profiles', async (req, res) => {
    try {
      ok(res, { profile: await profiles.save(req.body ?? {}) });
    } catch (err) {
      fail(res, 400, err.message);
    }
  });

  app.delete('/api/profiles/:id', async (req, res) => {
    try {
      ok(res, { removed: await profiles.remove(req.params.id) });
    } catch (err) {
      fail(res, 500, err.message);
    }
  });
}
