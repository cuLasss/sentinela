/**
 * Rotas da memoria de casos (SDD §17). Montadas ao lado das rotas de analise:
 * salvar o relatorio de uma analise como caso, listar/validar/apagar casos, e
 * consultar os precedentes que entraram no prompt de uma analise.
 */

import * as an from '../trace/analysis.js';
import * as memory from '../memory/cases.js';

const ok = (res, data) => res.json({ ok: true, ...data });
const fail = (res, code, message) => res.status(code).json({ ok: false, error: message });

// banco fora do ar e 503 — a UI distingue "nao existe" de "nao consegui"
const guard = (handler) => async (req, res) => {
  try {
    await handler(req, res);
  } catch (err) {
    const msg = String(err.message ?? err);
    fail(res, /nao encontrad/i.test(msg) ? 404 : /MONGODB_URI|indisponivel|timed out|ECONNREFUSED|ENOTFOUND|auth/i.test(msg) ? 503 : 400, msg);
  }
};

export function mountMemoryRoutes(app) {
  /** Estado da memoria: ligada?, quantos casos, quantos validados, por que nao. */
  app.get('/api/memory', async (_req, res) => ok(res, { memory: await memory.status() }));

  app.get(
    '/api/memory/cases',
    guard(async (req, res) => {
      ok(res, { cases: await memory.list({ limit: Number(req.query.limit ?? 50), status: req.query.status || null }) });
    }),
  );

  app.get(
    '/api/memory/cases/:cid',
    guard(async (req, res) => {
      ok(res, { case: await memory.get(req.params.cid, { full: req.query.full === '1' }) });
    }),
  );

  /** Validacao humana: status (validado | pendente | rejeitado), quem, notas, causa raiz confirmada. */
  app.patch(
    '/api/memory/cases/:cid',
    guard(async (req, res) => {
      ok(res, { case: await memory.validate(req.params.cid, req.body ?? {}) });
    }),
  );

  app.delete(
    '/api/memory/cases/:cid',
    guard(async (req, res) => {
      ok(res, { removed: await memory.remove(req.params.cid) });
    }),
  );

  /**
   * Salva a analise atual (impressao digital + relatorio) como caso. Depois
   * recalcula os precedentes desta analise — o caso recem-salvo passa a aparecer
   * como "este lote ja foi analisado".
   */
  app.post(
    '/api/analysis/:id/memory',
    guard(async (req, res) => {
      const a = an.get(req.params.id);
      const doc = memory.caseFromAnalysis(a, req.body ?? {});
      const saved = await memory.save(doc);
      a.saved_case = saved.id;
      await an.attachPrecedents(a);
      ok(res, { case: saved, precedents: a.precedents ?? [] });
    }),
  );

  /** Os casos parecidos que entraram no prompt desta analise. ?refresh=1 reconsulta o banco. */
  app.get(
    '/api/analysis/:id/precedents',
    guard(async (req, res) => {
      const a = an.get(req.params.id);
      if (req.query.refresh === '1') await an.attachPrecedents(a);
      ok(res, { precedents: a.precedents ?? [], memory: a.memory ?? null, saved_case: a.saved_case ?? null });
    }),
  );
}
