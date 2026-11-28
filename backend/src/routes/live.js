/**
 * Rotas do laboratorio ao vivo.
 *
 *   POST /api/lab                     comeca um laboratorio (cenario sintetico)
 *   GET  /api/lab/:id/stream          SSE: foto inteira e depois os incrementos
 *   POST /api/lab/:id/controle        pausar, tocar, velocidade, pular para o fim, encerrar
 *   POST /api/lab/:id/compartilhar    link assinado com o resultado da rodada (nada fica guardado)
 *   POST /api/resultado               abre um link de resultado (confere a assinatura)
 *
 * O laboratorio e tambem uma analise comum (mesmo id): depois do fim, relatorio,
 * evidencia clicavel e perguntas funcionam pelas rotas de /api/analysis.
 */

import { startLab, getLab, subscribe, control, describeLab, attachPhone, canSubscribe } from '../live/lab.js';
import { capacityError } from './analysis.js';
import { openSse } from './sse.js';
import { labSummary, signResult, openResult } from '../live/share.js';

const ok = (res, data) => res.json({ ok: true, ...data });
const fail = (res, code, message) => res.status(code).json({ ok: false, error: message });

// so cenarios de tamanho de laboratorio (o de 1 milhao de linhas fica no upload/demo)
export const LAB_SCENARIOS = ['invasao-pelo-site', 'servidor-web-rapido'];

export function mountLiveRoutes(app) {
  app.post('/api/lab', async (req, res) => {
    const scenario = String(req.body?.scenario ?? LAB_SCENARIOS[0]);
    if (!LAB_SCENARIOS.includes(scenario)) return fail(res, 400, 'Este cenário não está disponível no laboratório.');
    const full = capacityError(req.clientId);
    if (full) return fail(res, full.code, full.message);
    try {
      const lab = await startLab(scenario, { owner: req.clientId });
      ok(res, { lab: describeLab(lab) });
    } catch (err) {
      fail(res, err.status ?? 400, err.message);
    }
  });

  app.get('/api/lab/:id/stream', (req, res) => {
    let lab;
    try {
      lab = getLab(req.params.id);
    } catch (err) {
      return fail(res, err.status ?? 404, err.message);
    }
    if (!canSubscribe(lab)) return fail(res, 429, 'Muitas telas abertas neste laboratório. Feche uma aba e tente de novo.');
    openSse(res);
    subscribe(lab, res);
  });

  // o celular de quem assiste: topico aleatorio do ntfy recebe os avisos da simulacao
  app.post('/api/lab/:id/celular', (req, res) => {
    try {
      ok(res, { celular: attachPhone(getLab(req.params.id)) });
    } catch (err) {
      fail(res, err.status ?? 400, err.message);
    }
  });

  // o resultado viaja no proprio link: o servidor assina e esquece
  app.post('/api/lab/:id/compartilhar', (req, res) => {
    try {
      ok(res, { token: signResult(labSummary(getLab(req.params.id))) });
    } catch (err) {
      fail(res, err.status ?? 400, err.message);
    }
  });

  app.post('/api/resultado', (req, res) => {
    try {
      ok(res, { resultado: openResult(req.body?.token) });
    } catch (err) {
      fail(res, err.status ?? 400, err.message);
    }
  });

  app.post('/api/lab/:id/controle', async (req, res) => {
    try {
      ok(res, { lab: await control(getLab(req.params.id), req.body ?? {}, { client: req.clientId }) });
    } catch (err) {
      fail(res, err.status ?? 400, err.message);
    }
  });
}
