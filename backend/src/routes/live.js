/**
 * Rotas do laboratorio ao vivo.
 *
 *   POST /api/lab                     comeca um laboratorio (cenario sintetico)
 *   GET  /api/lab/:id/stream          SSE: foto inteira e depois os incrementos
 *   POST /api/lab/:id/controle        pausar, tocar, velocidade, pular para o fim
 *
 * O laboratorio e tambem uma analise comum (mesmo id): depois do fim, relatorio,
 * evidencia clicavel e perguntas funcionam pelas rotas de /api/analysis.
 */

import * as an from '../pipeline/analysis.js';
import { startLab, getLab, subscribe, control, describeLab, attachPhone } from '../live/lab.js';

const ok = (res, data) => res.json({ ok: true, ...data });
const fail = (res, code, message) => res.status(code).json({ ok: false, error: message });

const PUBLIC_DEMO = process.env.SENTINELA_PUBLIC_DEMO === '1';
const MAX_ANALYSES = Number(process.env.SENTINELA_MAX_ANALYSES ?? (PUBLIC_DEMO ? 40 : 500));
// so cenarios de tamanho de laboratorio (o de 1 milhao de linhas fica no upload/demo)
export const LAB_SCENARIOS = ['invasao-pelo-site', 'servidor-web-rapido'];

export function mountLiveRoutes(app) {
  app.post('/api/lab', async (req, res) => {
    const scenario = String(req.body?.scenario ?? LAB_SCENARIOS[0]);
    if (!LAB_SCENARIOS.includes(scenario)) return fail(res, 400, 'Este cenário não está disponível no laboratório.');
    if (an.count() >= MAX_ANALYSES) return fail(res, 503, 'Muitas análises abertas agora. Tente de novo em alguns minutos.');
    try {
      const lab = await startLab(scenario);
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
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    });
    // batimento: proxies derrubam conexao ociosa (laboratorio pausado)
    const beat = setInterval(() => res.write(': ping\n\n'), 15_000);
    res.on('close', () => clearInterval(beat));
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

  app.post('/api/lab/:id/controle', (req, res) => {
    try {
      ok(res, { lab: control(getLab(req.params.id), req.body ?? {}) });
    } catch (err) {
      fail(res, err.status ?? 400, err.message);
    }
  });
}
