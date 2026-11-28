import { streamAnalysis } from './analyst.js';
import { auditReport } from './report-quality.js';

/**
 * Consome uma etapa do relatorio e devolve somente a versao valida mais recente.
 * Provedores compativeis podem emitir `reset` quando o streaming veio truncado e
 * a chamada precisa ser refeita sem streaming. Ignorar esse evento cola o trecho
 * parcial na resposta completa e quebra o contrato dos sete cabecalhos.
 */
export async function drainReportStage(stream, send, stage, { softFail = false } = {}) {
  let text = '';
  for await (const ev of stream) {
    if (ev.type === 'error') {
      send({ ...ev, type: softFail ? 'warning' : 'error', stage });
      throw new Error(ev.message);
    }
    send({ ...ev, stage });
    if (ev.type === 'reset') text = '';
    else if (ev.type === 'text') text += ev.text;
    else if (ev.type === 'done' && ev.text) text = ev.text;
  }
  if (!text.trim()) throw new Error(`O ${stage} devolveu um relatorio vazio.`);
  return text.trim();
}

/** Motor compartilhado pelas portas A (arquivos) e B (SSH). */
export async function generateAuditedReport({
  apiKey,
  providerConfig,
  analystBundle,
  reviewerBundle,
  analystQuestion,
  reviewerQuestion,
  context,
  review = true,
  signal,
  send,
  headers,
  streamFactory = streamAnalysis,
}) {
  const base = { apiKey, providerConfig, signal };

  send({ type: 'stage', stage: 'analista', headers });
  const analyst = await drainReportStage(
    streamFactory({ ...base, bundle: analystBundle, question: analystQuestion }),
    send,
    'analista',
  );
  const analystQuality = auditReport(analyst, context);

  let reviewed = null;
  let reviewedQuality = null;
  let reviewError = null;
  if (review) {
    send({ type: 'stage', stage: 'revisor' });
    try {
      reviewed = await drainReportStage(
        streamFactory({
          ...base,
          bundle: reviewerBundle,
          question: reviewerQuestion(analyst),
        }),
        send,
        'revisor',
        { softFail: true },
      );
      reviewedQuality = auditReport(reviewed, context);
    } catch (err) {
      reviewError = err.message;
      send({ type: 'warning', stage: 'revisor', message: `Revisor indisponivel; o rascunho auditado do Analista foi preservado. ${err.message}` });
    }
  }

  const reviewApplied = Boolean(reviewed && reviewedQuality?.usable);
  return {
    analyst,
    reviewed,
    final: reviewApplied ? reviewed : analyst,
    review_applied: reviewApplied,
    review_fallback: Boolean(review && !reviewApplied),
    review_error: reviewError,
    quality: reviewApplied ? reviewedQuality : analystQuality,
    audits: { analyst: analystQuality, reviewer: reviewedQuality },
    created_at: new Date().toISOString(),
    provider: providerConfig,
  };
}
