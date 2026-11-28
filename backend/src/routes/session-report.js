import * as pool from '../ssh/pool.js';
import { renderForPrompt } from '../reduce/bundle.js';
import { DEFAULT_PROVIDER } from '../ai/analyst.js';
import { REPORT_HEADERS } from '../ai/prompt-analise.js';
import {
  SSH_REPORT_INSTRUCTIONS,
  SSH_REVIEWER_INSTRUCTIONS,
  SSH_REPORT_QUESTION,
  SSH_REPORT_SOURCES,
} from '../ai/prompt-report-ssh.js';
import { generateAuditedReport } from '../ai/report-engine.js';
import { CONTEXT_PREFIX, CONTEXT_SUFFIX, CONTEXT_ACK } from '../ai/prompt.js';
import { docx, printableHtml } from '../report/export.js';

const ok = (res, data) => res.json({ ok: true, ...data });
const fail = (res, code, message) => res.status(code).json({ ok: false, error: message });

function sse(res) {
  res.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache, no-transform',
    Connection: 'keep-alive',
    'X-Accel-Buffering': 'no',
  });
  return (obj) => res.write(`data: ${JSON.stringify(obj)}\n\n`);
}

/**
 * Adiciona ids auditaveis somente ao prompt do relatorio. O contrato publico do
 * IncidentContextBundle continua 1.0 e nao e alterado.
 */
export function buildSshReportPrompt(bundle, system = SSH_REPORT_INSTRUCTIONS) {
  const evidence = {};
  const events = (bundle?.events ?? []).map((event, index) => {
    const event_id = `ev_${String(index + 1).padStart(5, '0')}`;
    evidence[event_id] = {
      ts: event.ts,
      source: event.source,
      unit: event.unit ?? null,
      signature: event.signature,
    };
    return { ...event, event_id };
  });
  const { stable, volatile } = renderForPrompt({ ...bundle, events });
  return {
    bundle: {
      prompt: { stable, volatile, system, prefix: CONTEXT_PREFIX, suffix: CONTEXT_SUFFIX, ack: CONTEXT_ACK },
    },
    context: { evidence, known_sources: SSH_REPORT_SOURCES },
  };
}

function exportMarkdown(session) {
  const report = session.report;
  const bundle = session.lastBundle;
  const quality = report.quality;
  return [
    `# Relatorio de causa raiz — ${session.fingerprint?.hostname ?? session.target.host}`,
    '',
    `Gerado em ${report.created_at} · ${report.provider?.provider ?? 'n/d'} / ${report.provider?.model ?? 'n/d'}${report.review_applied ? ' · revisado' : ''}`,
    `Janela: ${bundle?.window?.from ?? 'n/d'} a ${bundle?.window?.to ?? 'n/d'}`,
    `Coleta: ${bundle?.reduction?.total_lines_scanned ?? 0} linhas → ${bundle?.reduction?.total_events_out ?? 0} eventos agrupados`,
    `Auditoria da saida: ${quality?.grade ?? 'nao executada'} · ${quality?.sections?.found ?? 0}/${REPORT_HEADERS.length} secoes · ${quality?.evidence?.valid ?? 0}/${quality?.evidence?.cited ?? 0} event_id validos`,
    '',
    '---',
    '',
    report.final,
  ].join('\n');
}

function exportArgs(session) {
  const report = session.report;
  const bundle = session.lastBundle;
  const host = session.fingerprint?.hostname ?? session.target.host;
  return {
    titulo: `Relatório de causa raiz — ${host}`,
    subtitulo: [
      `Gerado em ${new Date(report.created_at).toLocaleString('pt-BR')}`,
      report.provider ? `${report.provider.provider}/${report.provider.model}` : null,
      report.review_applied ? 'revisado' : report.review_fallback ? 'revisão rejeitada; rascunho preservado' : 'rascunho',
      report.quality?.grade ? `auditoria ${report.quality.grade.replace('_', ' ')}` : null,
      bundle?.window ? `Janela ${bundle.window.from} a ${bundle.window.to} (UTC)` : null,
      bundle?.reduction ? `${bundle.reduction.total_lines_scanned} linhas → ${bundle.reduction.total_events_out} eventos` : null,
    ].filter(Boolean).join(' · '),
    markdown: report.final,
  };
}

export function mountSessionReportRoutes(app) {
  app.post('/api/session/:id/report', async (req, res) => {
    let session;
    try {
      session = pool.get(req.params.id);
      if (!session.apiKey) return fail(res, 400, 'Configure sua chave de API antes de gerar o relatorio.');
      if (!session.lastBundle) return fail(res, 400, 'Colete uma janela antes de gerar o relatorio.');
    } catch (err) {
      return fail(res, 404, err.message);
    }

    const send = sse(res);
    const controller = new AbortController();
    res.on('close', () => controller.abort());

    try {
      const analyst = buildSshReportPrompt(session.lastBundle, SSH_REPORT_INSTRUCTIONS);
      const reviewer = buildSshReportPrompt(session.lastBundle, SSH_REVIEWER_INSTRUCTIONS);
      session.report = await generateAuditedReport({
        apiKey: session.apiKey,
        providerConfig: session.providerConfig ?? { provider: DEFAULT_PROVIDER },
        analystBundle: analyst.bundle,
        reviewerBundle: reviewer.bundle,
        analystQuestion: SSH_REPORT_QUESTION,
        reviewerQuestion: (draft) => `Relatorio do analista para revisar:\n\n${draft}`,
        context: analyst.context,
        review: req.body?.review !== false,
        signal: controller.signal,
        send,
        headers: REPORT_HEADERS,
      });
      session.report.bundle_collected_at = session.lastBundle.collected_at;
      send({
        type: 'report_done',
        reviewed: session.report.review_applied,
        review_fallback: session.report.review_fallback,
        quality: session.report.quality,
      });
    } catch (err) {
      send({ type: 'error', message: err.message });
    } finally {
      res.end();
    }
  });

  app.get('/api/session/:id/report', (req, res) => {
    try {
      const session = pool.get(req.params.id);
      if (!session.report) return fail(res, 404, 'Nenhum relatorio gerado para a janela atual');
      ok(res, { report: session.report });
    } catch (err) {
      fail(res, 404, err.message);
    }
  });

  app.get('/api/session/:id/report.md', (req, res) => {
    try {
      const session = pool.get(req.params.id);
      if (!session.report) return fail(res, 404, 'Nenhum relatorio gerado para a janela atual');
      const host = String(session.fingerprint?.hostname ?? 'servidor').replace(/[^\w.-]+/g, '_');
      res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="relatorio-${host}.md"`);
      res.send(exportMarkdown(session));
    } catch (err) {
      fail(res, 404, err.message);
    }
  });

  app.get('/api/session/:id/report.docx', (req, res) => {
    try {
      const session = pool.get(req.params.id);
      if (!session.report) return fail(res, 404, 'Nenhum relatorio gerado para a janela atual');
      const host = String(session.fingerprint?.hostname ?? 'servidor').replace(/[^\w.-]+/g, '_');
      res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document');
      res.setHeader('Content-Disposition', `attachment; filename="relatorio-${host}.docx"`);
      res.send(docx(exportArgs(session)));
    } catch (err) {
      fail(res, 404, err.message);
    }
  });

  app.get('/api/session/:id/report.print', (req, res) => {
    try {
      const session = pool.get(req.params.id);
      if (!session.report) return fail(res, 404, 'Nenhum relatorio gerado para a janela atual');
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.send(printableHtml(exportArgs(session)));
    } catch (err) {
      fail(res, 404, err.message);
    }
  });
}
