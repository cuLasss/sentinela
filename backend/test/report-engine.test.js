import test from 'node:test';
import assert from 'node:assert/strict';

import { drainReportStage, generateAuditedReport } from '../src/ai/report-engine.js';
import { buildSshReportPrompt } from '../src/routes/session-report.js';

async function* providerWithRetry() {
  yield { type: 'text', text: 'resposta parcial' };
  yield { type: 'reset' };
  yield { type: 'notice', message: 'refazendo sem streaming' };
  yield { type: 'text', text: 'relatorio completo' };
  yield { type: 'done', text: 'relatorio completo' };
}

test('motor descarta texto parcial quando o provedor reinicia o stream', async () => {
  const events = [];
  const text = await drainReportStage(providerWithRetry(), (event) => events.push(event), 'analista');
  assert.equal(text, 'relatorio completo');
  assert.equal(events.find((event) => event.type === 'reset')?.stage, 'analista');
});

test('falha do revisor preserva e libera o relatorio do analista', async () => {
  const draft = [
    '## Resumo executivo\nSeveridade do incidente: alta.',
    '## Linha do tempo\nPrimeiro desvio observado.',
    '## Causa raiz\nCausa candidata e rival declaradas.',
    '## Evidencias\nSem linha suficiente para citar.',
    '## Servicos impactados\nServico demonstrado no recorte.',
    '## Recomendacoes\n- [verificar agora] coletar mais dados.',
    '## Confianca e lacunas\nConfiança: 45%. Cobertura parcial.',
  ].join('\n\n');
  let calls = 0;
  const streamFactory = async function* () {
    calls += 1;
    if (calls === 1) {
      yield { type: 'text', text: draft };
      yield { type: 'done', text: draft };
    } else {
      yield { type: 'error', message: 'rate limit do provedor' };
    }
  };
  const sent = [];
  const report = await generateAuditedReport({
    apiKey: 'teste',
    providerConfig: { provider: 'fake', model: 'fake' },
    analystBundle: {},
    reviewerBundle: {},
    analystQuestion: 'relatorio',
    reviewerQuestion: () => 'revisar',
    context: {},
    review: true,
    send: (event) => sent.push(event),
    headers: [],
    streamFactory,
  });

  assert.equal(report.final, draft);
  assert.equal(report.review_fallback, true);
  assert.match(report.review_error, /rate limit/);
  assert.ok(sent.some((event) => event.type === 'warning' && /preservado/.test(event.message)));
});

test('prompt de relatorio SSH numera evidencias sem alterar o bundle original', () => {
  const bundle = {
    server: { host: '10.0.0.1', hostname: 'srv', os: 'Linux', kernel: '6', arch: 'x64', cpu_count: 2, uptime_s: 60, timezone: 'UTC' },
    resources: { mem_total_kb: 1024, mem_available_kb: 512, mem_used_pct: 50, swap_total_kb: 0, swap_used_kb: 0, load: [0, 0, 0], disks: [], top_processes: [] },
    window: { from: '2026-08-22T10:00:00.000Z', to: '2026-08-22T11:00:00.000Z', baseline: null },
    sources: [{ id: 'journald:*', lines_scanned: 10, lines_kept: 1 }],
    index: { janela: {}, totais: {}, visitantes: [], sessoes: [], rotas: [], linha_do_tempo: [], severidades: {}, tipos: [], unidades: [], truncado: {} },
    reduction: { total_lines_scanned: 10, total_events_out: 1, compression_ratio: 10, notes: [] },
    events: [{ ts: '2026-08-22T10:15:00.000Z', source: 'journald:*', severity: 'err', message: 'servico falhou', count: 1, signature: 'servico falhou', baseline_count: 0 }],
  };

  const result = buildSshReportPrompt(bundle);
  assert.match(result.bundle.prompt.volatile, /ev_00001 10:15:00 ERR/);
  assert.deepEqual(Object.keys(result.context.evidence), ['ev_00001']);
  assert.equal(bundle.events[0].event_id, undefined);
});
