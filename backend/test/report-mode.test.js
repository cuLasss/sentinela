import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';

import { mountAnalysisRoutes } from '../src/routes/analysis.js';
import * as an from '../src/pipeline/analysis.js';
import { buildRuleReport } from '../src/report/deterministic.js';
import { auditReport } from '../src/ai/report-quality.js';

/** Sobe as rotas reais num servidor descartavel e devolve um cliente minimo. */
async function harness() {
  const app = express();
  app.use(express.json());
  mountAnalysisRoutes(app);
  const server = await new Promise((ok) => {
    const s = app.listen(0, '127.0.0.1', () => ok(s));
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  const json = async (path, body) => (await fetch(base + path, { method: body ? 'POST' : 'GET', headers: { 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined })).json();
  const sse = async (path, body = {}) => {
    const text = await (await fetch(base + path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })).text();
    return text
      .split('\n\n')
      .filter((b) => b.startsWith('data: '))
      .map((b) => JSON.parse(b.slice(6)));
  };
  return { server, json, sse };
}

async function demoReady(json, scenario = 'forca-bruta-ssh') {
  const { analysis } = await json('/api/analysis/demo', { scenario });
  for (let i = 0; i < 100; i++) {
    const { analysis: a } = await json(`/api/analysis/${analysis.id}`);
    if (a.status === 'ready') return a.id;
    if (a.status === 'error') throw new Error(a.error);
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error('analise nao ficou pronta');
}

test('relatorio por regras: nove cabecalhos, citacoes validas e auditoria aprovada', async () => {
  const { server, json } = await harness();
  const id = await demoReady(json);
  const a = an.get(id);
  const { markdown } = buildRuleReport(a.context);
  const q = auditReport(markdown, a.context);
  assert.equal(q.grade, 'aprovado', [...q.errors, ...q.warnings].join('; '));
  assert.match(markdown, /Severidade do incidente: crítica/);
  assert.match(markdown, /Veredito: incidente confirmado/);
  assert.match(markdown, /\*\*ACESSO\*\*/);
  assert.match(markdown, /Causa \/ falha/);
  assert.match(markdown, /Ação de invasor/);
  assert.match(markdown, /Operacional \/ benigno/);
  server.close();
});

test('sem chave de IA, o relatorio sai pelas regras', async () => {
  const { server, json, sse } = await harness();
  const id = await demoReady(json);
  const events = await sse(`/api/analysis/${id}/report`);
  const done = events.find((e) => e.type === 'report_done');
  assert.equal(done.mode, 'regras');
  assert.equal(done.quality.grade, 'aprovado');
  assert.equal(events.filter((e) => e.type === 'text').length, 9); // uma parte por secao
  server.close();
});

test('IA fora do ar no meio da geracao: cai para o relatorio por regras (modo degradado)', async () => {
  const { server, json, sse } = await harness();
  const id = await demoReady(json);
  // endpoint compativel que nao existe: a chamada falha de verdade
  const k = await json(`/api/analysis/${id}/key`, { provider: 'custom', apiKey: 'chave-de-teste', baseURL: 'http://127.0.0.1:9/v1', model: 'modelo-inexistente' });
  assert.equal(k.ok, true);
  const events = await sse(`/api/analysis/${id}/report`);
  assert.ok(events.some((e) => e.type === 'fallback'), 'deveria avisar a queda da IA');
  const done = events.find((e) => e.type === 'report_done');
  assert.equal(done.mode, 'regras');
  assert.match(done.fallback_reason, /IA indisponível/);
  assert.equal(done.quality.grade, 'aprovado');
  server.close();
});
