import test from 'node:test';
import assert from 'node:assert/strict';

import { auditReport } from '../src/ai/report-quality.js';
import { REPORT_HEADERS } from '../src/ai/prompt-trace.js';

const complete = REPORT_HEADERS.map((h) => {
  if (h === 'Resumo executivo') return `## ${h}\nSeveridade do incidente: alta [fonte:funil].`;
  if (h === 'Linha do tempo') return `## ${h}\n10:00 primeiro desvio ev_00001.`;
  if (h === 'Evidencias') return `## ${h}\nev_00001 prova o primeiro desvio; contagens em [fonte:modos_de_falha].`;
  if (h === 'Confianca e lacunas') return `## ${h}\nConfiança: 68%. Lacunas em [fonte:lacunas].`;
  return `## ${h}\nConteúdo sustentado por ev_00001.`;
}).join('\n\n');

const context = { evidence: { ev_00001: { file: 'trace.txt', line_no: 10 } } };

test('auditoria aprova as secoes do contrato, fontes conhecidas e event_id existente', () => {
  const q = auditReport(complete, context);
  assert.equal(q.grade, 'aprovado');
  assert.equal(q.sections.found, REPORT_HEADERS.length);
  assert.equal(q.sections.order_ok, true);
  assert.deepEqual(q.evidence.unknown, []);
  assert.equal(q.required_fields.severity, true);
  assert.equal(q.required_fields.confidence, true);
});

test('auditoria rejeita cabecalho ausente e evidencia inventada', () => {
  const broken = complete.replace('## Evidencias', '## Evidencia opcional').replaceAll('ev_00001', 'ev_99999');
  const q = auditReport(broken, context);
  assert.equal(q.grade, 'rejeitado');
  assert.deepEqual(q.sections.missing, ['Evidencias']);
  assert.deepEqual(q.evidence.unknown, ['ev_99999']);
  assert.match(q.errors.join(' '), /event_id inexistente/);
});

test('relatorio estruturalmente util sem fonte agregada recebe ressalva, nao rejeicao', () => {
  const q = auditReport(complete.replaceAll(/\s*\[fonte:[^\]]+\]/g, ''), context);
  assert.equal(q.grade, 'com_ressalvas');
  assert.equal(q.usable, true);
  assert.match(q.warnings.join(' '), /fonte agregada/);
});
