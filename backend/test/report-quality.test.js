import test from 'node:test';
import assert from 'node:assert/strict';

import { auditReport } from '../src/ai/report-quality.js';
import { REPORT_HEADERS } from '../src/ai/prompt-analise.js';

const body = {
  'Resumo executivo': 'Severidade do incidente: critica\nVeredito: incidente confirmado\nO IP entrou após força bruta [fonte:atores].',
  'Linha do tempo': '04:47:58 ACESSO ev_00001.',
  'Hipóteses': '- Causa/falha: login por senha habilitado (ev_00001).\n- Ação de invasor: força bruta seguida de acesso.\n- Operacional/benigno: descartada, o IP não é interno [fonte:atores].',
  'Evidências': 'ev_00001 prova o login aceito; contagens em [fonte:funil].',
  'Confiança e lacunas': 'Confiança: 82%. Lacunas em [fonte:lacunas].',
};
const complete = REPORT_HEADERS.map((h) => `## ${h}\n${body[h] ?? 'Conteúdo sustentado por ev_00001.'}`).join('\n\n');
const context = { evidence: { ev_00001: { file: 'auth.log', line_no: 34 } } };

test('auditoria aprova as secoes do contrato, fontes conhecidas e event_id existente', () => {
  const q = auditReport(complete, context);
  assert.equal(q.grade, 'aprovado', q.warnings.concat(q.errors).join('; '));
  assert.equal(q.sections.found, REPORT_HEADERS.length);
  assert.equal(q.sections.order_ok, true);
  assert.deepEqual(q.evidence.unknown, []);
  assert.equal(q.required_fields.severity, true);
  assert.equal(q.required_fields.verdict, true);
  assert.equal(q.required_fields.confidence, true);
  assert.deepEqual(q.required_fields.hypotheses, { causa: true, invasor: true, operacional: true });
});

test('cabecalho sem acento conta como o mesmo cabecalho', () => {
  const semAcento = complete.replace('## Hipóteses', '## Hipoteses').replace('## Evidências', '## Evidencias').replace('## Confiança e lacunas', '## Confianca e lacunas');
  assert.equal(auditReport(semAcento, context).grade, 'aprovado');
});

test('auditoria rejeita cabecalho ausente e evidencia inventada', () => {
  const broken = complete.replace('## Evidências', '## Evidência opcional').replaceAll('ev_00001', 'ev_99999');
  const q = auditReport(broken, context);
  assert.equal(q.grade, 'rejeitado');
  assert.deepEqual(q.sections.missing, ['Evidências']);
  assert.deepEqual(q.evidence.unknown, ['ev_99999']);
  assert.match(q.errors.join(' '), /event_id inexistente/);
});

test('relatorio sem uma familia de hipotese recebe ressalva explicita', () => {
  const q = auditReport(complete.replace(/- Operacional\/benigno:.*\n?/, ''), context);
  assert.equal(q.grade, 'com_ressalvas');
  assert.match(q.warnings.join(' '), /familias de hipotese ausentes: operacional/);
});

test('relatorio estruturalmente util sem fonte agregada recebe ressalva, nao rejeicao', () => {
  const q = auditReport(complete.replaceAll(/\s*\[fonte:[^\]]+\]/g, ''), context);
  assert.equal(q.grade, 'com_ressalvas');
  assert.equal(q.usable, true);
  assert.match(q.warnings.join(' '), /fonte agregada/);
});

test('fonte agregada inexistente rejeita o relatorio', () => {
  const q = auditReport(complete.replace('[fonte:funil]', '[fonte:inventada]'), context);
  assert.equal(q.grade, 'rejeitado');
  assert.deepEqual(q.sources.unknown, ['inventada']);
});
