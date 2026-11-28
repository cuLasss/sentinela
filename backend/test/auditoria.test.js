import test from 'node:test';
import assert from 'node:assert/strict';

const an = await import('../src/pipeline/analysis.js');
const { scenarioPaths } = await import('../src/demo/scenarios.js');
const { buildRuleReport } = await import('../src/report/deterministic.js');
const { auditReport, tamperForAudit } = await import('../src/ai/report-quality.js');

test('testar a auditoria: o relatorio verdadeiro passa; com UMA citacao inventada, e rejeitado', async () => {
  const { paths } = scenarioPaths('forca-bruta-ssh');
  const a = an.create({ name: 'auditoria', origin: 'demo' });
  for (const p of paths) await an.addServerFile(a, p);
  await an.run(a);
  assert.equal(a.status, 'ready');
  const { markdown } = buildRuleReport(a.context);
  assert.equal(auditReport(markdown, a.context).grade, 'aprovado');

  const t = tamperForAudit(markdown, a.context);
  assert.equal(t.quality.grade, 'rejeitado');
  assert.deepEqual(t.quality.evidence.unknown, [t.inventada]);
  assert.ok(!(t.inventada in a.context.evidence), 'a citacao inventada nao existe no log');
  assert.ok(t.trecho.includes(t.inventada), 'a tela mostra a frase onde a prova falsa entrou');
  assert.match(t.quality.errors.join(' '), /event_id inexistente/);
  // o relatorio de verdade nao muda
  assert.ok(!markdown.includes(t.inventada));
  assert.equal(tamperForAudit('sem nenhuma citacao', a.context), null);
  await an.remove(a.id);
});
