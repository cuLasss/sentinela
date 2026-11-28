import test from 'node:test';
import assert from 'node:assert/strict';

import { docx, printableHtml } from '../src/report/export.js';

test('export Word produz um arquivo OOXML e o HTML de PDF escapa conteudo', () => {
  const markdown = '## Resumo executivo\n**Falha** em `<servico>`.';
  const word = docx({ titulo: 'Relatório', subtitulo: 'janela de teste', markdown });
  assert.equal(word.subarray(0, 2).toString('ascii'), 'PK');
  assert.ok(word.length > 1000);

  const html = printableHtml({ titulo: '<Sentinela>', subtitulo: 'teste', markdown, autoPrint: false });
  assert.match(html, /&lt;Sentinela&gt;/);
  assert.match(html, /<h2>Resumo executivo<\/h2>/);
  assert.doesNotMatch(html, /window\.print/);
});
