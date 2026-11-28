import { REPORT_HEADERS } from './prompt-trace.js';

const EVENT_RE = /\bev_\d{5}\b/g;
const SOURCE_RE = /\[fonte:([a-z_]+)\]/gi;
const CASE_RE = /\bcaso_[0-9a-f]{6}\b/gi;

// Tem que casar com os blocos que `trace/context.js` emite de fato. Cada bloco
// novo no contexto sem entrada aqui vira "fonte desconhecida" e REJEITA um
// relatorio correto — foi o que aconteceu com grafo, producao e sessao: o
// modelo citou a fonte certa e a auditoria disse que era invencao.
const KNOWN_SOURCES = new Set([
  'ambiente',
  'fontes',
  'funil',
  'assinaturas',
  'modos_de_falha',
  'handshake_de_liberacao',
  'grafo_de_dependencias',
  'producao',
  'anomalias',
  'fora_de_ciclo',
  'casos_anteriores',
  // uma sessao e citada como "sessao cy_00014": o SOURCE_RE devolve so a
  // primeira palavra, entao basta o nome do bloco
  'sessao',
  'lacunas',
]);

const uniq = (xs) => [...new Set(xs)];

function parseSections(markdown) {
  const matches = [];
  const re = /^##\s+(.+?)\s*$/gm;
  let m;
  while ((m = re.exec(markdown))) {
    matches.push({ title: m[1].trim(), start: m.index, bodyStart: re.lastIndex });
  }

  return matches.map((h, i) => ({
    title: h.title,
    body: markdown.slice(h.bodyStart, matches[i + 1]?.start ?? markdown.length).trim(),
  }));
}

/**
 * Auditoria deterministica da ultima fronteira antes de exibir/salvar o texto.
 * Nao tenta decidir se a causa raiz esta certa — isso exige o Revisor —, mas
 * impede que formato quebrado e citacao inexistente parecam um relatorio valido.
 */
export function auditReport(markdown, context = {}) {
  const text = String(markdown ?? '').trim();
  const sections = parseSections(text);
  const titles = sections.map((s) => s.title);
  const missingHeaders = REPORT_HEADERS.filter((h) => !titles.includes(h));
  const unexpectedHeaders = titles.filter((h) => !REPORT_HEADERS.includes(h));
  const duplicateHeaders = uniq(titles.filter((h, i) => titles.indexOf(h) !== i));
  const emptySections = sections.filter((s) => REPORT_HEADERS.includes(s.title) && !s.body).map((s) => s.title);
  const orderOk =
    titles.length === REPORT_HEADERS.length &&
    titles.every((title, i) => title === REPORT_HEADERS[i]);

  const evidenceIds = uniq(text.match(EVENT_RE) ?? []);
  const knownEvidence = new Set(Object.keys(context.evidence ?? {}));
  const unknownEvidenceIds = evidenceIds.filter((id) => !knownEvidence.has(id));

  const sourceCitations = uniq([...text.matchAll(SOURCE_RE)].map((m) => m[1].toLowerCase()));
  const knownSources = new Set([
    ...KNOWN_SOURCES,
    ...(context.known_sources ?? []).map((source) => String(source).toLowerCase()),
  ]);
  const unknownSourceCitations = sourceCitations.filter((source) => !knownSources.has(source));
  const caseCitations = uniq((text.match(CASE_RE) ?? []).map((id) => id.toLowerCase()));
  const knownCases = new Set((context.precedents ?? []).map((id) => String(id).toLowerCase()));
  const unknownCaseCitations = caseCitations.filter((id) => !knownCases.has(id));

  const summary = sections.find((s) => s.title === 'Resumo executivo')?.body ?? '';
  const confidence = sections.find((s) => s.title === 'Confianca e lacunas')?.body ?? '';
  const hasSeverity = /severidade do incidente:\s*\**\s*(critica|alta|media|baixa)/i.test(
    summary.normalize('NFD').replace(/[\u0300-\u036f]/g, ''),
  );
  const hasConfidence = /\b(?:100|\d{1,2})\s*%/.test(confidence);

  const errors = [];
  if (!text) errors.push('relatorio vazio');
  if (missingHeaders.length) errors.push(`${missingHeaders.length} secao(oes) obrigatoria(s) ausente(s)`);
  if (unexpectedHeaders.length) errors.push(`${unexpectedHeaders.length} cabecalho(s) inesperado(s)`);
  if (duplicateHeaders.length) errors.push(`${duplicateHeaders.length} cabecalho(s) duplicado(s)`);
  if (!orderOk) errors.push('cabecalhos fora da ordem ou formato obrigatorio');
  if (emptySections.length) errors.push(`${emptySections.length} secao(oes) vazia(s)`);
  if (unknownEvidenceIds.length) errors.push(`${unknownEvidenceIds.length} event_id inexistente(s) no contexto`);
  if (unknownSourceCitations.length) errors.push(`${unknownSourceCitations.length} fonte(s) agregada(s) desconhecida(s)`);
  if (unknownCaseCitations.length) errors.push(`${unknownCaseCitations.length} caso(s) historico(s) inexistente(s) no contexto`);

  const warnings = [];
  if (!evidenceIds.length) warnings.push('nenhum event_id citado');
  if (!sourceCitations.length) warnings.push('nenhuma fonte agregada citada');
  if (!hasSeverity) warnings.push('severidade obrigatoria nao identificada no resumo');
  if (!hasConfidence) warnings.push('percentual de confianca nao identificado');

  const grade = errors.length ? 'rejeitado' : warnings.length ? 'com_ressalvas' : 'aprovado';
  return {
    grade,
    valid: grade === 'aprovado',
    usable: errors.length === 0,
    sections: { found: titles.length, required: REPORT_HEADERS.length, order_ok: orderOk, missing: missingHeaders, unexpected: unexpectedHeaders, duplicated: duplicateHeaders, empty: emptySections },
    evidence: { cited: evidenceIds.length, valid: evidenceIds.length - unknownEvidenceIds.length, unknown: unknownEvidenceIds },
    sources: { cited: sourceCitations, unknown: unknownSourceCitations },
    cases: { cited: caseCitations, unknown: unknownCaseCitations },
    required_fields: { severity: hasSeverity, confidence: hasConfidence },
    errors,
    warnings,
  };
}
