import { REPORT_HEADERS, VERDICTS } from './prompt-analise.js';

const EVENT_RE = /\bev_\d{5,}\b/g;
const SOURCE_RE = /\[fonte:([a-z_]+)\]/gi;

// Blocos que o contexto pode conter. A lista de verdade de cada analise vem de
// `context.known_sources` (derivada do proprio prompt); esta e a rede de base.
const KNOWN_SOURCES = new Set([
  'ambiente',
  'fontes',
  'funil',
  'triagem',
  'casos',
  'alertas',
  'atores',
  'sessoes_de_login',
  'linha_do_tempo',
  'ruido_de_fundo',
  'tentativas_de_injecao',
  'rajadas_operacionais',
  'assinaturas',
  'lacunas',
]);

// cabecalho comparado sem acento e sem caixa: "Hipoteses" e "Hipóteses" sao o
// mesmo titulo; o que importa e a secao existir, na ordem, uma vez so
export const fold = (s) =>
  String(s ?? '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/\s+/g, ' ')
    .trim();
const CANON = new Map(REPORT_HEADERS.map((h) => [fold(h), h]));

const uniq = (xs) => [...new Set(xs)];

export function parseSections(markdown) {
  const matches = [];
  const re = /^##\s+(.+?)\s*$/gm;
  let m;
  while ((m = re.exec(markdown))) {
    const raw = m[1].replace(/[*_`]/g, '').trim();
    matches.push({ title: CANON.get(fold(raw)) ?? raw, start: m.index, bodyStart: re.lastIndex });
  }
  return matches.map((h, i) => ({
    title: h.title,
    body: markdown.slice(h.bodyStart, matches[i + 1]?.start ?? markdown.length).trim(),
  }));
}

/**
 * Auditoria deterministica da ultima fronteira antes de exibir o texto.
 * Nao decide se a conclusao esta certa — isso e trabalho do Revisor —, mas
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
  const orderOk = titles.length === REPORT_HEADERS.length && titles.every((title, i) => title === REPORT_HEADERS[i]);

  const evidenceIds = uniq(text.match(EVENT_RE) ?? []);
  const knownEvidence = new Set(Object.keys(context.evidence ?? {}));
  const unknownEvidenceIds = evidenceIds.filter((id) => !knownEvidence.has(id));

  const sourceCitations = uniq([...text.matchAll(SOURCE_RE)].map((m) => m[1].toLowerCase()));
  const knownSources = new Set([...KNOWN_SOURCES, ...(context.known_sources ?? []).map((source) => String(source).toLowerCase())]);
  const unknownSourceCitations = sourceCitations.filter((source) => !knownSources.has(source));

  const summary = fold((sections.find((s) => s.title === 'Resumo executivo')?.body ?? '').replace(/[*_]/g, ''));
  const confidence = sections.find((s) => s.title === 'Confiança e lacunas')?.body ?? '';
  const hasSeverity = /severidade do incidente:\s*(critica|alta|media|baixa)/.test(summary);
  const hasVerdict = VERDICTS.some((v) => summary.includes(`veredito: ${fold(v)}`));
  const hasConfidence = /\b(?:100|\d{1,2})\s*%/.test(confidence);
  const hypotheses = fold(sections.find((s) => s.title === 'Hipóteses')?.body ?? '');
  const families = {
    causa: /causa|falha/.test(hypotheses),
    invasor: /invasor|ataque|atacante/.test(hypotheses),
    operacional: /operacional|benign/.test(hypotheses),
  };
  const allFamilies = Object.values(families).every(Boolean);

  const errors = [];
  if (!text) errors.push('relatorio vazio');
  if (missingHeaders.length) errors.push(`${missingHeaders.length} secao(oes) obrigatoria(s) ausente(s)`);
  if (unexpectedHeaders.length) errors.push(`${unexpectedHeaders.length} cabecalho(s) inesperado(s)`);
  if (duplicateHeaders.length) errors.push(`${duplicateHeaders.length} cabecalho(s) duplicado(s)`);
  if (!orderOk) errors.push('cabecalhos fora da ordem ou formato obrigatorio');
  if (emptySections.length) errors.push(`${emptySections.length} secao(oes) vazia(s)`);
  if (unknownEvidenceIds.length) errors.push(`${unknownEvidenceIds.length} event_id inexistente(s) no contexto`);
  if (unknownSourceCitations.length) errors.push(`${unknownSourceCitations.length} fonte(s) agregada(s) desconhecida(s)`);

  const warnings = [];
  if (!evidenceIds.length) warnings.push('nenhum event_id citado');
  if (!sourceCitations.length) warnings.push('nenhuma fonte agregada citada');
  if (!hasSeverity) warnings.push('severidade obrigatoria nao identificada no resumo');
  if (!hasVerdict) warnings.push('veredito nao identificado no resumo');
  if (!hasConfidence) warnings.push('percentual de confianca nao identificado');
  if (!allFamilies) warnings.push(`familias de hipotese ausentes: ${Object.entries(families).filter(([, ok]) => !ok).map(([k]) => k).join(', ')}`);

  const grade = errors.length ? 'rejeitado' : warnings.length ? 'com_ressalvas' : 'aprovado';
  return {
    grade,
    valid: grade === 'aprovado',
    usable: errors.length === 0,
    sections: { found: titles.length, required: REPORT_HEADERS.length, order_ok: orderOk, missing: missingHeaders, unexpected: unexpectedHeaders, duplicated: duplicateHeaders, empty: emptySections },
    evidence: { cited: evidenceIds.length, valid: evidenceIds.length - unknownEvidenceIds.length, unknown: unknownEvidenceIds },
    sources: { cited: sourceCitations, unknown: unknownSourceCitations },
    required_fields: { severity: hasSeverity, verdict: hasVerdict, confidence: hasConfidence, hypotheses: families },
    errors,
    warnings,
  };
}

/**
 * Prova da auditoria: troca UMA citacao do relatorio por uma linha que nao existe
 * neste log (o que uma IA faria ao inventar evidencia) e roda a MESMA auditoria.
 * O relatorio de verdade nao muda; isto so mostra a reprovacao acontecendo.
 */
export function tamperForAudit(markdown, context = {}) {
  const text = String(markdown ?? '');
  const m = /\bev_(\d{5,})\b/.exec(text);
  if (!m) return null;
  const known = new Set(Object.keys(context.evidence ?? {}));
  let n = Number(m[1]) + 90_000;
  let fake = `ev_${String(n).padStart(5, '0')}`;
  while (known.has(fake)) fake = `ev_${String(++n).padStart(5, '0')}`;
  const tampered = text.slice(0, m.index) + fake + text.slice(m.index + m[0].length);
  // a linha do relatorio onde a citacao falsa entrou, para a tela mostrar
  const start = tampered.lastIndexOf('\n', m.index) + 1;
  const end = tampered.indexOf('\n', m.index);
  const trecho = tampered.slice(start, end === -1 ? undefined : end).trim().slice(0, 400);
  return { original: m[0], inventada: fake, trecho, quality: auditReport(tampered, context) };
}
