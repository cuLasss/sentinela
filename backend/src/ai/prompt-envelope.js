/**
 * Contrato comum dos adaptadores de LLM.
 *
 * O system prompt carrega somente instrucoes. Tudo que veio do coletor ou do
 * analisador fica dentro de um envelope explicito em uma mensagem `user`.
 * Alem de deixar a hierarquia clara para o modelo, isso impede que nome de
 * arquivo, hostname ou texto de trace ganhe autoridade de system por acidente.
 */

export const DEFAULT_CONTEXT_SUFFIX = '\n</contexto_nao_confiavel>';

export function buildContextText({ prefix, stable, volatile, suffix = DEFAULT_CONTEXT_SUFFIX }) {
  return `${prefix}${stable}\n\n${volatile}${suffix}`;
}

/**
 * Historico vem do navegador e, portanto, nao e uma estrutura confiavel.
 * Aceitamos apenas texto de usuario/assistente, juntamos papeis consecutivos e
 * limitamos o passado para ele nao expulsar o contexto atual da janela do modelo.
 */
export function normalizeHistory(history, { maxMessages = 24, maxChars = 48_000 } = {}) {
  if (!Array.isArray(history) || maxMessages <= 0 || maxChars <= 0) return [];

  const valid = history
    .filter((m) => m && (m.role === 'user' || m.role === 'assistant') && typeof m.content === 'string')
    .map((m) => ({ role: m.role, content: m.content.trim() }))
    .filter((m) => m.content)
    .slice(-maxMessages);

  // Mantem as mensagens mais recentes quando o historico passa do orcamento.
  const bounded = [];
  let remaining = maxChars;
  for (let i = valid.length - 1; i >= 0 && remaining > 0; i--) {
    const m = valid[i];
    const content = m.content.length <= remaining ? m.content : m.content.slice(-remaining);
    bounded.push({ role: m.role, content });
    remaining -= content.length;
  }
  bounded.reverse();

  // APIs compativeis diferem no tratamento de papeis consecutivos. Mesclar
  // deixa o mesmo historico valido em Anthropic e Chat Completions.
  const merged = [];
  for (const m of bounded) {
    const last = merged.at(-1);
    if (last?.role === m.role) last.content += `\n\n${m.content}`;
    else merged.push({ ...m });
  }
  return merged;
}
