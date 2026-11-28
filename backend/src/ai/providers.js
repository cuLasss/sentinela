/**
 * Catalogo de provedores BYOK.
 *
 * O SDD (secao 7.3 e 12.2) ja previa "OpenAI | Anthropic | Compativel (base URL)".
 * Sao dois protocolos, nao seis: o nativo da Anthropic e o de chat completions da
 * OpenAI, que Groq, Gemini, OpenRouter, Cerebras, Mistral e Ollama todos falam.
 * Entao ha exatamente dois adaptadores, e o resto e configuracao.
 *
 * `free: true` marca quem tem tier gratuito utilizavel — o que decide se o time
 * consegue demonstrar sem cartao de credito.
 *
 * IMPORTANTE sobre custo x rate limit: prompt caching so existe no protocolo da
 * Anthropic. Nos compativeis, cada pergunta de acompanhamento reenvia o bundle
 * inteiro (~25k tokens). Em API paga isso e dinheiro; em tier gratuito isso e
 * ESTOURO DE COTA, que e pior porque quebra a demo no meio. Por isso os provedores
 * gratuitos ganham um `eventLimit` menor por padrao — o bundle sai mais enxuto.
 */

export const PROVIDERS = {
  anthropic: {
    label: 'Anthropic (Claude)',
    protocol: 'anthropic',
    baseURL: null,
    free: false,
    contextNote: '1M tokens · prompt caching nativo',
    keyHint: 'sk-ant-…',
    keyUrl: 'https://console.anthropic.com',
    defaultModel: 'claude-opus-5-5',
    models: ['claude-opus-5-5', 'claude-sonnet-5-5', 'claude-haiku-5-5', 'claude-fable-5-2'],
    supportsCaching: true,
    eventLimit: 300,
  },

  gemini: {
    label: 'Google Gemini',
    protocol: 'openai',
    baseURL: 'https://generativelanguage.googleapis.com/v1beta/openai/',
    free: true,
    contextNote: 'tier gratuito com cota diaria · contexto de 1M',
    keyHint: 'AIza…',
    keyUrl: 'https://aistudio.google.com/apikey',
    // Testado contra o endpoint em 22/08/2026: gemini-2.5-flash foi DESCONTINUADO
    // pra contas novas (404 dizendo pra migrar), e os modelos "pro" batem 429 de
    // quota no tier gratuito quase de imediato. Os flash abaixo respondem.
    // `gemini-flash-latest` e alias e nao envelhece — por isso e o padrao.
    defaultModel: 'gemini-flash-latest',
    // medido 22/08: com max_tokens 32000 o endpoint OpenAI-compat do Gemini devolve
    // 25 tokens e para, sem finish_reason=length. Com 8192 entrega o relatorio inteiro.
    maxOutput: 8192,
    // tier gratuito: TPM curto e o stream morre com contexto grande (~13k). Com
    // ~8k o relatorio do lote inteiro passa; a analise re-renderiza ao ativar.
    contextBudget: 8000,
    models: ['gemini-flash-latest', 'gemini-3.6-flash', 'gemini-3.5-flash', 'gemini-3.7-flash', 'gemini-pro-latest'],
    supportsCaching: false,
    eventLimit: 250,
  },

  groq: {
    label: 'Groq',
    protocol: 'openai',
    baseURL: 'https://api.groq.com/openai/v1',
    free: true,
    contextNote: 'tier gratuito com rate limit · inferencia muito rapida',
    keyHint: 'gsk_…',
    keyUrl: 'https://console.groq.com/keys',
    defaultModel: 'llama-3.3-70b-versatile',
    models: ['llama-3.3-70b-versatile', 'llama-3.1-8b-instant', 'openai/gpt-oss-120b'],
    supportsCaching: false,
    // janela menor: modelos de 128k ficam apertados com bundle grande + resposta
    eventLimit: 150,
  },

  openrouter: {
    label: 'OpenRouter',
    protocol: 'openai',
    baseURL: 'https://openrouter.ai/api/v1',
    free: true,
    contextNote: 'modelos com sufixo :free saem sem custo · bom pra comparar',
    keyHint: 'sk-or-…',
    keyUrl: 'https://openrouter.ai/keys',
    defaultModel: 'deepseek/deepseek-chat-v3.1:free',
    models: ['deepseek/deepseek-chat-v3.1:free', 'meta-llama/llama-3.3-70b-instruct:free'],
    supportsCaching: false,
    eventLimit: 150,
  },

  openai: {
    label: 'OpenAI',
    protocol: 'openai',
    baseURL: 'https://api.openai.com/v1',
    free: false,
    contextNote: 'pago',
    keyHint: 'sk-…',
    keyUrl: 'https://platform.openai.com/api-keys',
    defaultModel: 'gpt-4.1-mini',
    models: ['gpt-4.1-mini', 'gpt-4.1'],
    supportsCaching: false,
    eventLimit: 300,
  },

  ollama: {
    label: 'Ollama (local)',
    protocol: 'openai',
    baseURL: 'http://localhost:11434/v1',
    free: true,
    contextNote: 'roda na sua maquina · custo zero · sem GPU fica lento',
    keyHint: 'qualquer coisa (Ollama ignora a chave)',
    keyOptional: true,
    keyUrl: 'https://ollama.com/download',
    defaultModel: 'llama3.1:8b',
    models: ['llama3.1:8b', 'qwen2.5:14b', 'mistral-nemo'],
    supportsCaching: false,
    // modelo local pequeno se perde com contexto grande; corta agressivo
    eventLimit: 80,
  },

  custom: {
    label: 'Compatível (base URL própria)',
    protocol: 'openai',
    baseURL: null, // vem do usuario
    free: null,
    contextNote: 'qualquer endpoint que fale chat completions',
    keyHint: 'a chave do seu endpoint',
    keyUrl: null,
    defaultModel: '',
    models: [],
    supportsCaching: false,
    eventLimit: 150,
  },
};

export const DEFAULT_PROVIDER = 'anthropic';

export function resolveProvider({ provider = DEFAULT_PROVIDER, model, baseURL } = {}) {
  const spec = PROVIDERS[provider];
  if (!spec) throw new Error(`Provedor desconhecido: ${provider}`);

  const url = baseURL?.trim() || spec.baseURL;
  if (spec.protocol === 'openai' && !url)
    throw new Error(`O provedor ${spec.label} precisa de uma base URL.`);

  return {
    id: provider,
    label: spec.label,
    protocol: spec.protocol,
    baseURL: url,
    model: model?.trim() || spec.defaultModel,
    supportsCaching: spec.supportsCaching,
    eventLimit: spec.eventLimit,
  };
}

/** Provedor que mora na propria maquina (Ollama): na demo publica, seria o servidor chamando a si mesmo. */
export const isLocalProvider = (p) => /^https?:\/\/(?:localhost|127\.|\[::1\])/i.test(p?.baseURL ?? '');

/** Catalogo pro frontend montar o seletor — sem nada sensivel. */
// na demonstracao publica ficam de fora o modelo local e o endereco personalizado
// (os dois exigiriam o servidor da demo chamando um endereco que nao e um provedor)
const usableInDemo = (p) => !isLocalProvider(p) && !(p.protocol === 'openai' && !p.baseURL);
export const catalog = ({ publicDemo = false } = {}) =>
  Object.entries(PROVIDERS).filter(([, p]) => !publicDemo || usableInDemo(p)).map(([id, p]) => ({
    id,
    label: p.label,
    free: p.free,
    contextNote: p.contextNote,
    keyHint: p.keyHint,
    keyUrl: p.keyUrl,
    defaultModel: p.defaultModel,
    models: p.models,
    needsBaseURL: p.protocol === 'openai' && !p.baseURL,
    keyOptional: Boolean(p.keyOptional),
    supportsCaching: p.supportsCaching,
  }));
