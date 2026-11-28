import OpenAI from 'openai';
import { renderForPrompt } from '../reduce/bundle.js';
import { SYSTEM_INSTRUCTIONS, CONTEXT_PREFIX, CONTEXT_SUFFIX, CONTEXT_ACK } from './prompt.js';
import { buildContextText, normalizeHistory } from './prompt-envelope.js';

/**
 * Adaptador pro protocolo de chat completions da OpenAI.
 *
 * Serve Groq, Google Gemini, OpenRouter, Cerebras, Mistral, Ollama e a propria
 * OpenAI — todos falam o mesmo dialeto. E o caminho que o SDD ja previa
 * ("Compativel (base URL)") e onde moram as opcoes gratuitas.
 *
 * Diferencas em relacao ao adaptador da Anthropic, e o que fazemos com elas:
 *
 * - SEM PROMPT CACHING. Nao existe cache_control aqui. Cada pergunta reenvia o
 *   bundle inteiro. Em tier gratuito o custo disso nao e dinheiro, e cota.
 *   Mitigamos cortando o bundle antes (eventLimit por provedor, em providers.js).
 *
 * - STREAMING NAO E CONFIAVEL. Medido contra o endpoint do Gemini: a mesma
 *   requisicao devolve 503 "high demand" com stream:true e HTTP 200 com analise
 *   completa (3.8 mil chars) com stream:false, segundos depois. Quando o stream
 *   nao falha de vez, as vezes entrega ~150 tokens e morre no meio da frase, SEM
 *   finish_reason:"length" — ou seja, uma resposta truncada que parece inteira.
 *   Por isso: tenta streaming, e se ele falhar ou vier vazio, refaz sem streaming.
 *   O usuario perde o efeito de digitacao, nao a resposta.
 *
 * - RACIOCINIO CONSOME max_tokens. Os Gemini 3.x pensam antes de responder e isso
 *   sai do mesmo orcamento. Teto baixo corta a resposta visivel; por isso 32k.
 */

const RETRYABLE = /\b(429|500|502|503|504)\b|high demand|overloaded|UNAVAILABLE/i;

/** Exportado para teste: todos os provedores compativeis recebem a mesma hierarquia. */
export function buildMessages({ bundle, history = [], question, focus = null }) {
  const { stable, volatile } = bundle.prompt ?? renderForPrompt(bundle, { focus });
  const system = bundle.prompt?.system ?? SYSTEM_INSTRUCTIONS;
  const context = buildContextText({
    prefix: bundle.prompt?.prefix ?? CONTEXT_PREFIX,
    stable,
    volatile,
    suffix: bundle.prompt?.suffix ?? CONTEXT_SUFFIX,
  });

  return [
    { role: 'system', content: system },
    { role: 'user', content: context },
    { role: 'assistant', content: bundle.prompt?.ack ?? CONTEXT_ACK },
    ...normalizeHistory(history),
    { role: 'user', content: question },
  ];
}

export async function* streamOpenAICompat({ apiKey, provider, bundle, history = [], question, signal, focus }) {
  const client = new OpenAI({ apiKey, baseURL: provider.baseURL, maxRetries: 2 });
  const messages = buildMessages({ bundle, history, question, focus });

  const params = {
    model: provider.model,
    messages,
    // teto por provedor: acima do limite de saida do modelo, o Gemini corta em silencio
    max_tokens: Math.min(Number(process.env.MAX_TOKENS ?? 32000), provider.maxOutput ?? 32000),
    // reduz o gasto com raciocinio nos modelos que aceitam; quem nao conhece o
    // campo simplesmente ignora
    reasoning_effort: 'low',
  };

  // ---- tentativa 1: streaming ------------------------------------------------
  let emitted = '';
  let usage = null;
  let finish = null;
  let streamFailed = null;

  try {
    const stream = await client.chat.completions.create(
      { ...params, stream: true, stream_options: { include_usage: true } },
      { signal }
    );

    for await (const chunk of stream) {
      if (chunk.usage) usage = chunk.usage;
      if (chunk.choices?.[0]?.finish_reason) finish = chunk.choices[0].finish_reason;

      const delta = chunk.choices?.[0]?.delta;
      if (!delta) continue;

      // campo nao-padrao: alguns provedores expoem raciocinio, outros nao
      const reasoning = delta.reasoning ?? delta.reasoning_content;
      if (reasoning) yield { type: 'thinking', text: reasoning };

      if (delta.content) {
        emitted += delta.content;
        yield { type: 'text', text: delta.content };
      }
    }
  } catch (err) {
    if (err?.name === 'AbortError' || signal?.aborted) return;
    streamFailed = err;
  }

  // Medido 22/08 com gemini-flash-latest e contexto de ~13k tokens: o stream
  // entrega ~40 tokens e encerra SEM finish_reason nenhum. Sem esta checagem,
  // "Severidade do incidente: alta. De 2219 ciclos... 1 foi critica sem lib"
  // ia para a tela como se fosse o relatorio inteiro. Sem finish_reason =
  // incompleto = refaz sem streaming.
  const streamOk = !streamFailed && emitted.trim() && finish != null && finish !== 'length';

  if (streamOk) {
    yield { type: 'done', text: emitted, truncated: false, usage: normalizeUsage(usage) };
    return;
  }

  // ---- tentativa 2: sem streaming -------------------------------------------
  // Descarta o que saiu pela metade em vez de deixar meia analise na tela: uma
  // timeline cortada parece completa e o operador confia numa conclusao parcial.
  if (emitted) yield { type: 'reset' };

  yield {
    type: 'notice',
    message: streamFailed
      ? `Streaming falhou em ${provider.label}; refazendo sem streaming.`
      : `Streaming de ${provider.label} veio incompleto; refazendo sem streaming.`,
  };

  try {
    const res = await withRetry(() => client.chat.completions.create(params, { signal }), signal);
    const choice = res.choices?.[0];
    const text = choice?.message?.content ?? '';

    if (!text.trim()) {
      yield {
        type: 'error',
        message: `${provider.label} devolveu resposta vazia. Causa mais provável: o contexto excedeu a janela de ${provider.model}. Reduza a janela de tempo ou escolha um modelo com contexto maior.`,
      };
      return;
    }

    yield { type: 'text', text };

    if (choice.finish_reason === 'length') {
      yield {
        type: 'warning',
        message: 'Resposta cortada no limite de tokens — a análise está incompleta. Reduza a janela ou aumente MAX_TOKENS.',
      };
    }

    yield {
      type: 'done',
      text,
      truncated: choice.finish_reason === 'length',
      usage: normalizeUsage(res.usage),
    };
  } catch (err) {
    if (err?.name === 'AbortError' || signal?.aborted) return;
    yield { type: 'error', message: friendlyError(streamFailed ?? err, provider) };
  }
}

/** Backoff pra 429/5xx: o 503 do tier gratuito costuma passar em segundos. */
async function withRetry(fn, signal, attempts = 4) {
  let last;
  for (let i = 0; i < attempts; i++) {
    try {
      return await fn();
    } catch (err) {
      if (err?.name === 'AbortError' || signal?.aborted) throw err;
      last = err;
      const status = Number(err?.status ?? err?.response?.status ?? 0);
      const retryable = RETRYABLE.test(String(status || '') + ' ' + String(err?.message ?? ''));
      if (!retryable || i === attempts - 1) throw err;
      // 429 do tier gratuito e cota POR MINUTO: 1,5 s nao resolve nada. Espera
      // 8 → 16 → 32 s; 503 continua rapido porque costuma passar em segundos.
      const base = status === 429 ? 8000 : 1500;
      await new Promise((r) => setTimeout(r, base * 2 ** i));
    }
  }
  throw last;
}

function normalizeUsage(u) {
  return {
    input_tokens: u?.prompt_tokens ?? 0,
    output_tokens: u?.completion_tokens ?? 0,
    // este protocolo nao tem prompt caching: zerado de proposito, e a UI nao mostra
    cache_read_input_tokens: 0,
    cache_creation_input_tokens: 0,
  };
}

function friendlyError(err, provider) {
  const status = err?.status ?? err?.response?.status;
  const raw = String(err?.message ?? err);

  if (status === 401 || status === 403)
    return `Chave rejeitada por ${provider.label}. Confira a chave e se ela tem acesso ao modelo ${provider.model}.`;
  if (status === 404)
    return `Modelo "${provider.model}" indisponível em ${provider.label}. Alguns modelos são descontinuados para contas novas — escolha outro na lista.`;
  if (status === 429)
    return `Cota ou rate limit de ${provider.label} estourado. Em tier gratuito isso é comum — espere um pouco, reduza a janela, ou troque de modelo.`;
  if (status === 503 || /high demand|overloaded|UNAVAILABLE/i.test(raw))
    return `${provider.label} está sobrecarregado (503) e não respondeu nem sem streaming. Tente de novo em alguns segundos ou troque de modelo.`;
  if (status === 413 || /context length|too many tokens|maximum context/i.test(raw))
    return `O contexto passou da janela de ${provider.model}. Reduza a janela de tempo ou use um modelo com contexto maior.`;
  if (/ECONNREFUSED/i.test(raw) && provider.baseURL?.includes('localhost'))
    return `Não consegui falar com o Ollama em ${provider.baseURL}. Ele está rodando? (ollama serve)`;
  if (/ENOTFOUND|ECONNREFUSED|fetch failed/i.test(raw))
    return `Não consegui alcançar ${provider.baseURL}. Confira a base URL e a rede.`;

  return `Erro em ${provider.label}: ${raw}`;
}
