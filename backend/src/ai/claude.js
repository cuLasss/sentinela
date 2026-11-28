import Anthropic from '@anthropic-ai/sdk';
import { renderForPrompt } from '../reduce/bundle.js';
import { SYSTEM_INSTRUCTIONS, CONTEXT_PREFIX, CONTEXT_SUFFIX, CONTEXT_ACK } from './prompt.js';
import { DEFAULT_CONTEXT_SUFFIX, normalizeHistory } from './prompt-envelope.js';

/**
 * Adaptador do protocolo nativo da Anthropic.
 *
 * E o unico caminho com prompt caching, que muda o custo de conversa longa em
 * ordem de grandeza: da segunda pergunta em diante sobre o mesmo incidente, os
 * ~25k tokens de contexto vem do cache em vez de serem reprocessados.
 */

export const DEFAULT_MODEL = 'claude-opus-5-5';

// modelos que aceitam o fallback do servidor em caso de recusa (Haiku nao tem)
const SERVER_FALLBACK = new Set(['claude-opus-5-5', 'claude-opus-5', 'claude-sonnet-5-5', 'claude-fable-5-2', 'claude-fable-5-1']);

export function makeClient(apiKey) {
  if (!apiKey) throw new Error('Nenhuma chave de API na sessao. Configure sua chave no dashboard.');
  return new Anthropic({ apiKey, maxRetries: 2 });
}

/**
 * Monta o request com os breakpoints de cache nos lugares certos.
 *
 * Ordem de renderizacao da API e tools -> system -> messages, e o cache e por
 * PREFIXO: qualquer byte que mude invalida tudo dali pra frente. Entao:
 *
 *   system[0]  instrucoes            (congelado)          <- cache
 *   messages[0].content[0] contexto estavel              <- cache
 *   messages[0].content[1] contexto do incidente         <- cache
 *   messages[1..] conversa                                (volatil, sem cache)
 *
 * Inverter essa ordem — por exemplo enfiar a pergunta junto do bundle — invalida
 * o cache a cada mensagem e joga o custo pro teto.
 */
export function buildRequest({ bundle, history = [], question, model = DEFAULT_MODEL, focus = null }) {
  // bundle.prompt = contexto ja renderizado pelo contextualizador (analise de incidente);
  // sem ele, cai no caminho original do coletor SSH
  const { stable, volatile } = bundle.prompt ?? renderForPrompt(bundle, { focus });
  const system = bundle.prompt?.system ?? SYSTEM_INSTRUCTIONS;
  const prefix = bundle.prompt?.prefix ?? CONTEXT_PREFIX;
  const suffix = bundle.prompt?.suffix ?? CONTEXT_SUFFIX ?? DEFAULT_CONTEXT_SUFFIX;

  return {
    model,
    max_tokens: 32000,
    system: [
      { type: 'text', text: system, cache_control: { type: 'ephemeral' } },
    ],
    messages: [
      {
        role: 'user',
        content: [
          {
            type: 'text',
            text: `${prefix}${stable}\n\n`,
            cache_control: { type: 'ephemeral' },
          },
          {
            type: 'text',
            text: `${volatile}${suffix}`,
            cache_control: { type: 'ephemeral' },
          },
        ],
      },
      { role: 'assistant', content: bundle.prompt?.ack ?? CONTEXT_ACK },
      ...normalizeHistory(history),
      { role: 'user', content: question },
    ],
    // adaptive: o modelo decide quanto pensar. Correlacao de timeline se beneficia
    // de raciocinio; perguntas de acompanhamento simples nao pagam por ele.
    thinking: { type: 'adaptive', display: 'summarized' },
    // investigacao de incidente e trabalho que pede raciocinio: esforco alto
    // explicito (no Opus 5.5 o padrao e medium)
    output_config: { effort: 'high' },
    // logs de brute-force e varredura de porta as vezes disparam classificador de
    // seguranca. O fallback do servidor evita que a demo morra numa recusa.
    ...(SERVER_FALLBACK.has(model) ? { betas: ['server-side-fallback-2026-07-01'], fallbacks: 'default' } : {}),
  };
}

export async function* streamAnthropic({ apiKey, provider, bundle, history, question, signal, focus }) {
  const client = makeClient(apiKey);
  const params = buildRequest({ bundle, history, question, model: provider?.model ?? DEFAULT_MODEL, focus });

  let stream;
  try {
    stream = client.beta.messages.stream(params, { signal });
  } catch (err) {
    yield { type: 'error', message: friendlyError(err) };
    return;
  }

  try {
    for await (const event of stream) {
      if (event.type === 'content_block_delta') {
        if (event.delta.type === 'text_delta') yield { type: 'text', text: event.delta.text };
        else if (event.delta.type === 'thinking_delta')
          yield { type: 'thinking', text: event.delta.thinking };
      }
    }

    const final = await stream.finalMessage();

    // stop_reason refusal vem com HTTP 200 — se nao checar, o chat mostra vazio
    if (final.stop_reason === 'refusal') {
      yield {
        type: 'error',
        message: `O modelo recusou a analise (categoria: ${final.stop_details?.category ?? 'n/d'}). Tente reduzir a janela ou remover fontes de log sensiveis.`,
      };
      return;
    }

    yield {
      type: 'done',
      text: final.content.filter((b) => b.type === 'text').map((b) => b.text).join(''),
      usage: {
        input_tokens: final.usage.input_tokens,
        output_tokens: final.usage.output_tokens,
        cache_read_input_tokens: final.usage.cache_read_input_tokens ?? 0,
        cache_creation_input_tokens: final.usage.cache_creation_input_tokens ?? 0,
      },
    };
  } catch (err) {
    yield { type: 'error', message: friendlyError(err) };
  }
}

function friendlyError(err) {
  if (err instanceof Anthropic.AuthenticationError)
    return 'Chave de API invalida ou sem permissao. Confira a chave no painel.';
  if (err instanceof Anthropic.RateLimitError)
    return 'Rate limit da sua conta. Espere alguns segundos e tente de novo.';
  if (err instanceof Anthropic.NotFoundError)
    return 'Modelo nao encontrado ou indisponivel pra esta chave.';
  if (err instanceof Anthropic.APIConnectionError)
    return 'Falha de rede ao falar com a API da Anthropic.';
  if (err instanceof Anthropic.APIStatusError) return `Erro da API (${err.status}): ${err.message}`;
  return `Falha inesperada: ${String(err?.message ?? err)}`;
}
