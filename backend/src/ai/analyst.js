import { resolveProvider, DEFAULT_PROVIDER } from './providers.js';
import { streamAnthropic } from './claude.js';
import { streamOpenAICompat } from './openai-compat.js';

/**
 * Ponto unico de entrada da analise.
 *
 * Os dois adaptadores emitem exatamente os mesmos eventos — `text`, `thinking`,
 * `done`, `error` — entao o resto do sistema (servidor SSE, frontend, scripts de
 * teste) nao sabe nem precisa saber qual provedor esta atras. Trocar de provedor
 * e trocar um campo do request.
 */

export { DEFAULT_PROVIDER };
export { catalog, PROVIDERS } from './providers.js';

export async function* streamAnalysis({ apiKey, providerConfig, bundle, history = [], question, signal, focus = null }) {
  let provider;
  try {
    provider = resolveProvider(providerConfig);
  } catch (err) {
    yield { type: 'error', message: err.message };
    return;
  }

  const stream =
    provider.protocol === 'anthropic'
      ? streamAnthropic({ apiKey, provider, bundle, history, question, signal, focus })
      : streamOpenAICompat({ apiKey, provider, bundle, history, question, signal, focus });

  // o front mostra qual modelo respondeu — importante quando o time estiver
  // comparando provedores e quiser saber de quem foi a resposta
  yield { type: 'provider', id: provider.id, label: provider.label, model: provider.model };

  yield* stream;
}
