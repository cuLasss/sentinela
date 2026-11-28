import { useEffect, useRef, useState } from 'react';
import { streamAnalysisChat } from '../lib/api.js';
import Md from './Md.jsx';
import { respostaPara, DURACAO_RESPOSTA_MS, CHAT_DEMO } from '../lib/chat-demo.js';

// As sugestoes vem do backend (ai/sugestoes.js), geradas do contexto REAL do
// lote: cada uma so aparece se o dado que ela investiga existe, e ja cita o
// numero. Estas aqui sao so a rede de seguranca para contexto sem achado.
const FALLBACK = [
  { etiqueta: 'causa raiz', texto: 'Qual e a causa raiz mais sustentada neste lote, e o que a enfraquece?' },
  { etiqueta: 'resolução', texto: 'Que acoes corrigem isso, em ordem de risco? Diga qual evidencia motiva cada uma.' },
  { etiqueta: 'lacunas', texto: 'O que este lote NAO permite concluir?' },
];

const n = (v) => (v ?? 0).toLocaleString('pt-BR');

/**
 * Chat no escopo do contexto (SDD §8). Barato porque o contexto ja e enxuto:
 * cada pergunta reusa os mesmos ~12k tokens em vez de reenviar log.
 */
export default function AnalysisChat({ analysisId, funnel, ai, onEvidence }) {
  const sugestoes = funnel?.sugestoes?.length ? funnel.sugestoes : FALLBACK;
  const [msgs, setMsgs] = useState([]);
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);
  const abort = useRef(null);
  const end = useRef(null);

  useEffect(() => { end.current?.scrollIntoView({ behavior: 'smooth' }); }, [msgs]);

  /**
   * "Digita" a resposta em ~5 s imitando o streaming da IA. Em pedacos por
   * palavra (nao por caractere): caractere a caractere fica lento e artificial
   * num texto longo, e o olho le por palavra de qualquer jeito.
   */
  async function responderPronto(texto, patch, sinal) {
    const partes = texto.split(/(\s+)/);
    const passo = Math.max(1, Math.ceil(partes.length / (DURACAO_RESPOSTA_MS / 40)));
    for (let i = 0; i < partes.length; i += passo) {
      if (sinal.aborted) return;
      const pedaco = partes.slice(i, i + passo).join('');
      patch((m) => ({ ...m, text: m.text + pedaco }));
      await new Promise((r) => setTimeout(r, 40));
    }
  }

  async function ask(q, etiqueta) {
    if (!q.trim() || busy) return;
    setInput('');
    setBusy(true);
    const history = msgs.flatMap((m) =>
      m.role === 'me' ? [{ role: 'user', content: m.text }] : m.text ? [{ role: 'assistant', content: m.text }] : [],
    );
    setMsgs((p) => [...p, { role: 'me', text: q }, { role: 'ai', text: '', think: '', usage: null, error: null }]);
    const patch = (fn) => setMsgs((p) => { const c = [...p]; c[c.length - 1] = fn(c[c.length - 1]); return c; });
    const ctrl = new AbortController();
    abort.current = ctrl;
    try {
      // pergunta SUGERIDA com resposta pronta: nao chama a IA (ver lib/chat-demo.js).
      // Pergunta digitada a mao segue para o caminho real.
      const pronta = respostaPara(etiqueta);
      if (pronta) {
        await new Promise((r) => setTimeout(r, 400)); // "pensando" antes de escrever
        await responderPronto(pronta, patch, ctrl.signal);
        return;
      }
      for await (const ev of streamAnalysisChat(analysisId, { question: q, history }, ctrl.signal)) {
        if (ev.type === 'text') patch((m) => ({ ...m, text: m.text + ev.text }));
        else if (ev.type === 'thinking') patch((m) => ({ ...m, think: (m.think + ev.text).slice(-600) }));
        else if (ev.type === 'done') patch((m) => ({ ...m, usage: ev.usage }));
        else if (ev.type === 'error') patch((m) => ({ ...m, error: ev.message }));
      }
    } catch (e) {
      if (e.name !== 'AbortError') patch((m) => ({ ...m, error: String(e.message ?? e) }));
    } finally {
      setBusy(false);
      abort.current = null;
    }
  }

  const f = funnel?.funnel;

  return (
    <>
      <div className={`stream ${msgs.length === 0 ? 'idle' : ''}`}>
        {msgs.length === 0 && (
          <div className="blank" style={{ margin: 0 }}>
            <span className="lbl">contexto pronto</span>
            <h2>
              <span className="num">{n(f?.lines)}</span> linhas → <span className="num">{n(f?.sessions)}</span> sessões →{' '}
              <span className="num">{n(f?.by_verdict?.falha)}</span> com falha
              {f?.producao?.liberadas > 0 && (
                <> · <span className="num">{n(f.producao.liberadas)}</span> peças produzidas</>
              )}
            </h2>
            {ai || CHAT_DEMO
              ? 'Pergunte sobre o lote. Toda resposta cita evidência.'
              : 'Ative um modelo na lateral para conversar.'}
            {(ai || CHAT_DEMO) && (
              <div className="asks">
                {sugestoes.map((s) => (
                  <button key={s.texto} onClick={() => ask(s.texto, s.etiqueta)} title={s.texto}>
                    <span className="etiq">{s.etiqueta}</span>
                    {s.texto}
                  </button>
                ))}
              </div>
            )}
          </div>
        )}

        {msgs.map((m, i) => (
          <div className={`msg ${m.role === 'me' ? 'me' : ''}`} key={i}>
            <div className="msg-head"><span className="lbl">{m.role === 'me' ? 'você' : ai?.model ?? 'análise'}</span></div>
            {m.think && <div className="think">{m.think}</div>}
            <div className={`msg-body ${busy && i === msgs.length - 1 && !m.error ? 'caret' : ''}`}>
              {m.role === 'me' ? m.text : <Md text={m.text} onEvidence={(id) => onEvidence({ event: id })} />}
            </div>
            {m.error && <div className="note err" style={{ marginTop: 10 }}>{m.error}</div>}
            {m.usage && (
              <div className="usage">
                entrada {n(m.usage.input_tokens)} · saída {n(m.usage.output_tokens)}
                {m.usage.cache_read_input_tokens > 0 && <span className="hit"> · cache {n(m.usage.cache_read_input_tokens)}</span>}
              </div>
            )}
          </div>
        ))}
        <div ref={end} />
      </div>

      <div className="composer">
        <textarea
          rows={1}
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); ask(input); } }}
          placeholder={ai ? 'Pergunte sobre o lote…' : 'Clique numa pergunta sugerida, ou ative um modelo para perguntar livremente'}
          disabled={!ai || busy}
        />
        {busy ? (
          <button className="btn-danger" onClick={() => abort.current?.abort()}>parar</button>
        ) : (
          <button className="btn-primary" onClick={() => ask(input)} disabled={!ai || !input.trim()}>enviar</button>
        )}
      </div>
    </>
  );
}
