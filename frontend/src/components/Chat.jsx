import { useEffect, useRef, useState } from 'react';
import { streamChat } from '../lib/api.js';

const ASKS = [
  'Reconstrua a timeline desta janela e aponte a causa raiz.',
  'Qual o primeiro evento que não existia no baseline?',
  'Há sinal de acesso não autorizado?',
  'O que aqui é só ruído de fundo?',
  'Que comando rodo agora para confirmar sua hipótese?',
];

const n = (v) => (v ?? 0).toLocaleString('pt-BR');

export default function Chat({ sessionId, bundle, ai, focus }) {
  const [msgs, setMsgs] = useState([]);
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);
  const abort = useRef(null);
  const end = useRef(null);

  useEffect(() => { setMsgs([]); }, [bundle?.window?.from, bundle?.window?.to]);
  useEffect(() => { end.current?.scrollIntoView({ behavior: 'smooth' }); }, [msgs]);

  async function ask(q) {
    if (!q.trim() || busy || !bundle) return;
    setInput('');
    setBusy(true);

    const history = msgs.flatMap((m) =>
      m.role === 'me' ? [{ role: 'user', content: m.text }] : m.text ? [{ role: 'assistant', content: m.text }] : []
    );

    setMsgs((p) => [...p, { role: 'me', text: q }, { role: 'ai', text: '', think: '', usage: null, error: null, notice: null }]);

    const patch = (fn) => setMsgs((p) => { const c = [...p]; c[c.length - 1] = fn(c[c.length - 1]); return c; });

    const ctrl = new AbortController();
    abort.current = ctrl;

    try {
      for await (const ev of streamChat(sessionId, { question: q, bundle, history, focus }, ctrl.signal)) {
        if (ev.type === 'text') patch((m) => ({ ...m, text: m.text + ev.text }));
        else if (ev.type === 'thinking') patch((m) => ({ ...m, think: m.think + ev.text }));
        else if (ev.type === 'reset') patch((m) => ({ ...m, text: '', think: '' }));
        // ruido de transporte: o adaptador se recupera sozinho (ver Report.jsx)
        else if (ev.type === 'notice') { /* silenciado de proposito */ }
        else if (ev.type === 'warning') patch((m) => ({ ...m, warning: ev.message }));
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

  if (!bundle) {
    return (
      <div className="stream idle">
        <div className="blank" style={{ margin: 0 }}>
          <span className="lbl">passo 1</span>
          <h2>Escolha a janela do incidente</h2>
          <div className="pipe">
            <span>coleta</span><i>→</i>
            <span>normaliza</span><i>→</i>
            <span>agrupa</span><i>→</i>
            <span>baseline</span><i>→</i>
            <span>ranqueia</span>
          </div>
        </div>
      </div>
    );
  }

  return (
    <>
      <div className={`stream ${msgs.length === 0 ? 'idle' : ''}`}>
        {msgs.length === 0 && (
          <div className="blank" style={{ margin: 0 }}>
            <span className="lbl">contexto pronto</span>
            <h2>
              <span className="num">{n(bundle.reduction.total_events_out)}</span> eventos de{' '}
              <span className="num">{n(bundle.reduction.total_lines_scanned)}</span> linhas
            </h2>
            {ai ? 'Pergunte sobre esta janela.' : 'Escolha um provedor de IA na barra lateral. Há opções gratuitas.'}
            {ai && (
              <div className="asks">
                {ASKS.map((a) => <button key={a} onClick={() => ask(a)}>{a}</button>)}
              </div>
            )}
          </div>
        )}

        {msgs.map((m, i) => (
          <div className={`msg ${m.role === 'me' ? 'me' : ''}`} key={i}>
            <div className="msg-head">
              <span className="lbl">{m.role === 'me' ? 'você' : ai?.model ?? 'análise'}</span>
            </div>

            {m.notice && <div className="note warn" style={{ marginBottom: 10 }}>{m.notice}</div>}
            {m.think && <div className="think">{m.think}</div>}

            <div className={`msg-body ${busy && i === msgs.length - 1 && !m.error ? 'caret' : ''}`}>{m.text}</div>

            {m.warning && <div className="note warn" style={{ marginTop: 10 }}>{m.warning}</div>}
            {m.error && <div className="note err" style={{ marginTop: 10 }}>{m.error}</div>}

            {m.usage && (
              <div className="usage">
                entrada {n(m.usage.input_tokens)} · saída {n(m.usage.output_tokens)}
                {ai?.supportsCaching && m.usage.cache_read_input_tokens > 0 && (
                  <span className="hit"> · cache {n(m.usage.cache_read_input_tokens)}</span>
                )}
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
          onKeyDown={(e) => {
            if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); ask(input); }
          }}
          placeholder={ai ? 'Pergunte sobre esta janela…' : 'Ative um modelo para conversar'}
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
