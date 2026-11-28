import { useRef, useState } from 'react';
import * as api from '../lib/api.js';
import { Icon, Spinner } from './ui.jsx';
import Md from './Md.jsx';

export default function ChatView({ id, overview, hasKey, messages, setMessages, onEvidence, onConnect }) {
  const [q, setQ] = useState('');
  const [sending, setBusy] = useState(false);
  // a resposta continua chegando mesmo se a pessoa trocou de pagina e voltou: as
  // mensagens ficam guardadas e a ultima diz se ainda esta sendo escrita
  const busy = sending || Boolean(messages.at(-1)?.streaming);
  const end = useRef(null);

  const send = async (question) => {
    const text = String(question ?? q).trim();
    if (!text || busy) return;
    if (!hasKey) return onConnect();
    const history = messages.filter((m) => !m.error).map((m) => ({ role: m.role, content: m.text }));
    setQ('');
    setBusy(true);
    setMessages((ms) => [...ms, { role: 'user', text }, { role: 'assistant', text: '', streaming: true }]);
    const patch = (fn) =>
      setMessages((ms) => {
        const copy = ms.slice();
        copy[copy.length - 1] = fn(copy[copy.length - 1]);
        return copy;
      });
    try {
      await api.streamPost(`/api/analysis/${id}/chat`, { question: text, history }, (ev) => {
        if (ev.type === 'text') patch((m) => ({ ...m, text: m.text + ev.text }));
        else if (ev.type === 'reset') patch((m) => ({ ...m, text: '' }));
        else if (ev.type === 'done' && ev.text) patch((m) => ({ ...m, text: ev.text }));
        else if (ev.type === 'error') patch((m) => ({ ...m, text: ev.message, error: true }));
      });
    } catch (e) {
      patch((m) => ({ ...m, text: e.message, error: true }));
    } finally {
      patch((m) => ({ ...m, streaming: false }));
      setBusy(false);
      setTimeout(() => end.current?.scrollIntoView({ behavior: 'smooth', block: 'end' }), 50);
    }
  };

  return (
    <section className="card chat" aria-label="Perguntar sobre o caso">
      {!hasKey && (
        <div className="card-pad" style={{ paddingBottom: 0 }}>
          <div className="notice" style={{ '--c': 'var(--brand)', '--cs': 'var(--brand-soft)' }}>
            <Icon name="key" />
            <span>
              Para conversar sobre o caso, conecte uma IA com a sua chave. As respostas citam as mesmas linhas do log que o relatório.{' '}
              <button type="button" className="btn btn-sm" onClick={onConnect}>
                Conectar IA
              </button>
            </span>
          </div>
        </div>
      )}
      <div>
        {messages.length === 0 && (
          <div className="suggestions" role="list" aria-label="Perguntas sugeridas a partir deste caso">
            {(overview.suggestions ?? []).map((s) => (
              <button key={s.texto} type="button" role="listitem" className="suggestion" onClick={() => send(s.texto)}>
                <b>{s.etiqueta}</b>
                {s.texto}
              </button>
            ))}
          </div>
        )}
        <div className="messages" aria-live="polite">
          {messages.map((m, i) => (
            <div key={i} className={`msg ${m.role}`} style={m.error ? { borderColor: 'var(--crit)' } : undefined}>
              {m.role === 'assistant' ? (
                m.text ? (
                  <Md text={m.text} onEvidence={onEvidence} streaming={m.streaming} />
                ) : (
                  <span className="row muted">
                    <Spinner label="Pensando" /> analisando o caso…
                  </span>
                )
              ) : (
                <span>{m.text}</span>
              )}
            </div>
          ))}
          <div ref={end} />
        </div>
      </div>
      <form
        className="composer"
        onSubmit={(e) => {
          e.preventDefault();
          send();
        }}
      >
        <label htmlFor="pergunta" className="sr-only">
          Sua pergunta sobre o caso
        </label>
        <textarea
          id="pergunta"
          className="input"
          rows={1}
          value={q}
          onChange={(e) => setQ(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && !e.shiftKey) {
              e.preventDefault();
              send();
            }
          }}
          placeholder={hasKey ? 'Ex.: o que foi executado depois do login?' : 'Conecte uma IA para perguntar'}
        />
        <button type="submit" className="btn btn-primary" disabled={busy || !q.trim()} aria-label="Enviar pergunta">
          {busy ? <Spinner label="Enviando" /> : <Icon name="send" />}
        </button>
      </form>
    </section>
  );
}
