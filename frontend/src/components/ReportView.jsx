import { useCallback, useEffect, useRef, useState } from 'react';
import * as api from '../lib/api.js';
import { n } from '../lib/format.js';
import { Icon, Spinner } from './ui.jsx';
import Md, { sectionsOf } from './Md.jsx';

const GRADE = {
  // a auditoria confere a forma (cada citacao existe, as secoes e hipoteses estao
  // la), nao se a conclusao esta certa: o selo diz so o que ela conferiu
  aprovado: { label: 'Citações conferidas pela auditoria', icon: 'shieldCheck', c: 'var(--ok)' },
  com_ressalvas: { label: 'Citações conferidas, com ressalvas', icon: 'info', c: 'var(--med)' },
  rejeitado: { label: 'Rejeitado pela auditoria', icon: 'alert', c: 'var(--crit)' },
};

function Stages({ mode, stage, done }) {
  const list = mode === 'regras' ? [['regras', 'Regras do Sentinela'], ['auditoria', 'Auditoria']] : [['analista', 'Analista'], ['revisor', 'Revisor'], ['auditoria', 'Auditoria']];
  const idx = done ? list.length : Math.max(0, list.findIndex(([id]) => id === stage));
  return (
    <ol className="stages" aria-label="Etapas do relatório" style={{ listStyle: 'none', padding: 0, margin: 0 }}>
      {list.map(([id, label], i) => (
        <li key={id} className={`st${i <= idx ? ' on' : ''}`}>
          {i < idx || done ? <Icon name="check" size={16} /> : i === idx ? <Spinner label={label} /> : <Icon name="chevron" size={16} />}
          {label}
          {i < list.length - 1 && <span className="muted" aria-hidden="true">→</span>}
        </li>
      ))}
    </ol>
  );
}

function Audit({ quality }) {
  if (!quality) return null;
  const g = GRADE[quality.grade] ?? GRADE.com_ressalvas;
  return (
    <div className="audit" style={{ '--c': g.c }}>
      <span style={{ color: g.c }}>
        <Icon name={g.icon} />
      </span>
      <div>
        <strong>{g.label}</strong>
        <div className="small muted">
          {n(quality.evidence.valid)} de {n(quality.evidence.cited)} citações apontam para linhas reais · {quality.sections.found} de {quality.sections.required} seções na ordem · hipóteses:{' '}
          {Object.entries(quality.required_fields?.hypotheses ?? {})
            .filter(([, ok]) => ok)
            .map(([k]) => k)
            .join(', ') || '—'}
        </div>
        {[...(quality.errors ?? []), ...(quality.warnings ?? [])].length > 0 && <div className="small" style={{ marginTop: 4 }}>{[...quality.errors, ...quality.warnings].join(' · ')}</div>}
      </div>
    </div>
  );
}

/**
 * Testar a auditoria: o botao troca UMA citacao do relatorio por uma linha que nao
 * existe (o que uma IA faria inventando prova) e roda a MESMA auditoria. Quem
 * avalia ve a reprovacao acontecer, sem precisar de chave de IA.
 */
function AuditTest({ id }) {
  const [t, setT] = useState(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const run = async () => {
    setBusy(true);
    setErr(null);
    try {
      setT(await api.auditTest(id));
    } catch (e) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  };
  const parts = t ? t.trecho.split(t.inventada) : [];
  return (
    <div className="audit-test">
      {!t ? (
        <div className="row">
          <button type="button" className="btn btn-sm" onClick={run} disabled={busy}>
            {busy ? <Spinner label="Testando" /> : <Icon name="alert" />} Testar a auditoria
          </button>
          <span className="small muted">troca uma citação por uma linha que não existe, como faria uma IA inventando prova, e roda a mesma auditoria</span>
        </div>
      ) : (
        <div className="audit-test-res" role="status">
          <strong>
            {GRADE[t.quality.grade]?.label ?? t.quality.grade}: a versão com a citação inventada não passa.
          </strong>
          <p className="small">
            A citação <code>{t.original}</code> virou <code className="fake">{t.inventada}</code>, uma linha que não existe neste log. Motivo: {t.quality.errors.join(' · ')}.
          </p>
          <blockquote className="small">
            {parts.map((p, i) => (
              <span key={i}>
                {p}
                {i < parts.length - 1 && <mark>{t.inventada}</mark>}
              </span>
            ))}
          </blockquote>
          <p className="small muted">O relatório de verdade continua como está. Com IA conectada, é esta auditoria que barra um relatório com citação inventada e mostra o das regras no lugar. Ela confere que cada citação existe no log; se a linha sustenta a frase, quem confere é o revisor e você, clicando nela.</p>
          <div>
            <button type="button" className="btn btn-sm btn-ghost" onClick={() => setT(null)}>
              Fechar o teste
            </button>
          </div>
        </div>
      )}
      {err && (
        <p className="small" style={{ color: 'var(--crit)' }}>
          {err}
        </p>
      )}
    </div>
  );
}

function PromptPeek({ id }) {
  const [open, setOpen] = useState(false);
  const [prompt, setPrompt] = useState(null);
  const toggle = async () => {
    setOpen((v) => !v);
    if (!prompt) {
      try {
        setPrompt(await api.getPrompt(id));
      } catch (e) {
        setPrompt({ error: e.message });
      }
    }
  };
  return (
    <section className="card">
      <button type="button" className="disclosure" aria-expanded={open} onClick={toggle}>
        <span className="stack" style={{ gap: 4 }}>
          <span className="item-title">O que a IA recebe</span>
          <span className="small muted">Transparência total: o contexto reduzido, exatamente como é enviado — tudo marcado como dado não confiável.</span>
        </span>
        <Icon name="chevron" className="chev" />
      </button>
      {open && (
        <pre className="yaml" tabIndex={0} style={{ maxHeight: 460, whiteSpace: 'pre-wrap' }}>
          {!prompt ? 'Carregando…' : prompt.error ? prompt.error : `≈ ${n(prompt.tokens_estimate)} tokens\n\n${prompt.prefix}${prompt.stable}\n\n${prompt.volatile}${prompt.suffix}`}
        </pre>
      )}
    </section>
  );
}

export default function ReportView({ id, hasKey, provider, state, setState, autoStart, onAutoStarted, onEvidence, onConnect, notify }) {
  const buf = useRef({});
  const flusher = useRef(null);
  const [active, setActive] = useState(null);

  // o texto chega em pedacos pequenos; a tela atualiza a cada 80 ms, nao a cada token
  const flush = useCallback(() => {
    const pending = buf.current;
    buf.current = {};
    if (!Object.keys(pending).length) return;
    setState((s) => {
      const texts = { ...s.texts };
      for (const [k, v] of Object.entries(pending)) texts[k] = v === null ? '' : (texts[k] ?? '') + v;
      return { ...s, texts };
    });
  }, [setState]);

  const start = useCallback(
    async (mode = 'auto') => {
      const rules = mode === 'regras' || !hasKey;
      setState({ status: 'streaming', mode: rules ? 'regras' : 'ia', stage: rules ? 'regras' : 'analista', texts: {}, notices: [] });
      clearInterval(flusher.current);
      flusher.current = setInterval(flush, 80);
      try {
        await api.streamPost(`/api/analysis/${id}/report${mode === 'regras' ? '?mode=regras' : ''}`, {}, (ev) => {
          if (ev.type === 'text') buf.current[ev.stage] = (buf.current[ev.stage] ?? '') + ev.text;
          else if (ev.type === 'reset') buf.current[ev.stage] = null;
          else if (ev.type === 'stage') setState((s) => ({ ...s, stage: ev.stage, mode: ev.stage === 'regras' ? 'regras' : s.mode }));
          else if (ev.type === 'fallback' || ev.type === 'warning') setState((s) => ({ ...s, notices: [...(s.notices ?? []), ev.message] }));
          else if (ev.type === 'error') setState((s) => ({ ...s, status: 'error', error: ev.message }));
        });
        flush();
        const rep = await api.getReport(id);
        setState((s) => ({ ...s, status: 'done', stage: 'auditoria', final: rep.final, quality: rep.quality, mode: rep.mode, fallback_reason: rep.fallback_reason, review_applied: rep.review_applied, provider: rep.provider }));
      } catch (e) {
        setState((s) => ({ ...s, status: 'error', error: e.message }));
      } finally {
        clearInterval(flusher.current);
      }
    },
    [id, hasKey, setState, flush],
  );

  // sem limpar o "flusher" ao sair da tela: o relatorio continua chegando para o
  // estado guardado da analise (quem voltar encontra o texto em dia); ele para
  // sozinho quando o fluxo termina.
  // O pedido automatico ("Gerar relatório" no topo) dispara UMA vez: o estado do
  // relatorio redesenha a tela antes de o pedido ser apagado, e sem a trava cada
  // redesenho pediria outro relatorio
  const autoFired = useRef(false);
  useEffect(() => {
    if (!autoStart) {
      autoFired.current = false;
      return;
    }
    if (autoFired.current) return;
    autoFired.current = true;
    onAutoStarted();
    start('auto');
  }, [autoStart, onAutoStarted, start]);

  const goto = (sid) => {
    setActive(sid);
    document.getElementById(sid)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  if (state.status === 'idle') {
    return (
      <div className="stack">
        <section className="card card-pad stack" style={{ gap: 14 }} aria-labelledby="rel-t">
          <h3 id="rel-t" className="section-title">
            Relatório do incidente
          </h3>
          <p className="lead">
            {hasKey
              ? `A IA conectada (${provider?.model ?? 'modelo'}) escreve o relatório; um segundo agente, o Revisor, confronta cada afirmação com as evidências; e uma auditoria automática confere citações, seções e hipóteses antes de mostrar.`
              : 'Sem IA conectada, o relatório é montado pelas regras do Sentinela: mesmo formato de nove seções, mesmas citações à linha original e a mesma auditoria. Conecte uma IA para a narrativa completa.'}
          </p>
          <div className="row">
            <button type="button" className="btn btn-primary btn-lg" onClick={() => start('auto')}>
              <Icon name={hasKey ? 'spark' : 'file'} /> Gerar relatório
            </button>
            {hasKey ? (
              <button type="button" className="btn btn-lg" onClick={() => start('regras')}>
                Gerar sem IA
              </button>
            ) : (
              <button type="button" className="btn btn-lg" onClick={onConnect}>
                <Icon name="key" /> Conectar IA
              </button>
            )}
          </div>
        </section>
        <PromptPeek id={id} />
      </div>
    );
  }

  const text = state.final ?? state.texts?.revisor ?? state.texts?.analista ?? state.texts?.regras ?? '';
  const sections = sectionsOf(text);
  const streaming = state.status === 'streaming';

  return (
    <div className="stack">
      <section className="card card-pad stack" style={{ gap: 12 }}>
        <div className="row" style={{ justifyContent: 'space-between' }}>
          <Stages mode={state.mode} stage={state.stage} done={state.status === 'done'} />
          <span className="row" style={{ gap: 6 }}>
            {state.mode === 'regras' ? <span className="chip chip-brand">Regras do Sentinela · sem IA</span> : <span className="chip chip-ok">IA · {state.provider?.model ?? provider?.model}</span>}
            {state.review_applied && <span className="chip chip-ok">revisado</span>}
          </span>
        </div>
        {(state.notices ?? []).map((m) => (
          <div key={m} className="notice" style={{ '--c': 'var(--med)', '--cs': 'var(--med-soft)' }}>
            <Icon name="info" />
            <span>{m}</span>
          </div>
        ))}
        {state.status === 'error' && (
          <div className="notice" style={{ '--c': 'var(--crit)', '--cs': 'var(--crit-soft)' }}>
            <Icon name="alert" />
            <span>
              {state.error}{' '}
              <button type="button" className="btn btn-sm" onClick={() => start('regras')}>
                Gerar pelas regras
              </button>
            </span>
          </div>
        )}
        {state.status === 'done' && <Audit quality={state.quality} />}
        {state.status === 'done' && <AuditTest id={id} />}
        {state.status === 'done' && (
          <div className="row">
            <a className="btn btn-sm" href={api.reportUrl(id, 'md')} download>
              <Icon name="download" /> Markdown
            </a>
            <a className="btn btn-sm" href={api.reportUrl(id, 'docx')} download>
              <Icon name="download" /> Word
            </a>
            <a className="btn btn-sm" href={api.reportUrl(id, 'print')} target="_blank" rel="noopener noreferrer">
              <Icon name="printer" /> Imprimir / PDF
            </a>
            <span className="spacer" style={{ flex: 1 }} />
            <button type="button" className="btn btn-sm btn-ghost" onClick={() => start(state.mode === 'regras' && hasKey ? 'auto' : 'regras')}>
              <Icon name="spark" /> {state.mode === 'regras' && hasKey ? 'Gerar com IA' : 'Gerar de novo'}
            </button>
          </div>
        )}
      </section>

      <div className="report">
        <nav className="toc" aria-label="Seções do relatório">
          {sections.map((s) => (
            <a
              key={s.id}
              href={`#${s.id}`}
              className={active === s.id ? 'on' : ''}
              onClick={(e) => {
                e.preventDefault();
                goto(s.id);
              }}
            >
              {s.title}
            </a>
          ))}
        </nav>
        <article className="card card-pad" aria-live={streaming ? 'off' : undefined} aria-busy={streaming}>
          {text ? <Md text={text} onEvidence={onEvidence} streaming={streaming} /> : <div className="row"><Spinner /> <span className="muted">Montando o relatório…</span></div>}
        </article>
      </div>
      <PromptPeek id={id} />
    </div>
  );
}
