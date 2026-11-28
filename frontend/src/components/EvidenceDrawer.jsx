import { useEffect, useRef, useState } from 'react';
import * as api from '../lib/api.js';
import { when, STAGE_LABEL } from '../lib/format.js';
import { Icon, Mitre, Spinner } from './ui.jsx';
import { useDialog } from './useDialog.js';

const FIELDS = [
  ['host', 'Host'],
  ['program', 'Programa'],
  ['src_ip', 'IP de origem'],
  ['user', 'Usuário'],
  ['cmd', 'Comando'],
];

export default function EvidenceDrawer({ id, eventId, event, onClose }) {
  const ref = useRef(null);
  const [raw, setRaw] = useState(null);
  const [err, setErr] = useState(null);
  const [copied, setCopied] = useState(false);
  useDialog(ref, onClose);

  useEffect(() => {
    let live = true;
    setRaw(null);
    setErr(null);
    api
      .getRaw(id, eventId, 6)
      .then((r) => live && setRaw(r))
      .catch((e) => live && setErr(e.message));
    return () => {
      live = false;
    };
  }, [id, eventId]);

  const hit = raw?.lines.find((l) => l.hit);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(hit?.text ?? '');
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      /* sem permissao de area de transferencia */
    }
  };

  return (
    <>
      <div className="overlay" onClick={onClose} aria-hidden="true" />
      <aside ref={ref} className="drawer" role="dialog" aria-modal="true" aria-labelledby="ev-title">
        <div className="drawer-head">
          <div className="stack" style={{ gap: 6, flex: 1, minWidth: 0 }}>
            <span className="eyebrow" style={{ fontSize: 12 }}>
              <Icon name="file" size={14} /> Evidência · linha original do log
            </span>
            <h2 id="ev-title" style={{ fontSize: 18 }}>
              <span className="mono">{eventId}</span> — {event?.label ?? 'evento'}
            </h2>
            {event && (
              <span className="muted small">
                {when(event.ts)} UTC · {raw ? `${raw.file}, linha ${raw.line_no}` : `${event.raw_ref.file}, linha ${event.raw_ref.line_no}`}
              </span>
            )}
          </div>
          <button type="button" className="btn btn-ghost icon-btn" onClick={onClose} aria-label="Fechar evidência" data-autofocus>
            <Icon name="x" />
          </button>
        </div>
        <div className="drawer-body">
          {event && (event.stage || event.mitre?.length) ? (
            <div className="row" style={{ gap: 6 }}>
              {event.stage && <span className="tag">{STAGE_LABEL[event.stage]}</span>}
              {event.mitre?.map((m) => (
                <Mitre key={m} id={m} />
              ))}
            </div>
          ) : null}

          <section aria-label="Linha crua com vizinhança">
            {err && <p style={{ color: 'var(--crit)' }}>{err}</p>}
            {!raw && !err && (
              <div className="row">
                <Spinner /> <span className="muted">Relendo o arquivo…</span>
              </div>
            )}
            {raw && (
              <pre className="raw" tabIndex={0} aria-label={`Linhas ${raw.lines[0]?.line_no} a ${raw.lines.at(-1)?.line_no} de ${raw.file}`}>
                {raw.lines.map((l) => (
                  <div key={l.line_no} className={`raw-line${l.hit ? ' hit' : ''}`}>
                    <span className="ln">{l.line_no}</span>
                    <span>{l.text}</span>
                  </div>
                ))}
              </pre>
            )}
          </section>

          {raw && (
            <div className="row">
              <button type="button" className="btn btn-sm" onClick={copy}>
                <Icon name={copied ? 'check' : 'copy'} /> {copied ? 'Copiada' : 'Copiar linha'}
              </button>
              <span className="muted small">Lida agora do arquivo enviado — não é um resumo.</span>
            </div>
          )}

          {event && (
            <dl className="fields">
              {FIELDS.filter(([k]) => event[k]).map(([k, label]) => (
                <div key={k}>
                  <dt>{label}</dt>
                  <dd className={k === 'cmd' ? 'mono' : undefined}>{event[k]}</dd>
                </div>
              ))}
              {event.http && (
                <div>
                  <dt>Requisição</dt>
                  <dd className="mono">
                    {event.http.method} {event.http.path} → {event.http.status}
                  </dd>
                </div>
              )}
              {event.login_ids?.length > 0 && (
                <div>
                  <dt>Sessão de login</dt>
                  <dd className="mono">{event.login_ids.join(', ')}</dd>
                </div>
              )}
            </dl>
          )}

          {event?.injection && (
            <div className="notice" style={{ '--c': 'var(--high)', '--cs': 'var(--high-soft)' }}>
              <Icon name="shieldCheck" />
              <span>
                Este campo ({event.injection.field}) contém texto escrito para manipular uma IA. O Sentinela trata como <b>achado de segurança</b> e o modelo é instruído a nunca obedecê-lo.
              </span>
            </div>
          )}
        </div>
      </aside>
    </>
  );
}
