import { useEffect, useRef, useState } from 'react';
import * as api from '../lib/api.js';
import { Icon, Spinner } from './ui.jsx';
import { useDialog } from './useDialog.js';

export default function KeyModal({ id, config, current, hasKey, onClose, onSaved, notify }) {
  const ref = useRef(null);
  const [catalog, setCatalog] = useState(null);
  const [provider, setProvider] = useState(current?.provider ?? null);
  const [model, setModel] = useState(current?.model ?? '');
  const [key, setKey] = useState('');
  const [baseURL, setBaseURL] = useState('');
  const [busy, setBusy] = useState(false);
  useDialog(ref, onClose);

  useEffect(() => {
    api
      .listProviders()
      .then((d) => {
        const list = d.providers.filter((p) => !(config?.public_demo && p.needsBaseURL));
        setCatalog(list);
        setProvider((cur) => cur ?? d.default ?? list[0]?.id);
      })
      .catch((e) => notify(e));
  }, [config, notify]);

  const spec = catalog?.find((p) => p.id === provider);
  useEffect(() => {
    if (spec && !spec.models.includes(model) && !spec.needsBaseURL) setModel(spec.defaultModel);
  }, [spec]); // eslint-disable-line react-hooks/exhaustive-deps

  const save = async (e) => {
    e.preventDefault();
    if (!spec) return;
    setBusy(true);
    try {
      const r = await api.setKey(id, { provider, model, apiKey: key, baseURL: spec.needsBaseURL ? baseURL : undefined });
      setKey('');
      onSaved(r);
      onClose();
    } catch (err) {
      notify(err);
    } finally {
      setBusy(false);
    }
  };

  const disconnect = async () => {
    setBusy(true);
    try {
      await api.clearKey(id);
      onSaved({ hasApiKey: false, provider: null });
      onClose();
    } catch (err) {
      notify(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <div className="overlay" onClick={onClose} aria-hidden="true" />
      <div ref={ref} className="modal" role="dialog" aria-modal="true" aria-labelledby="key-title">
        <form onSubmit={save}>
          <div className="drawer-head">
            <div className="stack" style={{ gap: 6, flex: 1 }}>
              <span className="eyebrow" style={{ fontSize: 12 }}>
                <Icon name="key" size={14} /> Traga a sua própria chave (BYOK)
              </span>
              <h2 id="key-title" style={{ fontSize: 19 }}>
                Conectar uma IA
              </h2>
              <p className="muted small">
                A IA é opcional: sem ela, a detecção, a linha do tempo e o relatório por regras já funcionam. Com ela, o Analista e o Revisor narram o caso e você pode fazer perguntas.
              </p>
            </div>
            <button type="button" className="btn btn-ghost icon-btn" onClick={onClose} aria-label="Fechar">
              <Icon name="x" />
            </button>
          </div>
          <div className="drawer-body" style={{ gap: 18 }}>
            {!catalog ? (
              <div className="row">
                <Spinner /> <span className="muted">Carregando provedores…</span>
              </div>
            ) : (
              <>
                <fieldset className="field" style={{ border: 0, padding: 0, margin: 0 }}>
                  <legend style={{ fontWeight: 600, fontSize: 13.5, marginBottom: 6 }}>Provedor</legend>
                  <div className="providers" role="radiogroup" aria-label="Provedor de IA">
                    {catalog.map((p) => (
                      <button key={p.id} type="button" role="radio" aria-checked={provider === p.id} className="provider" onClick={() => setProvider(p.id)}>
                        {p.label}
                        <small>{p.free ? 'tem plano gratuito' : p.needsBaseURL ? 'qualquer endpoint compatível' : 'pago'}</small>
                      </button>
                    ))}
                  </div>
                  {spec?.contextNote && <span className="hint">{spec.contextNote}</span>}
                </fieldset>

                {spec && (
                  <div className="field">
                    <label htmlFor="modelo">Modelo</label>
                    {spec.models.length ? (
                      <select id="modelo" className="select" value={model} onChange={(e) => setModel(e.target.value)}>
                        {spec.models.map((m) => (
                          <option key={m} value={m}>
                            {m}
                            {m === spec.defaultModel ? ' (recomendado)' : ''}
                          </option>
                        ))}
                      </select>
                    ) : (
                      <input id="modelo" className="input" value={model} onChange={(e) => setModel(e.target.value)} placeholder="nome do modelo" required />
                    )}
                  </div>
                )}

                {spec?.needsBaseURL && (
                  <div className="field">
                    <label htmlFor="baseurl">Endereço do endpoint</label>
                    <input id="baseurl" className="input" value={baseURL} onChange={(e) => setBaseURL(e.target.value)} placeholder="https://…/v1" required inputMode="url" />
                  </div>
                )}

                {spec && (
                  <div className="field">
                    <label htmlFor="chave">Chave de API</label>
                    <input
                      id="chave"
                      className="input mono"
                      type="password"
                      value={key}
                      onChange={(e) => setKey(e.target.value)}
                      placeholder={spec.keyHint ?? 'sua chave'}
                      autoComplete="off"
                      spellCheck={false}
                      required={!spec.keyOptional}
                    />
                    <span className="hint">
                      {spec.keyUrl && (
                        <>
                          <a href={spec.keyUrl} target="_blank" rel="noopener noreferrer">
                            Onde conseguir a chave <Icon name="external" size={12} />
                          </a>{' '}
                          ·{' '}
                        </>
                      )}
                      Fica só na memória desta análise: nunca é gravada em disco nem devolvida pela API.
                    </span>
                  </div>
                )}

                <div className="notice" style={{ '--c': 'var(--low)', '--cs': 'var(--low-soft)' }}>
                  <Icon name="lock" />
                  <span className="small">
                    O que vai para o provedor é o <b>contexto reduzido</b> do caso (nos cenários de demonstração, cerca de 150 linhas citáveis e os números agregados, uns 12 mil tokens), não os seus arquivos inteiros. Tudo o que vem do log é marcado como dado não confiável.
                  </span>
                </div>

                <div className="row" style={{ justifyContent: 'space-between' }}>
                  {hasKey ? (
                    <button type="button" className="btn btn-ghost" onClick={disconnect} disabled={busy}>
                      Desconectar
                    </button>
                  ) : (
                    <span />
                  )}
                  <button type="submit" className="btn btn-primary" disabled={busy || !spec}>
                    {busy ? <Spinner label="Conectando" /> : <Icon name="check" />} Conectar
                  </button>
                </div>
              </>
            )}
          </div>
        </form>
      </div>
    </>
  );
}
