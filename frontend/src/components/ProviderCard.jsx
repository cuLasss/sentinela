import { useEffect, useState } from 'react';
import { getProviders, setApiKey } from '../lib/api.js';
import { lerChaveIA, gravarChaveIA, esquecerChaveIA } from '../lib/prefs.js';

export default function ProviderCard({ sessionId, active, onActivate, onDeactivate, onSubmitKey }) {
  const [list, setList] = useState([]);
  const [sel, setSel] = useState('anthropic');
  const [model, setModel] = useState('');
  const [baseURL, setBaseURL] = useState('');
  const [key, setKey] = useState('');
  const [error, setError] = useState(null);
  // guardar a chave e OPT-IN (ver lib/prefs.js). Fica marcado se ja havia uma
  // guardada — quem escolheu lembrar nao quer redecidir a cada visita.
  const [lembrar, setLembrar] = useState(() => Boolean(lerChaveIA()));
  const [restaurando, setRestaurando] = useState(false);

  useEffect(() => {
    getProviders()
      .then((r) => {
        setList(r.providers);
        const guardada = lerChaveIA();
        const inicial = guardada?.provider && r.providers.some((p) => p.id === guardada.provider) ? guardada.provider : r.default;
        setSel(inicial);
        setModel(guardada?.model || r.providers.find((p) => p.id === inicial)?.defaultModel || '');
        if (guardada?.baseURL) setBaseURL(guardada.baseURL);
        if (guardada?.apiKey) setKey(guardada.apiKey);
      })
      .catch((e) => setError(e.message));
  }, []);

  /**
   * Reativa sozinho a chave guardada. A chave vive no navegador; o BACKEND
   * continua sem persistir nada — cada sessao/analise nova precisa receber a
   * chave de novo, e e isso que este efeito faz sem incomodar o operador.
   */
  useEffect(() => {
    const guardada = lerChaveIA();
    if (active || restaurando || !guardada?.apiKey || !list.length || !sessionId) return;
    setRestaurando(true);
    const enviar = onSubmitKey ?? ((cfg) => setApiKey(sessionId, cfg));
    enviar({ apiKey: guardada.apiKey, provider: guardada.provider, model: guardada.model, baseURL: guardada.baseURL || undefined })
      .then((res) => onActivate(res.provider, list.find((p) => p.id === guardada.provider)))
      .catch((e) => setError(`chave guardada recusada: ${e.message}`))
      .finally(() => setRestaurando(false));
  }, [list.length, sessionId, active]);

  const spec = list.find((p) => p.id === sel);

  function pick(id) {
    setSel(id);
    setModel(list.find((x) => x.id === id)?.defaultModel ?? '');
    setBaseURL('');
    setError(null);
  }

  async function submit(e) {
    e.preventDefault();
    try {
      const res = await (onSubmitKey ?? ((cfg) => setApiKey(sessionId, cfg)))({
        apiKey: key,
        provider: sel,
        model: model.trim() || undefined,
        baseURL: baseURL.trim() || undefined,
      });
      if (lembrar) gravarChaveIA({ apiKey: key, provider: sel, model: model.trim() || spec?.defaultModel, baseURL: baseURL.trim() || undefined });
      else esquecerChaveIA();
      setKey('');
      onActivate(res.provider, spec);
    } catch (err) {
      setError(err.message);
    }
  }

  if (active) {
    return (
      <div className="card">
        <header>
          <span className="live"><i className="dot on" />modelo ativo</span>
          <button className="btn-sm" onClick={onDeactivate}>trocar</button>
        </header>
        <div className="body">
          <dl className="ident" style={{ margin: 0 }}>
            <div className="ident-row"><dt>provedor</dt><dd>{active.label}</dd></div>
            <div className="ident-row"><dt>modelo</dt><dd>{active.model}</dd></div>
            <div className="ident-row"><dt>cache</dt><dd>{active.supportsCaching ? 'ativo' : 'indisponível'}</dd></div>
          </dl>
          {!active.supportsCaching && (
            <p className="fine">Sem cache, cada pergunta reenvia o contexto inteiro.</p>
          )}
          {lerChaveIA() && (
            <div className="row between" style={{ marginTop: 8 }}>
              <span className="fine">chave guardada neste navegador</span>
              <button className="btn-sm btn-danger" onClick={() => { esquecerChaveIA(); setLembrar(false); setKey(''); }}>
                esquecer
              </button>
            </div>
          )}
        </div>
      </div>
    );
  }

  return (
    <form className="card" onSubmit={submit}>
      <header><span className="lbl">modelo de ia · byok</span></header>
      <div className="body">
        {error && <div className="note err" style={{ marginBottom: 10 }}>{error}</div>}

        <div className="field">
          <span className="lbl">provedor</span>
          <div className="chips">
            {list.map((p) => (
              <button type="button" key={p.id} className={`chip ${sel === p.id ? 'on' : ''}`} onClick={() => pick(p.id)}>
                {p.label}{p.free === true ? ' · grátis' : ''}
              </button>
            ))}
          </div>
          {spec && <p className="fine">{spec.contextNote}</p>}
        </div>

        {spec?.needsBaseURL && (
          <div className="field">
            <span className="lbl">base url</span>
            <input value={baseURL} onChange={(e) => setBaseURL(e.target.value)} placeholder="https://endpoint/v1" spellCheck={false} />
          </div>
        )}

        <div className="field">
          <span className="lbl">modelo</span>
          {spec?.models?.length ? (
            <select value={model} onChange={(e) => setModel(e.target.value)}>
              {spec.models.map((m) => <option key={m} value={m}>{m}</option>)}
            </select>
          ) : (
            <input value={model} onChange={(e) => setModel(e.target.value)} placeholder="nome do modelo" spellCheck={false} />
          )}
        </div>

        <div className="field">
          <span className="lbl">
            chave{spec?.keyUrl && <> · <a href={spec.keyUrl} target="_blank" rel="noreferrer">obter</a></>}
          </span>
          <input type="password" value={key} onChange={(e) => setKey(e.target.value)} placeholder={spec?.keyHint ?? ''} />
        </div>

        <label className="chk fine" style={{ margin: '2px 0 10px' }} title="fica no localStorage deste navegador; a app é servida atrás de autenticação">
          <input type="checkbox" checked={lembrar} onChange={(e) => setLembrar(e.target.checked)} />
          lembrar a chave neste navegador
        </label>

        <button className="btn-primary" style={{ width: '100%' }} disabled={!key.trim() || !model.trim()}>
          {restaurando ? 'reativando…' : 'Ativar'}
        </button>
      </div>
    </form>
  );
}
