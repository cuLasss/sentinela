import { useEffect, useState } from 'react';
import * as api from '../lib/api.js';
import { n, when, hms, VERDICT } from '../lib/format.js';
import { Icon, Spinner } from './ui.jsx';

/**
 * Modo vigia (Sentinela instalado no proprio servidor): o que esta sendo
 * seguido, o que ja foi avisado e um botao para conferir que o celular recebe.
 * So aparece em instalacao privada com o vigia ligado.
 */
export default function VigiaCard({ onOpen, notify }) {
  const [v, setV] = useState(null);
  const [testing, setTesting] = useState(false);

  useEffect(() => {
    let stop = false;
    let t;
    const load = () =>
      api
        .getVigia()
        .then((x) => !stop && setV(x))
        .catch(() => {})
        .finally(() => {
          if (!stop) t = setTimeout(load, 5_000);
        });
    load();
    return () => {
      stop = true;
      clearTimeout(t);
    };
  }, []);

  if (!v?.ativo) return null;

  const test = async () => {
    setTesting(true);
    try {
      const r = await api.testVigia();
      notify(r.map((x) => `${x.canal}: ${x.ok ? 'aviso entregue' : `falhou (${x.erro})`}`).join(' · '));
    } catch (err) {
      notify(err);
    } finally {
      setTesting(false);
    }
  };
  const verdict = v.veredito ? VERDICT[v.veredito.verdict] : null;

  return (
    <section className="card card-pad vigia" aria-labelledby="vigia-t">
      <div className="vigia-head">
        <div>
          <span className="eyebrow">
            <span className="live-dot" aria-hidden="true" /> Modo vigia
          </span>
          <h2 id="vigia-t" className="section-title">
            Vigiando {v.nome}
            {v.ao_vivo ? '' : ' — lendo o histórico…'}
          </h2>
          <p className="muted small">
            desde {when(v.desde)} · {n(v.linhas)} linhas lidas · {n(v.alertas)} alertas · {n(v.casos)} caso(s)
            {verdict ? ` · ${verdict.label}` : ''}
          </p>
        </div>
        <div className="row">
          {/* lendo o historico ainda nao ha foto: o painel abriria vazio */}
          <button type="button" className="btn btn-primary" onClick={() => onOpen(v.analise_id)} disabled={!v.ao_vivo} title={v.ao_vivo ? undefined : 'Disponível assim que o histórico terminar de ser lido'}>
            {v.ao_vivo ? <Icon name="eye" /> : <Spinner label="Lendo o histórico" />} Abrir o painel ao vivo
          </button>
          <button type="button" className="btn" onClick={test} disabled={testing || !v.canais.length} title={v.canais.length ? 'Manda um aviso de teste para os canais configurados' : 'Nenhum canal configurado'}>
            {testing ? <Spinner label="Enviando" /> : <Icon name="send" />} Aviso de teste
          </button>
        </div>
      </div>
      <div className="vigia-grid">
        <div>
          <h3 className="card-title">Fontes seguidas</h3>
          <ul className="vigia-list">
            {v.fontes.map((f) => (
              <li key={f.fonte}>
                <Icon name={f.erro ? 'alert' : 'file'} size={15} />
                <span className="mono">{f.fonte}</span>
                <span className="muted small">{f.erro ?? `${n(f.linhas)} linhas${f.rotacoes ? ` · ${f.rotacoes} rotação(ões)` : ''}`}</span>
              </li>
            ))}
          </ul>
        </div>
        <div>
          <h3 className="card-title">Avisos no celular</h3>
          {v.canais.length ? (
            <p className="small">Canais: {v.canais.join(', ')}</p>
          ) : (
            <p className="small muted">Nenhum canal configurado: os avisos aparecem só aqui. Configure Telegram, ntfy ou um webhook em /etc/sentinela/sentinela.env.</p>
          )}
          {v.avisos.length ? (
            <ul className="vigia-list">
              {v.avisos
                .slice(-4)
                .reverse()
                .map((m) => (
                  <li key={m.id}>
                    <b>{m.title}</b>
                    <span className="muted small">{m.ts_log ? hms(m.ts_log) : ''}</span>
                  </li>
                ))}
            </ul>
          ) : (
            <p className="small muted">Nenhum aviso ainda: nenhuma história mudou desde que o vigia ligou.</p>
          )}
          {v.erros_envio.length > 0 && (
            <p className="small" style={{ color: 'var(--high)' }}>
              Falha no último envio ({v.erros_envio.at(-1).canal}): {v.erros_envio.at(-1).erro}
            </p>
          )}
        </div>
      </div>
    </section>
  );
}
