import { useEffect, useState } from 'react';
import * as api from '../lib/api.js';
import { n, when, VERDICT } from '../lib/format.js';
import { Icon, Sev, Spinner } from './ui.jsx';

/**
 * O resultado de uma rodada do laboratorio, aberto por link. O conteudo veio
 * DENTRO do link; o servidor so confere a assinatura e devolve o que ela cobre.
 * Tudo aqui e texto (o React escapa): nada do link vira HTML ou script.
 */
const secs = (ms) => (ms >= 10_000 ? `${Math.round(ms / 1000)} s` : `${(ms / 1000).toFixed(1).replace('.', ',')} s`);
const noHost = (t) => String(t ?? '').replace(/\s·\s[\w.-]+$/, '');

export default function SharedResult({ token, onLive, onHome }) {
  const [r, setR] = useState(null);
  const [err, setErr] = useState(null);

  useEffect(() => {
    let stop = false;
    setR(null);
    setErr(null);
    api
      .openResult(token)
      .then((x) => !stop && setR(x))
      .catch((e) => !stop && setErr(e));
    return () => {
      stop = true;
    };
  }, [token]);

  useEffect(() => {
    if (r) document.title = `Resultado: ${noHost(r.caso?.titulo ?? r.cenario?.titulo)} — Sentinela`;
    return () => {
      document.title = 'Sentinela — descubra se o seu servidor foi invadido';
    };
  }, [r]);

  if (err) {
    return (
      <div className="container page shared">
        <section className="card card-pad shared-bad" aria-labelledby="sh-bad">
          <Icon name="alert" size={28} />
          <h1 id="sh-bad">Este link não abre</h1>
          <p>{err.message}</p>
          <p className="muted small">Links de resultado do Sentinela são assinados pelo servidor. Se uma letra do link muda, a assinatura deixa de conferir e nada é mostrado: é assim que ninguém consegue inventar um resultado com o nosso nome.</p>
          <div className="row">
            <button type="button" className="btn btn-primary" onClick={onLive}>
              <span className="live-dot" aria-hidden="true" /> Rodar o laboratório você mesmo
            </button>
            <button type="button" className="btn btn-ghost" onClick={onHome}>
              Conhecer o Sentinela
            </button>
          </div>
        </section>
      </div>
    );
  }

  if (!r) {
    return (
      <div className="container page shared">
        <div className="card card-pad row">
          <Spinner label="Conferindo" /> <span className="muted">Conferindo a assinatura do resultado…</span>
        </div>
      </div>
    );
  }

  const verdict = VERDICT[r.veredito?.tipo];
  const caught = r.caso?.titulo ? noHost(r.caso.titulo) : verdict?.label ?? 'Resultado';
  return (
    <div className="container page shared">
      <section className="shared-hero" aria-labelledby="sh-title">
        <p className="ld-kicker-plain">
          resultado compartilhado · laboratório ao vivo · {new Date(r.em).toLocaleString('pt-BR', { dateStyle: 'short', timeStyle: 'short' })}
        </p>
        <h1 id="sh-title">
          O Sentinela pegou: <em>{caught}</em>
        </h1>
        <p className="lead">
          {n(r.linhas)} linhas de log em {secs(r.duracao_ms)}. {n(r.alertas)} alertas da Guarda viraram {n(r.casos)} caso{r.casos === 1 ? '' : 's'} e {n(r.avisos_total)} aviso{r.avisos_total === 1 ? '' : 's'} no celular
          {r.primeiro_aviso_ms !== null && r.primeiro_aviso_ms !== undefined ? `; o primeiro saiu ${n(r.primeiro_aviso_ms)} ms depois de a linha chegar.` : '.'}
        </p>
        <p className="shared-seal">
          <Icon name="lock" size={16} />
          <span>
            <b>Assinado por este servidor.</b> O resultado está dentro do próprio link (HMAC-SHA256): nada dele fica guardado aqui, e um link alterado não abre.
          </span>
        </p>
      </section>

      <div className="stats shared-stats">
        <div className="stat">
          <span>linhas lidas</span>
          <b>{n(r.linhas)}</b>
        </div>
        <div className="stat">
          <span>eventos de segurança</span>
          <b>{n(r.eventos_seguranca)}</b>
        </div>
        <div className="stat">
          <span>alertas da Guarda</span>
          <b>{n(r.alertas)}</b>
        </div>
        <div className="stat hot">
          <span>avisos no celular</span>
          <b>{n(r.avisos_total)}</b>
        </div>
      </div>

      {r.caso && (
        <section className="card card-pad shared-case" aria-labelledby="sh-case">
          <div className="row" style={{ justifyContent: 'space-between' }}>
            <h2 id="sh-case" className="card-title">
              O caso
            </h2>
            <Sev value={r.caso.severidade} />
          </div>
          <p>{r.veredito?.porque}</p>
          <ol className="shared-stages" aria-label="Fases do ataque observadas">
            {r.caso.fases.map((f) => (
              <li key={f}>{f}</li>
            ))}
          </ol>
          <p className="muted small">
            IPs: {r.caso.ips.join(', ') || '—'} · contas: {r.caso.contas.join(', ') || '—'} (cenário sintético: IPs de faixas reservadas para documentação)
          </p>
        </section>
      )}

      <section aria-labelledby="sh-avisos">
        <h2 id="sh-avisos" className="section-title" style={{ marginBottom: 12 }}>
          Os avisos, na ordem em que chegaram
        </h2>
        <ol className="shared-notices">
          {r.avisos.map((a, i) => (
            <li key={`${a.hora_log}-${i}`} className={`shared-notice sev-${a.severidade}`}>
              <time>{when(a.hora_log).slice(0, 11)}</time>
              <div>
                <b>{a.titulo}</b>
                <p>{a.texto}</p>
                <span className="muted small">
                  {a.latencia_ms !== null && a.latencia_ms !== undefined ? `↳ ${n(a.latencia_ms)} ms depois da linha chegar · ` : ''}
                  evidência:{' '}
                  {a.prova.map((p) => (
                    <code key={p.id} className="tag" title={`${p.id} no cenário sintético`}>
                      {p.ref}
                    </code>
                  ))}
                </span>
              </div>
            </li>
          ))}
        </ol>
        {r.avisos_total > r.avisos.length && <p className="muted small">E mais {n(r.avisos_total - r.avisos.length)} aviso(s) na rodada.</p>}
      </section>

      <section className="card card-pad shared-cta">
        <div>
          <h2 className="card-title">Quer ver acontecendo?</h2>
          <p className="muted">O laboratório roda o mesmo cenário ao vivo, no seu navegador, em cerca de um minuto. Dá para receber os avisos no seu celular.</p>
        </div>
        <div className="row">
          <button type="button" className="btn btn-primary" onClick={onLive}>
            <span className="live-dot" aria-hidden="true" /> Rodar o laboratório
          </button>
          <button type="button" className="btn" onClick={onHome}>
            Conhecer o Sentinela
          </button>
        </div>
      </section>
    </div>
  );
}
