import { useEffect, useState } from 'react';
import * as api from '../lib/api.js';
import { n, SEV_RANK, STAGE_LABEL } from '../lib/format.js';
import { Empty, Icon, Mitre, Sev, Spinner } from './ui.jsx';

const KIND = { evento: 'evento único', event_count: 'contagem na janela', value_count: 'valores distintos', temporal_ordered: 'sequência ordenada' };

function Rule({ r, hits }) {
  const [open, setOpen] = useState(false);
  return (
    <li>
      <button type="button" className="disclosure" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
        <span className="stack" style={{ gap: 6 }}>
          <span className="item-row">
            <Sev value={r.severity} />
            <span className="item-title">{r.title}</span>
            {hits ? <span className="chip chip-brand">{n(hits)} alerta(s) aqui</span> : null}
          </span>
          <span className="small muted">
            {r.stage ? `${STAGE_LABEL[r.stage]} · ` : ''}
            {KIND[r.correlation] ?? r.correlation} · {r.file}
          </span>
        </span>
        <Icon name="chevron" className="chev" />
      </button>
      {open && (
        <div>
          <div className="item" style={{ paddingTop: 0 }}>
            <p className="small">{r.description}</p>
            <div className="row" style={{ gap: 6 }}>
              {r.mitre.map((m) => (
                <Mitre key={m} id={m} />
              ))}
            </div>
          </div>
          <pre className="yaml" tabIndex={0} aria-label={`Arquivo ${r.file}`}>
            {r.yaml}
          </pre>
        </div>
      )}
    </li>
  );
}

export default function RulesView({ alertsByRule }) {
  const [rules, setRules] = useState(null);
  const [err, setErr] = useState(null);
  useEffect(() => {
    api.listRules().then(setRules).catch((e) => setErr(e.message));
  }, []);
  const hits = Object.fromEntries((alertsByRule ?? []).map((r) => [r.rule_id, r.alerts]));

  if (err) return <div className="card"><Empty icon="info" title="Não foi possível carregar as regras">{err}</Empty></div>;
  if (!rules)
    return (
      <div className="card card-pad row">
        <Spinner /> <span className="muted">Carregando regras…</span>
      </div>
    );

  const sorted = [...rules].sort((a, b) => (hits[b.id] ? 1 : 0) - (hits[a.id] ? 1 : 0) || SEV_RANK[b.severity] - SEV_RANK[a.severity]);
  return (
    <div className="stack">
      <div className="notice" style={{ '--c': 'var(--brand)', '--cs': 'var(--brand-soft)' }}>
        <Icon name="book" />
        <span>
          <b>A Guarda é aberta.</b> Cada detecção é uma regra em YAML, no estilo Sigma, que você pode ler, mudar ou ampliar. "Incidente confirmado" só sai de um caso aberto por elas, com prova. {rules.length} regras ativas.
        </span>
      </div>
      <section className="card" aria-label="Regras da Guarda">
        <ul className="list">
          {sorted.map((r) => (
            <Rule key={r.id} r={r} hits={hits[r.id]} />
          ))}
        </ul>
      </section>
    </div>
  );
}
