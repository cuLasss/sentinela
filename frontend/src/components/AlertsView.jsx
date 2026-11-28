import { useMemo, useState } from 'react';
import { n, when, hms, SEV_RANK, SEVERITY, entityLabel } from '../lib/format.js';
import { Empty, EvList, Icon, Mitre, Sev } from './ui.jsx';

function AlertItem({ al, onEvidence }) {
  const [open, setOpen] = useState(false);
  return (
    <li>
      <button type="button" className="disclosure" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
        <span className="stack" style={{ gap: 6 }}>
          <span className="item-row">
            <Sev value={al.severity} />
            <span className="item-title">{al.title}</span>
            {al.case_id && <span className="tag">{al.case_id}</span>}
          </span>
          <span className="small muted">
            {when(al.first_ts)}
            {al.last_ts !== al.first_ts ? ` → ${hms(al.last_ts)}` : ''} UTC · {entityLabel(al.group) || '—'}
            {al.count > 1 ? ` · ${n(al.count)} eventos` : ''}
          </span>
        </span>
        <Icon name="chevron" className="chev" />
      </button>
      {open && (
        <div className="item" style={{ paddingTop: 0 }}>
          <p>{al.reason}</p>
          <div className="row" style={{ gap: 6 }}>
            {al.mitre.map((m) => (
              <Mitre key={m} id={m} />
            ))}
            <span className="tag">regra {al.rule_id}</span>
          </div>
          <div className="row" style={{ gap: 6 }}>
            <span className="small muted">Linhas que dispararam a regra:</span>
            <EvList ids={al.evidence} onOpen={onEvidence} max={8} />
          </div>
          {al.response?.length > 0 && (
            <div className="small">
              <b>O que fazer:</b>
              <ul style={{ margin: '4px 0 0', paddingLeft: 18 }}>
                {al.response.map((r) => (
                  <li key={r}>{r}</li>
                ))}
              </ul>
            </div>
          )}
          {al.falsepositives?.length > 0 && (
            <p className="small muted">
              <b>Pode ser alarme falso se:</b> {al.falsepositives.join(' · ')}
            </p>
          )}
        </div>
      )}
    </li>
  );
}

export default function AlertsView({ overview: ov, onEvidence }) {
  const [sev, setSev] = useState('todas');
  const [limit, setLimit] = useState(40);
  const bySev = useMemo(() => {
    const c = { critica: 0, alta: 0, media: 0, baixa: 0, info: 0 };
    for (const al of ov.alerts) c[al.severity] = (c[al.severity] ?? 0) + 1;
    return c;
  }, [ov]);
  const sorted = useMemo(() => [...ov.alerts].sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity] || a.first_ts.localeCompare(b.first_ts)), [ov]);
  const filtered = sev === 'todas' ? sorted : sorted.filter((al) => al.severity === sev);
  const inCase = filtered.filter((al) => al.case_id);
  const queue = filtered.filter((al) => !al.case_id);
  const rules = (ov.alerts_by_rule ?? []).filter((r) => r.alerts > r.in_cases && (sev === 'todas' || r.severity === sev));

  if (!ov.alerts.length) {
    return (
      <div className="card">
        <Empty title="Nenhum alerta">Nenhuma regra da Guarda disparou neste lote.</Empty>
      </div>
    );
  }

  return (
    <div className="stack">
      <div className="filters" role="group" aria-label="Filtrar por severidade">
        <button type="button" className="filter" aria-pressed={sev === 'todas'} onClick={() => setSev('todas')}>
          Todas <span className="count">{n(ov.alerts.length)}</span>
        </button>
        {Object.entries(bySev)
          .filter(([, v]) => v)
          .map(([k, v]) => (
            <button key={k} type="button" className="filter" aria-pressed={sev === k} onClick={() => setSev(k)}>
              <span className={`chip sev-${k}`} style={{ height: 18, padding: '0 6px' }}>
                <span className="dot" />
              </span>
              {SEVERITY[k]} <span className="count">{n(v)}</span>
            </button>
          ))}
      </div>

      {inCase.length > 0 && (
        <section className="card" aria-labelledby="al-caso">
          <div className="card-head">
            <h3 id="al-caso" className="card-title">
              No caso
            </h3>
            <span className="muted small">{inCase.length} alertas ligados pela mesma história</span>
          </div>
          <ul className="list">
            {inCase.map((al) => (
              <AlertItem key={al.id} al={al} onEvidence={onEvidence} />
            ))}
          </ul>
        </section>
      )}

      {rules.length > 0 && (
        <section className="card" aria-labelledby="al-fila">
          <div className="card-head">
            <h3 id="al-fila" className="card-title">
              Fila de triagem, por regra
            </h3>
            <span className="muted small">sem acesso obtido — o barulho de um servidor exposto</span>
          </div>
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th scope="col">Regra</th>
                  <th scope="col">Severidade</th>
                  <th scope="col" className="r">
                    Alertas
                  </th>
                  <th scope="col" className="r">
                    Origens
                  </th>
                  <th scope="col" className="r">
                    Eventos
                  </th>
                </tr>
              </thead>
              <tbody>
                {rules.map((r) => (
                  <tr key={r.rule_id}>
                    <td>
                      <div style={{ fontWeight: 600 }}>{r.title}</div>
                      <div className="muted small mono">
                        {r.rule_id}
                        {r.category === 'operacional' ? ' · operacional' : ''}
                      </div>
                    </td>
                    <td>
                      <Sev value={r.severity} />
                    </td>
                    <td className="r">{n(r.alerts - r.in_cases)}</td>
                    <td className="r">{n(r.entities)}</td>
                    <td className="r">{n(r.events)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {queue.length > 0 && (
        <section className="card" aria-labelledby="al-todos">
          <div className="card-head">
            <h3 id="al-todos" className="card-title">
              Alertas fora de caso
            </h3>
            <span className="muted small">
              {n(Math.min(limit, queue.length))} de {n(queue.length)}
            </span>
          </div>
          <ul className="list">
            {queue.slice(0, limit).map((al) => (
              <AlertItem key={al.id} al={al} onEvidence={onEvidence} />
            ))}
          </ul>
          {queue.length > limit && (
            <div className="card-pad" style={{ paddingTop: 0 }}>
              <button type="button" className="btn btn-sm" onClick={() => setLimit((l) => l + 60)}>
                Mostrar mais
              </button>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
