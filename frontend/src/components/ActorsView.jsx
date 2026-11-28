import { useState } from 'react';
import { n, when, hms, ROLE, ROLE_HELP, UA } from '../lib/format.js';
import { EvList, Icon, Role } from './ui.jsx';

const ORDER = ['invasor', 'suspeito', 'atacante', 'legitimo', 'crawler', 'ruido', 'normal'];

function summary(a) {
  const parts = [];
  if (a.ssh.failed || a.ssh.accepted.length) {
    const acc = a.ssh.accepted.length ? `entrou como ${[...new Set(a.ssh.accepted.map((x) => x.user))].join(', ')} (${a.ssh.accepted[0].method})` : 'nenhum login aceito';
    parts.push(a.ssh.failed ? `SSH: ${n(a.ssh.failed)} falhas, ${n(a.ssh.users_tried)} usuários testados, ${acc}` : `SSH: ${acc}`);
  }
  if (a.web.requests) {
    const atk = Object.entries(a.web.attacks).map(([k, v]) => `${k} ${v}`).join(', ');
    const ua = Object.entries(a.web.ua).sort((x, y) => y[1] - x[1])[0]?.[0];
    parts.push(`Web: ${n(a.web.requests)} requisições${a.web.scans ? `, ${n(a.web.scans)} caminhos sensíveis` : ''}${atk ? `, ataques: ${atk}` : ''}${ua ? ` · ${UA[ua] ?? ua}` : ''}`);
  }
  if (a.injection) parts.push(`${a.injection} tentativa(s) de prompt injection`);
  return parts;
}

function ActorItem({ a, onEvidence }) {
  const [open, setOpen] = useState(false);
  return (
    <li>
      <button type="button" className="disclosure" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
        <span className="stack" style={{ gap: 6 }}>
          <span className="item-row">
            <span className="mono" style={{ fontWeight: 700 }}>
              {a.ip}
            </span>
            <Role value={a.role} />
            <span className="tag">{a.private ? 'rede interna' : 'internet'}</span>
          </span>
          {summary(a).map((s) => (
            <span key={s} className="small muted">
              {s}
            </span>
          ))}
        </span>
        <Icon name="chevron" className="chev" />
      </button>
      {open && (
        <div className="item" style={{ paddingTop: 0 }}>
          <p className="small">
            <b>Por que {ROLE[a.role]?.toLowerCase()}:</b> {ROLE_HELP[a.role]}.
            {a.role_by_rule && ` Pela regra de IP sozinha seria "${ROLE[a.role_by_rule]?.toLowerCase()}" — mas este IP faz parte de um caso da Guarda.`}
          </p>
          <p className="small muted">
            Atividade de {when(a.first_ts)} a {hms(a.last_ts)} UTC · {n(a.events)} eventos
          </p>
          {a.ssh.users_sample.length > 0 && (
            <div className="row" style={{ gap: 6 }}>
              <span className="small muted">Usuários:</span>
              {a.ssh.users_sample.slice(0, 14).map((u) => (
                <span key={u} className="tag">
                  {u}
                </span>
              ))}
            </div>
          )}
          {a.web.paths?.length > 0 && (
            <div className="row" style={{ gap: 6 }}>
              <span className="small muted">Caminhos:</span>
              {[...new Set(a.web.paths)].slice(0, 8).map((p) => (
                <span key={p} className="tag">
                  {p}
                </span>
              ))}
            </div>
          )}
          <div className="row" style={{ gap: 6 }}>
            <span className="small muted">Evidências:</span>
            <EvList ids={[...a.evidence, ...a.ssh.accepted.map((x) => x.event_id)]} onOpen={onEvidence} max={8} />
          </div>
        </div>
      )}
    </li>
  );
}

export default function ActorsView({ overview: ov, onEvidence }) {
  const [role, setRole] = useState('todos');
  const totals = ov.funnel.actors_by_role ?? {};
  const list = ov.actors.filter((a) => role === 'todos' || a.role === role).sort((x, y) => ORDER.indexOf(x.role) - ORDER.indexOf(y.role) || y.score - x.score);

  return (
    <div className="stack">
      <p className="muted small">
        Cada IP recebe um papel por regra explícita — não pela IA. São {n(ov.funnel.actors_total)} IPs no lote; abaixo, todos os invasores e os mais relevantes de cada papel.
      </p>
      <div className="filters" role="group" aria-label="Filtrar por papel">
        <button type="button" className="filter" aria-pressed={role === 'todos'} onClick={() => setRole('todos')}>
          Todos <span className="count">{n(ov.funnel.actors_total)}</span>
        </button>
        {ORDER.filter((r) => totals[r]).map((r) => (
          <button key={r} type="button" className="filter" aria-pressed={role === r} onClick={() => setRole(r)} title={ROLE_HELP[r]}>
            <span className={`chip role-${r}`} style={{ height: 18, padding: '0 6px' }}>
              <span className="dot" />
            </span>
            {ROLE[r]} <span className="count">{n(totals[r])}</span>
          </button>
        ))}
      </div>
      <section className="card" aria-label="Atores">
        {list.length ? (
          <ul className="list">
            {list.map((a) => (
              <ActorItem key={a.ip} a={a} onEvidence={onEvidence} />
            ))}
          </ul>
        ) : (
          <p className="card-pad muted">
            {role === 'normal' ? `${n(totals.normal)} IPs com tráfego comum — agregados, sem detalhe individual.` : 'Nenhum ator com este papel na amostra exibida.'}
          </p>
        )}
      </section>
    </div>
  );
}
