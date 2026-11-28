import Brand from './Brand.jsx';

const uptime = (s) => {
  if (!s) return '—';
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  return d ? `${d}d ${h}h` : `${h}h`;
};

/**
 * Barra lateral: identidade do servidor conectado + navegação.
 *
 * O servidor fica no topo e sempre visível porque é o contexto de tudo que as
 * abas mostram — trocar de aba não pode dar dúvida sobre qual máquina está sendo
 * analisada.
 */
export default function Rail({ session, live, abas, aba, onAba, onDisconnect }) {
  const fp = session.fingerprint ?? {};

  return (
    <aside className="rail">
      <Brand tagline="coletor v0.2" />

      <div className="host">
        <div className="host-top">
          <span className="live" title={live ? 'métricas ao vivo' : 'stream parado'}>
            <i className={`dot ${live ? 'on' : 'off'}`} />
            {fp.hostname ?? session.host}
          </span>
          <button className="btn-sm btn-danger" onClick={onDisconnect} title="encerrar sessão">
            sair
          </button>
        </div>
        <div className="host-sub" title={`${session.username}@${fp.host}:${session.port}`}>
          {session.username}@{fp.host}
        </div>
        <div className="host-meta">
          {fp.os?.replace(/ GNU\/Linux/, '')} · {fp.cpu_count} vCPU · {uptime(fp.uptime_s)}
        </div>
      </div>

      <nav className="nav">
        {abas.map((a) => (
          <button key={a.id} className={aba === a.id ? 'on' : ''} disabled={a.off} onClick={() => onAba(a.id)}>
            {a.rotulo}
            {a.n != null && <span className="num">{a.n}</span>}
          </button>
        ))}
      </nav>

    </aside>
  );
}
