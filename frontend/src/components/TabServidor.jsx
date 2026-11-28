import Sparkline from './Sparkline.jsx';

const gb = (kb) => (kb >= 1048576 ? `${(kb / 1048576).toFixed(1)} GB` : `${Math.round(kb / 1024)} MB`);
const nome = (p) => (p ? p.slice(p.lastIndexOf('/') + 1) : '');

function Medidor({ rotulo, pct, detalhe, serie, limite = 85 }) {
  const v = Math.max(0, Math.min(100, pct ?? 0));
  const nivel = pct == null ? '' : v >= 92 ? 'err' : v >= limite ? 'warn' : '';
  return (
    <div className={`med ${nivel}`}>
      <div className="med-top">
        <span className="lbl">{rotulo}</span>
        <b className="num">{pct == null ? '—' : `${v.toFixed(1)}%`}</b>
      </div>
      <div className="med-bar">
        <i style={{ width: `${v}%` }} />
      </div>
      <div className="med-sub">
        {detalhe}
        {/* limite impresso junto do valor colorido: cor sem referência é decoração */}
        {nivel && <span className="lim"> · alerta em {limite}%</span>}
      </div>
      {serie?.length > 2 && <Sparkline data={serie} />}
    </div>
  );
}

export default function TabServidor({ session, metrics, history }) {
  const fp = session.fingerprint ?? {};
  const m = metrics;
  const caps = Object.entries(fp.capabilities ?? {}).filter(([, v]) => v).map(([k]) => k);
  const procs = [...(m?.top_processes ?? [])].sort((a, b) => b.mem_pct - a.mem_pct).slice(0, 6);

  return (
    <div className="tab">
      <div className="grid-med">
        <Medidor
          rotulo="memória"
          pct={m?.mem_used_pct}
          detalhe={m ? `${gb(m.mem_available_kb)} livre de ${gb(m.mem_total_kb)}` : '—'}
          serie={history?.mem}
        />
        <Medidor
          rotulo="swap"
          pct={m?.swap_total_kb ? (m.swap_used_kb / m.swap_total_kb) * 100 : 0}
          detalhe={m ? `${gb(m.swap_used_kb)} de ${gb(m.swap_total_kb)}` : '—'}
          serie={history?.swap}
          limite={50}
        />
        <Medidor
          rotulo="cpu"
          pct={m?.cpu_used_pct}
          detalhe={m ? `load ${m.load.join(' ')}` : '—'}
          serie={history?.cpu}
        />
        {m?.disks?.map((d) => (
          <Medidor
            key={d.mount}
            rotulo={`disco ${d.mount}`}
            pct={d.used_pct}
            detalhe={d.inodes_used_pct != null ? `inodes ${d.inodes_used_pct}%` : '—'}
            serie={history?.disk?.[d.mount]}
          />
        ))}
      </div>

      <div className="grid-2">
        <section className="bloco">
          <h3>máquina</h3>
          <dl className="ident">
            {[
              ['sistema', fp.os],
              ['kernel', fp.kernel],
              ['arquitetura', `${fp.arch} · ${fp.cpu_count} vCPU`],
              ['virtualização', fp.virtualization],
              ['fuso', fp.timezone],
              ['acesso', `${session.username} · ${session.authMethod}`],
            ]
              .filter(([, v]) => v)
              .map(([k, v]) => (
                <div className="ident-row" key={k}>
                  <dt>{k}</dt>
                  <dd title={v}>{v}</dd>
                </div>
              ))}
          </dl>
          <div className="chips" style={{ marginTop: 10 }}>
            {caps.map((c) => (
              <span className="chip on" key={c}>{c}</span>
            ))}
            {!fp.capabilities?.fail2ban && <span className="chip off">sem fail2ban</span>}
            {!fp.capabilities?.firewall && <span className="chip off">sem firewall</span>}
          </div>
        </section>

        <section className="bloco">
          <h3>
            processos <span className="sec-extra">por memória</span>
          </h3>
          <ul className="mini">
            {procs.length ? (
              procs.map((p) => (
                <li key={p.pid} title={p.command}>
                  <span>{p.command}</span>
                  <b>{p.mem_pct}%</b>
                </li>
              ))
            ) : (
              <li className="dim"><span>aguardando métricas</span></li>
            )}
          </ul>
        </section>

        <section className="bloco">
          <h3>
            fontes de log <span className="sec-extra">{session.sources?.length ?? 0}</span>
          </h3>
          <ul className="mini">
            {(session.sources ?? []).map((s) => (
              <li key={s.id} title={s.path ?? s.label}>
                <span>{s.path ? nome(s.path) : 'journald'}</span>
                <b>{s.bytes ? `${(s.bytes / 1024).toFixed(0)}k` : s.units ? `${s.units.length}u` : ''}</b>
              </li>
            ))}
          </ul>
        </section>

        <section className="bloco">
          <h3>
            portas <span className="sec-extra">{fp.listening_ports?.length ?? 0}</span>
          </h3>
          <ul className="mini">
            {(fp.listening_ports ?? []).map((p) => (
              <li key={`${p.proto}${p.port}`}>
                <span>{p.process ?? '—'}</span>
                <b>{p.port}/{p.proto}</b>
              </li>
            ))}
          </ul>
        </section>
      </div>
    </div>
  );
}
