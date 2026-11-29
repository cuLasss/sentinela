import { memo, useMemo, useState } from 'react';
import { n, when, hms, dm, span, bytes, stageSeverity, ROLE } from '../lib/format.js';
import { Empty, Ev, EvList, Icon, Mitre, Sev, Stage } from './ui.jsx';
import Containment from './Containment.jsx';

const FAILS = new Set(['auth.ssh.failed', 'auth.ssh.max_attempts', 'auth.ssh.invalid_user']);
const ACCEPTED = new Set(['auth.ssh.accepted', 'auth.ssh.root_accepted']);
const FIELD = { user_agent: 'User-Agent', referer: 'Referer', caminho: 'caminho da URL', usuario_ssh: 'usuário do SSH', mensagem: 'mensagem' };

/** Linha do tempo do caso: evidencias dos alertas + comandos das sessoes do caso. */
export function buildCaseTimeline(ov, c) {
  const logins = ov.logins.filter((s) => c.entities.logins.includes(s.id));
  const ids = [...new Set([...c.evidence, ...logins.flatMap((s) => [s.start_event, ...s.commands, s.end_event])])].filter((id) => ov.events[id]);
  ids.sort((x, y) => ov.events[x].ts.localeCompare(ov.events[y].ts) || x.localeCompare(y));
  const alerts = c.alerts.map((id) => ov.alerts.find((a) => a.id === id)).filter(Boolean);
  // porta de entrada pelo site: o envio (POST) e o script aberto como programa
  const upload = alerts.find((a) => a.rule_id === 'web-upload-executado');
  const webEntry = upload?.evidence.at(-1) ?? alerts.find((a) => a.rule_id === 'web-shell')?.evidence[0] ?? null;
  const notes = { ...(upload ? { [upload.evidence[0]]: 'Arquivo enviado ao site' } : {}), ...(webEntry ? { [webEntry]: 'Arquivo enviado aberto como programa' } : {}) };
  const items = [];
  const groups = new Map();
  for (const id of ids) {
    const e = ov.events[id];
    const kind = FAILS.has(e.type) ? 'falhas' : e.type === 'web.scan' ? 'varredura' : e.via === 'cron' && e.cmd ? 'agendado' : null;
    if (kind) {
      const key = kind === 'agendado' ? `${kind}|${e.user}|${e.cmd}` : `${kind}|${e.src_ip}`;
      const g = groups.get(key);
      if (g) {
        g.ids.push(id);
        if (e.ts > g.to) g.to = e.ts;
        continue;
      }
      // execucoes do cron e pedidos da varredura: o total vem do alerta (a
      // evidencia guarda so amostras)
      const total = kind === 'falhas' ? null : (alerts.find((a) => a.evidence.includes(id))?.count ?? null);
      const ng = { kind, ip: e.src_ip, from: e.ts, to: e.ts, ids: [id], total };
      groups.set(key, ng);
      items.push(ng);
    } else items.push({ kind: 'evento', id, e, note: notes[id] ?? null });
  }
  const ssh = items.findIndex((it) => it.kind === 'evento' && ACCEPTED.has(it.e.type));
  const web = items.findIndex((it) => it.kind === 'evento' && it.id === webEntry);
  const accessIdx = ssh === -1 ? web : web === -1 ? ssh : Math.min(ssh, web);
  items.forEach((it, i) => {
    it.markers = [];
    if (i === 0) it.markers.push('PRIMEIRO SINAL');
    if (i === accessIdx) it.markers.push('ACESSO');
    if (i === items.length - 1 && items.length > 1) it.markers.push('DESFECHO');
  });
  return items;
}

function detailOf(e) {
  if (e.cmd) return e.cmd;
  if (e.http) return `${e.http.method ?? '?'} ${e.http.path} → ${e.http.status}${e.type === 'web.exfil' ? ` · ${bytes(e.http.bytes ?? 0)}` : ''}`;
  return e.message;
}

function titleOf(e, note) {
  const who = e.user ? ` · ${e.user}${e.src_ip ? ` de ${e.src_ip}` : ''}` : e.src_ip ? ` · ${e.src_ip}` : '';
  // no web shell, o que importa e o que o comando faz
  const label = note ?? (e.via === 'webshell' ? `Web shell${e.cmd_label ? `: ${e.cmd_label}` : ': comando no servidor'}` : e.label);
  return `${label}${who}`;
}

function EventItem({ it, onEvidence }) {
  const e = it.e;
  const sev = stageSeverity(e);
  return (
    <li className={`tl-item sev-${sev}${it.markers.length ? ' marker' : ''}`}>
      <div className="tl-time">
        <b>{hms(e.ts)}</b>
        <span>{dm(e.ts)}</span>
      </div>
      <div className="tl-rail" aria-hidden="true">
        <span className="tl-dot" />
      </div>
      <div className="tl-body">
        <div className="tl-title">
          {it.markers.map((m) => (
            <span key={m} className="tl-marker">
              {m}
            </span>
          ))}
          <span>{titleOf(e, it.note)}</span>
        </div>
        <div className="tl-detail">{detailOf(e)}</div>
        {e.injection && (
          <div className="notice sev-alta" style={{ '--c': 'var(--high)', '--cs': 'var(--high-soft)' }}>
            <Icon name="shieldCheck" />
            <span>
              Texto dirigido a uma IA no campo <b>{FIELD[e.injection.field] ?? e.injection.field}</b>: registrado como achado de segurança. A IA, se ligada, recebe o log como dado e é instruída a não seguir o que vem dele; o veredito é das regras e <b>não muda</b>.
            </span>
          </div>
        )}
        <div className="tl-meta">
          <Stage value={e.stage} />
          {e.mitre?.map((m) => (
            <Mitre key={m} id={m} />
          ))}
          <Ev id={it.id} onOpen={onEvidence} />
        </div>
      </div>
    </li>
  );
}

function CronItem({ it, ov, onEvidence }) {
  const e = ov.events[it.ids[0]];
  const total = Math.max(it.total ?? 0, it.ids.length);
  const every = total > 1 ? Math.round((Date.parse(it.to) - Date.parse(it.from)) / (total - 1) / 60_000) : 0;
  const end = ov.window?.to ? Date.parse(ov.window.to) : null;
  const active = end !== null && end - Date.parse(it.to) < 15 * 60_000;
  return (
    <li className={`tl-item sev-${stageSeverity(e)}${it.markers.length ? ' marker' : ''}`}>
      <div className="tl-time">
        <b>{hms(it.from)}</b>
        <span>{it.to !== it.from ? `até ${dm(it.to)} ${hms(it.to)}` : dm(it.from)}</span>
      </div>
      <div className="tl-rail" aria-hidden="true">
        <span className="tl-dot" />
      </div>
      <div className="tl-body">
        <div className="tl-title">
          {it.markers.map((m) => (
            <span key={m} className="tl-marker">
              {m}
            </span>
          ))}
          <span>
            O cron de {e.user} executou o comando {n(total)} {total === 1 ? 'vez' : 'vezes'}
            {every ? `, a cada ~${every} min` : ''}
          </span>
        </div>
        <div className="tl-detail">{e.cmd}</div>
        {active && (
          <div className="notice sev-critica" style={{ '--c': 'var(--crit)', '--cs': 'var(--crit-soft)' }}>
            <Icon name="clock" />
            <span>
              Ainda <b>ativo</b> no fim do lote: a persistência continua rodando no servidor.
            </span>
          </div>
        )}
        <div className="tl-meta">
          <Stage value={e.stage} />
          {e.mitre?.map((m) => (
            <Mitre key={m} id={m} />
          ))}
          <Ev id={it.ids[0]} onOpen={onEvidence} />
          {it.ids.length > 1 && <Ev id={it.ids.at(-1)} onOpen={onEvidence} />}
        </div>
      </div>
    </li>
  );
}

function GroupItem({ it, ov, onEvidence }) {
  const [open, setOpen] = useState(false);
  const actor = ov.actors.find((a) => a.ip === it.ip);
  const fails = it.kind === 'falhas';
  const paths = [...new Set(it.ids.map((id) => ov.events[id]?.http?.path).filter(Boolean))];
  const sev = fails ? 'alta' : 'media';
  return (
    <li className={`tl-item sev-${sev}${it.markers.length ? ' marker' : ''}`}>
      <div className="tl-time">
        <b>{hms(it.from)}</b>
        <span>{it.to !== it.from ? `até ${hms(it.to)}` : dm(it.from)}</span>
      </div>
      <div className="tl-rail" aria-hidden="true">
        <span className="tl-dot" />
      </div>
      <div className="tl-body">
        <div className="tl-title">
          {it.markers.map((m) => (
            <span key={m} className="tl-marker">
              {m}
            </span>
          ))}
          <span>
            {fails
              ? `${n(actor?.ssh.failed ?? it.ids.length)} falhas de senha SSH vindas de ${it.ip}`
              : `Varredura de ${n(Math.max(it.total ?? 0, paths.length))} caminhos sensíveis no site, vinda de ${it.ip}`}
          </span>
        </div>
        {fails && actor && (
          <div className="small muted">
            {n(actor.ssh.users_tried)} usuários testados: {actor.ssh.users_sample.slice(0, 8).join(', ')}
            {actor.ssh.users_tried > 8 ? ', …' : ''}
          </div>
        )}
        {!fails && (
          <div className="row" style={{ gap: 6 }}>
            {paths.slice(0, 8).map((p) => (
              <span key={p} className="tag">
                {p}
              </span>
            ))}
          </div>
        )}
        <div className="tl-meta">
          <Stage value={fails ? 'acesso_inicial' : 'reconhecimento'} />
          <Mitre id={fails ? 'T1110' : 'T1595.003'} />
          <Ev id={it.ids[0]} onOpen={onEvidence} />
          {it.ids.length > 1 && <Ev id={it.ids.at(-1)} onOpen={onEvidence} />}
          <button type="button" className="btn btn-ghost btn-sm" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
            {open ? 'Esconder amostras' : `Ver amostras (${it.ids.length})`}
          </button>
        </div>
        {open && (
          <ul className="list card" style={{ boxShadow: 'none' }}>
            {it.ids.map((id) => (
              <li key={id} className="item" style={{ padding: '8px 12px' }}>
                <div className="row" style={{ justifyContent: 'space-between' }}>
                  <span className="mono small" style={{ overflowWrap: 'anywhere' }}>
                    {ov.events[id].message}
                  </span>
                  <Ev id={id} onOpen={onEvidence} />
                </div>
              </li>
            ))}
          </ul>
        )}
      </div>
    </li>
  );
}

// memo: no laboratorio o caso so redesenha quando a HISTORIA muda, nao a cada tick
export const CaseCard = memo(function CaseCard({ c, ov, onEvidence }) {
  const items = useMemo(() => buildCaseTimeline(ov, c), [ov, c]);
  const alerts = useMemo(() => c.alerts.map((id) => ov.alerts.find((a) => a.id === id)).filter(Boolean), [c, ov.alerts]);
  const [why, setWhy] = useState(false);
  return (
    <article className="card" aria-labelledby={`caso-${c.id}`}>
      <div className="case-head">
        <div className="row" style={{ justifyContent: 'space-between' }}>
          <div className="row">
            <span className="tag">{c.id}</span>
            <h3 id={`caso-${c.id}`}>{c.title}</h3>
          </div>
          <Sev value={c.severity} large />
        </div>
        <p className="muted small">
          {when(c.opened_at)} → {when(c.last_ts)} UTC · {span(c.opened_at, c.last_ts)} · {alerts.length === 1 ? '1 alerta da Guarda' : `${alerts.length} alertas unidos pela Guarda (mesmo IP, sessão de login, conta, servidor externo ou script do site)`}
        </p>
        <div className="entities" aria-label="Entidades envolvidas">
          {c.entities.ips.map((ip) => {
            const a = ov.actors.find((x) => x.ip === ip);
            return (
              <span key={ip} className={`chip role-${a?.role ?? 'normal'}`} title={a ? ROLE[a.role] : undefined}>
                <Icon name="globe" size={13} /> {ip}
              </span>
            );
          })}
          {c.entities.users.map((u) => (
            <span key={u} className="chip">
              <Icon name="user" size={13} /> {u}
            </span>
          ))}
          {c.entities.hosts.map((h) => (
            <span key={h} className="chip">
              <Icon name="server" size={13} /> {h}
            </span>
          ))}
          {(c.entities.iocs ?? []).map((x) => (
            <span key={x} className="chip role-invasor" title="Servidor externo citado nos comandos do invasor (de onde vem a ferramenta)">
              <Icon name="download" size={13} /> {x}
              <span className="sr-only"> (servidor externo usado pelo invasor)</span>
            </span>
          ))}
        </div>
        <div className="row" style={{ gap: 6 }}>
          {c.mitre
            .filter((m) => /^(T|AML)/.test(m))
            .slice(0, 12)
            .map((m) => (
              <Mitre key={m} id={m} />
            ))}
        </div>
        <button type="button" className="btn btn-ghost btn-sm" style={{ justifySelf: 'start' }} aria-expanded={why} onClick={() => setWhy((v) => !v)}>
          <Icon name="chevron" size={16} /> Por que a Guarda abriu este caso
        </button>
        {why && (
          <ul className="list card" style={{ boxShadow: 'none' }}>
            {alerts.map((al) => (
              <li key={al.id} className="item">
                <div className="item-row">
                  <Sev value={al.severity} />
                  <span className="item-title">{al.title}</span>
                </div>
                <span className="small">{al.reason}</span>
                <EvList ids={al.evidence} onOpen={onEvidence} max={4} />
              </li>
            ))}
          </ul>
        )}
        <Containment c={c} alerts={alerts} events={ov.events} ov={ov} />
      </div>
      <hr className="divider" />
      <div className="card-head" style={{ borderBottom: 0, paddingBottom: 4 }}>
        <h4 className="card-title">Linha do tempo do ataque (UTC)</h4>
        <span className="muted small">clique em ev_ para ver a linha original</span>
      </div>
      <ol className="timeline">
        {items.map((it, i) =>
          it.kind === 'evento' ? (
            <EventItem key={it.id} it={it} onEvidence={onEvidence} />
          ) : it.kind === 'agendado' ? (
            <CronItem key={`${it.kind}-${i}`} it={it} ov={ov} onEvidence={onEvidence} />
          ) : (
            <GroupItem key={`${it.kind}-${it.ip}-${i}`} it={it} ov={ov} onEvidence={onEvidence} />
          ),
        )}
      </ol>
    </article>
  );
});

export default function CaseView({ overview: ov, onEvidence, onTab }) {
  const b = ov.bursts?.[0];
  const firstErr = b?.kept?.find((id) => ov.events[id]?.level === 'err') ?? b?.kept?.[0];
  const atk = ov.funnel.actors_by_role?.atacante ?? 0;
  const sus = ov.funnel.actors_by_role?.suspeito ?? 0;
  const queued = ov.alerts.length;
  // sem caso nao quer dizer "tudo certo": o que ficou na triagem aparece aqui
  const emptyWhy = sus
    ? `${n(sus)} IP(s) entraram depois de errar a senha, sem prova de invasão: pode ser o próprio dono da conta. Confirme com quem usa a conta; os alertas estão na fila de triagem.`
    : atk
      ? `${n(atk)} IP(s) atacaram de forma sistemática, mas nenhum obteve acesso — os alertas estão na fila de triagem.`
      : queued
        ? `${n(queued)} alerta${queued === 1 ? '' : 's'} ficou na fila de triagem, sem formar caso (por exemplo, comando de administrador numa sessão por chave). Vale conferir.`
        : 'A Guarda não encontrou ataque com acesso, comando suspeito ou adulteração neste lote.';
  return (
    <div className="stack">
      {ov.cases.length ? (
        ov.cases.map((c) => <CaseCard key={c.id} c={c} ov={ov} onEvidence={onEvidence} />)
      ) : (
        <div className="card">
          <Empty icon={sus || queued ? 'info' : 'shieldCheck'} title="Nenhum caso aberto">
            {emptyWhy}
            <div className="row" style={{ justifyContent: 'center', marginTop: 12 }}>
              <button type="button" className="btn" onClick={() => onTab('alertas')}>
                Ver alertas
              </button>
              <button type="button" className="btn" onClick={() => onTab('atores')}>
                Ver atores
              </button>
            </div>
          </Empty>
        </div>
      )}

      {(b || ov.background?.crawler?.actors > 0) && (
        <section className="card card-pad stack" style={{ gap: 10 }} aria-labelledby="fora-caso">
          <h3 id="fora-caso" className="card-title">
            Fora do caso — o que não é ataque
          </h3>
          {b && (
            <div className="notice" style={{ '--c': 'var(--low)', '--cs': 'var(--low-soft)' }}>
              <Icon name="server" />
              <span>
                <b>Rajada operacional:</b> {n(b.errors)} erros entre {when(b.opened_at)} e {hms(b.closed_at)} UTC, sem IP nem conta em comum com o caso. Hipótese operacional (ex.: deploy) <Ev id={firstErr} onOpen={onEvidence} />
              </span>
            </div>
          )}
          {ov.background?.crawler?.actors > 0 && (
            <p className="small muted">
              {n(ov.background.crawler.actors)} {ov.background.crawler.actors === 1 ? 'robô de busca' : 'robôs de busca'} ({Object.keys(ov.background.crawler.names).join(', ')}) {ov.background.crawler.actors === 1 ? 'fez' : 'fizeram'} {n(ov.background.crawler.requests)} {ov.background.crawler.requests === 1 ? 'requisição' : 'requisições'} sem sinal de ataque, e {n(ov.background.ruido.actors)} {ov.background.ruido.actors === 1 ? 'IP fez' : 'IPs fizeram'} só tentativas soltas — o barulho de fundo de qualquer servidor exposto.
            </p>
          )}
        </section>
      )}
    </div>
  );
}
