import { memo, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import qrcode from 'qrcode-generator';
import * as api from '../lib/api.js';
import { n, hms, dm, STAGES, VERDICT } from '../lib/format.js';
import { Icon, Mark, Sev, Spinner, Ev } from './ui.jsx';
import { CaseCard } from './CaseView.jsx';
import EvidenceDrawer from './EvidenceDrawer.jsx';
import '../lab.css';

/**
 * LABORATORIO AO VIVO — o ataque acontecendo na frente de quem olha.
 *
 * Esquerda: o servidor (as linhas chegando). Meio: o que o Sentinela ve (o caso
 * se montando). Direita: o celular do dono, com os avisos que ele receberia.
 * Tudo vem por SSE de um motor de verdade processando o cenario sintetico.
 */

const SCENARIOS = [
  { id: 'invasao-pelo-site', title: 'Invasão pelo site', text: 'Portal de matrículas de uma escola: um “documento” que era um script, comandos pelo navegador, um cron que não para e os documentos dos alunos levados.' },
  { id: 'servidor-web-rapido', title: 'Invasão pelo SSH', text: 'Loja virtual: força bruta no SSH, binário em /tmp, conta root disfarçada, rastro apagado e a porta dos fundos usada de outro IP.' },
];
const SPEED_OPTIONS = [
  { value: 'auto', label: 'Automático' },
  { value: 45, label: '45×' },
  { value: 600, label: '600×' },
  { value: 7200, label: '7.200×' },
];
const MAX_LINES = 160;
const SOURCE = (f) => String(f ?? '').replace(/\.log$/, '');
// por que a simulacao parou antes do fim
const STOPPED = {
  tempo: 'Encerrado pelo limite de 10 minutos da demonstração',
  abandonado: 'Interrompido: a tela ficou mais de 90 s sem conexão com o laboratório',
  erro: 'Interrompido por um erro no servidor do laboratório',
  encerrado: 'Encerrado',
};

function speedText(lab) {
  if (!lab) return '';
  if (lab.state === 'fim') return 'Simulação concluída';
  if (lab.state === 'pausado') return 'Pausado';
  if (lab.speed === null || lab.speed === undefined || lab.speed > 1e8) return 'Pulando para o fim';
  if (lab.slow) return `Câmera lenta · ${n(lab.speed)}× — o Sentinela viu algo e segurou o relógio`;
  const hours = lab.speed / 3600;
  return `${lab.speed_mode === 'auto' ? 'Avanço rápido' : 'Velocidade fixa'} · ${n(lab.speed)}× (${hours >= 1 ? `${n(hours)} h` : `${n(Math.round(lab.speed / 60))} min`} de log por segundo)`;
}

function Terminal({ lines }) {
  const ref = useRef(null);
  const stick = useRef(true);
  useLayoutEffect(() => {
    const el = ref.current;
    if (el && stick.current) el.scrollTop = el.scrollHeight;
  }, [lines]);
  return (
    <ol
      ref={ref}
      className="term"
      role="log"
      aria-live="off"
      aria-label="Linhas de log chegando ao servidor"
      tabIndex={0}
      onScroll={(e) => {
        const el = e.currentTarget;
        stick.current = el.scrollTop + el.clientHeight >= el.scrollHeight - 40;
      }}
    >
      {lines.length === 0 && <li className="k-normal term-empty">aguardando as primeiras linhas…</li>}
      {lines.map((l) => (
        <li key={l.n} className={`k-${l.k}`}>
          <time>{hms(l.t)}</time>
          <span className="term-src">{SOURCE(l.f)}</span>
          <span className="txt" title={l.x}>
            {l.x}
          </span>
        </li>
      ))}
    </ol>
  );
}

function ChainBar({ stages }) {
  const on = new Set(stages);
  return (
    <ol className="chainbar" aria-label={`Fases do ataque observadas: ${on.size} de ${STAGES.length}`}>
      {STAGES.map((s) => (
        <li key={s.id} className={on.has(s.id) ? 'on' : ''}>
          {s.label}
          <span className="sr-only">{on.has(s.id) ? ' (observada)' : ' (não observada)'}</span>
        </li>
      ))}
    </ol>
  );
}

const Notification = memo(function Notification({ msg, fresh, onEvidence }) {
  const [open, setOpen] = useState(false);
  const digest = msg.kind === 'resumo';
  const tone = digest ? 'digest' : msg.kind === 'avancou' ? 'warn' : msg.kind === 'caso' && msg.title.startsWith('👀') ? 'info' : 'crit';
  const more = `notif-${msg.id}-mais`;
  return (
    <li className={`notif tone-${tone}${fresh ? ' fresh' : ''}`}>
      <div className="notif-main">
        <span className="notif-app">
          <Mark size={16} /> SENTINELA <time>{msg.ts_log ? hms(msg.ts_log).slice(0, 5) : 'agora'}</time>
        </span>
        {/* so o titulo e botao: lista dentro de botao nao e lida direito por leitor de tela */}
        <button type="button" className="notif-title" aria-expanded={open} aria-controls={more} onClick={() => setOpen((v) => !v)}>
          {msg.title}
        </button>
        {/* clicar no corpo tambem abre (atalho de mouse; o teclado usa o titulo) */}
        <div id={more} className="notif-more" onClick={() => setOpen((v) => !v)}>
          <span className={`notif-body${open ? ' open' : ''}${digest ? ' digest' : ''}`}>{msg.body}</span>
          {msg.actions?.length > 0 && !digest && (
            <>
              <span className="notif-do">Faça agora:</span>
              <ol className="notif-actions">
                {(open ? msg.actions : msg.actions.slice(0, 2)).map((a) => (
                  <li key={a}>{a}</li>
                ))}
              </ol>
            </>
          )}
        </div>
      </div>
      <span className="notif-foot">
        {digest ? (
          <span>no modo vigia, chega toda segunda às 9h</span>
        ) : (
          <>
            {msg.latency_ms !== null && msg.latency_ms !== undefined ? <span>↳ {n(msg.latency_ms)} ms depois da linha chegar</span> : <span>prova:</span>}
            {(msg.proof?.length ? msg.proof.map((p) => p.id) : msg.evidence).slice(0, 2).map((id) => (
              <Ev key={id} id={id} onOpen={onEvidence} />
            ))}
          </>
        )}
      </span>
    </li>
  );
});

/** O relogio do servidor (minuto) chega como texto: o celular so redesenha quando o minuto muda. */
const Phone = memo(function Phone({ notices, clock, alerts, onEvidence }) {
  const latest = notices.at(-1)?.id;
  return (
    <section className="phone" aria-label="Celular do dono do servidor (simulação)">
      <div className="phone-screen">
        <div className="phone-bar" aria-hidden="true">
          <span>{clock ? hms(clock).slice(0, 5) : '--:--'}</span>
          <span className="phone-notch" />
          <span>●●● 4G</span>
        </div>
        <div className="phone-lock" aria-hidden="true">
          <b>{clock ? hms(clock).slice(0, 5) : '--:--'}</b>
          <span>{clock ? `${dm(clock)} · horário do servidor (UTC)` : 'esperando o servidor'}</span>
        </div>
        {notices.length === 0 && (
          <p className="phone-empty">
            Nenhum aviso ainda.
            <br />
            {alerts ? `${n(alerts)} alerta(s) de ruído até agora — nenhum vira aviso.` : 'O Sentinela avisa quando a história muda, não a cada linha.'}
          </p>
        )}
        {/* a regiao viva existe desde o comeco: o leitor de tela anuncia o PRIMEIRO aviso tambem */}
        <ol className="notifs" aria-live="polite" aria-relevant="additions" aria-label="Avisos recebidos">
          {[...notices].reverse().map((m) => (
            <Notification key={m.id} msg={m} fresh={m.id === latest} onEvidence={onEvidence} />
          ))}
        </ol>
      </div>
    </section>
  );
});

/**
 * Link do resultado: o servidor assina o resumo da rodada e o resultado vai
 * DENTRO do link. Nada fica guardado; link alterado nao abre.
 */
function ShareResult({ labId, notify }) {
  const [link, setLink] = useState(null);
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  const copy = async (url) => {
    try {
      await navigator.clipboard.writeText(url);
      setCopied(true);
      setTimeout(() => setCopied(false), 2500);
    } catch {
      /* sem permissao de area de transferencia: o campo deixa copiar a mao */
    }
  };
  const make = async () => {
    setBusy(true);
    try {
      const token = await api.shareLab(labId);
      const url = `${window.location.origin}${window.location.pathname}#/resultado/${token}`;
      setLink(url);
      // no celular, a folha de compartilhar do sistema (WhatsApp, Telegram...); no computador, copia
      if (navigator.share && window.matchMedia?.('(pointer: coarse)').matches) {
        try {
          await navigator.share({ title: 'Sentinela: o resultado do laboratório ao vivo', url });
          return;
        } catch {
          /* cancelou a folha: o link continua na tela */
        }
      }
      await copy(url);
    } catch (err) {
      notify(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="share-box">
      {link ? (
        <div className="share-link">
          <input className="input" readOnly value={link} aria-label="Link do resultado" onFocus={(e) => e.target.select()} />
          <button type="button" className="btn btn-sm" onClick={() => copy(link)}>
            <Icon name={copied ? 'check' : 'copy'} /> {copied ? 'Copiado' : 'Copiar'}
          </button>
          <a className="btn btn-sm btn-ghost" href={link} target="_blank" rel="noopener noreferrer">
            <Icon name="external" /> Abrir
          </a>
        </div>
      ) : (
        <button type="button" className="btn" onClick={make} disabled={busy}>
          {busy ? <Spinner label="Gerando o link" /> : <Icon name="send" />} Compartilhar o resultado
        </button>
      )}
      <span className="muted small" role="status">
        {copied ? 'Link copiado. ' : ''}O resultado vai dentro do link, assinado pelo servidor: nada fica guardado aqui.
      </span>
    </div>
  );
}

/** QR code em SVG puro (sem HTML injetado): um quadradinho por modulo escuro. */
function QrCode({ text, size = 156 }) {
  const { d, count } = useMemo(() => {
    const qr = qrcode(0, 'M');
    qr.addData(text);
    qr.make();
    const n = qr.getModuleCount();
    let path = '';
    for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (qr.isDark(r, c)) path += `M${c} ${r}h1v1h-1z`;
    return { d: path, count: n };
  }, [text]);
  return (
    <svg viewBox={`-2 -2 ${count + 4} ${count + 4}`} width={size} height={size} role="img" aria-label={`QR code para ${text}`} shapeRendering="crispEdges">
      <rect x="-2" y="-2" width={count + 4} height={count + 4} fill="#fff" />
      <path d={d} fill="#000" />
    </svg>
  );
}

/**
 * O celular DE QUEM ASSISTE: um topico aleatorio do ntfy (app gratuito, abre ate
 * no navegador) passa a receber os avisos deste laboratorio de verdade.
 */
function PhoneLink({ labId, notify }) {
  const [phone, setPhone] = useState(null);
  const [busy, setBusy] = useState(false);
  if (!labId) return null;
  const connect = async () => {
    setBusy(true);
    try {
      setPhone(await api.labPhone(labId));
    } catch (err) {
      notify(err);
    } finally {
      setBusy(false);
    }
  };
  if (!phone) {
    return (
      <button type="button" className="btn btn-sm phone-cta" onClick={connect} disabled={busy}>
        {busy ? <Spinner label="Conectando" /> : <Icon name="send" size={14} />} Receber os avisos no meu celular
      </button>
    );
  }
  return (
    <div className="phone-link card card-pad" role="status">
      <QrCode text={phone.url} />
      <div>
        <b>Aponte a câmera do celular</b>
        <span className="small">
          ou abra{' '}
          <a href={phone.url} target="_blank" rel="noopener noreferrer">
            {phone.url.replace(/^https?:\/\//, '')}
          </a>{' '}
          — no app gratuito ntfy ou no navegador. Os próximos avisos desta simulação chegam lá de verdade.
        </span>
      </div>
    </div>
  );
}

const Diary = memo(function Diary({ notes }) {
  if (!notes.length) return null;
  return (
    <section className="card card-pad diary" aria-labelledby="diario-t">
      <h3 id="diario-t" className="card-title">
        Diário da Guarda <span className="muted small">— o que ela decidiu não avisar</span>
      </h3>
      <ul>
        {[...notes].reverse().slice(0, 6).map((nt) => (
          <li key={nt.id ?? `${nt.rule_id}-${nt.ts}`} className={`note-${nt.tipo}`}>
            <Icon name={nt.tipo === 'operacional' ? 'server' : nt.tipo === 'ligado' ? 'alert' : 'shield'} size={16} />
            <span>
              <b>
                {dm(nt.ts)} {hms(nt.ts).slice(0, 5)} · {nt.titulo}
              </b>
              <span className="small">{nt.texto}</span>
            </span>
          </li>
        ))}
      </ul>
    </section>
  );
});

export default function LabView({ onOpen, notify }) {
  const [scenario, setScenario] = useState(SCENARIOS[0].id);
  const [run, setRun] = useState(0);
  const [lab, setLab] = useState(null);
  const [lines, setLines] = useState([]);
  const [view, setView] = useState(null);
  const [notices, setNotices] = useState([]);
  const [notes, setNotes] = useState([]);
  const [counters, setCounters] = useState(null);
  const [error, setError] = useState(null);
  const [evidence, setEvidence] = useState(null);
  const labId = lab?.id;
  const titleRef = useRef(null);
  const endRef = useRef(null);
  const phoneRef = useRef(null);
  const [peek, setPeek] = useState(null);
  // o encerramento do laboratorio anterior sai antes do pedido do proximo (cota de 2 por visitante)
  const stopping = useRef(Promise.resolve());

  useEffect(() => {
    let es = null;
    let closed = false;
    let started = null; // id do laboratorio desta rodada, quando o servidor responder
    setLab(null);
    setLines([]);
    setView(null);
    setNotices([]);
    setNotes([]);
    setCounters(null);
    setError(null);
    const append = (more) => more?.length && setLines((cur) => [...cur, ...more].slice(-MAX_LINES));
    // sair da tela (ou trocar de cenario) libera a maquina na hora; terminado, o
    // servidor mantem a analise (o relatorio daquele laboratorio continua abrindo)
    const release = () => {
      if (started) stopping.current = api.endLab(started);
    };
    window.addEventListener('pagehide', release);
    // adiado um instante: no modo estrito do React o efeito monta, desmonta e monta
    // de novo — sem isso, cada visita abriria dois laboratorios
    const timer = setTimeout(async () => {
      await stopping.current;
      if (closed) return;
      let l;
      try {
        l = await api.startLab(scenario);
      } catch (err) {
        if (!closed) setError(err.message);
        return;
      }
      started = l.id;
      if (closed) return release();
      setLab(l);
      es = new EventSource(api.labStreamUrl(l.id));
      es.onmessage = (e) => {
        const m = JSON.parse(e.data);
        if (m.lab) setLab(m.lab);
        if (m.contadores) setCounters(m.contadores);
        if (m.type === 'estado') {
          setLines((m.linhas ?? []).slice(-MAX_LINES));
          setView(m.view ?? null);
          setNotices(m.avisos ?? []);
          setNotes(m.notas ?? []);
        } else if (m.type === 'tick') append(m.linhas);
        else if (m.type === 'caso') setView(m.view);
        else if (m.type === 'aviso') setNotices((cur) => [...cur, m.aviso]);
        else if (m.type === 'nota')
          setNotes((cur) => {
            // nota com o mesmo id e a mesma nota que mudou (o ruido que entrou no caso)
            const i = cur.findIndex((x) => x.id && x.id === m.nota.id);
            if (i < 0) return [...cur, m.nota].slice(-40);
            const copy = [...cur];
            copy[i] = m.nota;
            return copy;
          });
        else if (m.type === 'fim') append(m.linhas);
        // terminado (inclusive para quem reconectou depois do fim): sem reconexao automatica
        if (m.lab?.state === 'fim') es.close();
      };
      es.onerror = () => {
        // o navegador reconecta sozinho; fechado de vez = o laboratorio acabou
        if (es.readyState === EventSource.CLOSED && !closed) setError('A conexão com o laboratório caiu. Recarregue para assistir de novo.');
      };
    }, 0);
    return () => {
      closed = true;
      clearTimeout(timer);
      window.removeEventListener('pagehide', release);
      es?.close();
      release();
    };
  }, [scenario, run]);

  // o estado novo chega pelo proprio fluxo (evento "controle"): a resposta do POST
  // poderia ser mais velha que o ultimo tick e fazer a tela voltar no tempo
  const control = useCallback(
    (body) => {
      if (!labId) return;
      api.labControl(labId, body).catch(notify);
    },
    [labId, notify],
  );
  const again = useCallback(() => {
    setRun((r) => r + 1);
    // o botao clicado some com a rodada nova: o foco vai para o titulo, nao para o nada
    requestAnimationFrame(() => titleRef.current?.focus());
  }, []);

  const c = view?.cases?.[0] ?? null;
  const verdict = view ? VERDICT[view.assessment.verdict] : null;
  const ended = lab?.state === 'fim';
  // tela estreita: o celular do dono fica la embaixo. Aviso novo com ele fora da
  // vista vira uma faixa curta com atalho (some sozinha em 6 s)
  useEffect(() => {
    const last = notices.at(-1);
    const el = phoneRef.current;
    if (!last || last.kind === 'resumo' || !el || window.innerWidth > 860) return undefined;
    const r = el.getBoundingClientRect();
    if (r.top < window.innerHeight && r.bottom > 0) return undefined;
    setPeek(last);
    const t = setTimeout(() => setPeek(null), 6_000);
    return () => clearTimeout(t);
  }, [notices]);

  // terminou: o resultado e o proximo passo sobem para a vista (o caso e o
  // celular ficam abaixo, para quem quiser rever)
  useEffect(() => {
    if (!ended || !endRef.current) return;
    const reduce = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    endRef.current.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'center' });
  }, [ended]);
  const caseAlerts = c ? c.alerts.length : 0;
  const noise = counters ? Math.max(0, counters.alertas - caseAlerts) : 0;
  const stopped = ended && lab.reason !== 'concluido' ? STOPPED[lab.reason] ?? 'Interrompido' : null;
  // o celular so precisa do minuto do relogio: menos redesenho a cada tick
  const phoneClock = lab?.clock ? lab.clock.slice(0, 16) : null;
  const nCases = view?.cases?.length ?? 0;
  // o resumo do periodo chega no celular, mas nao e aviso de ataque: fica fora da conta
  const nNotices = notices.filter((m) => m.kind !== 'resumo').length;
  const summary = `${n(counters?.alertas ?? 0)} alertas da Guarda viraram ${nCases} caso${nCases === 1 ? '' : 's'} e ${nNotices} aviso${nNotices === 1 ? '' : 's'} no celular`;

  return (
    <div className="container page lab-page">
      <section className="lab-intro" aria-labelledby="lab-title">
        <div>
          <span className="eyebrow">
            <span className="live-dot" aria-hidden="true" /> Laboratório ao vivo
          </span>
          <h1 id="lab-title" ref={titleRef} tabIndex={-1}>
            Veja o Sentinela pegar uma invasão enquanto ela acontece.
          </h1>
          <p className="lead">
            Os logs sintéticos de dois dias de um servidor chegam no ritmo de um relógio acelerado, e o Sentinela processa cada linha na hora — o mesmo motor que analisa os seus arquivos. Quando ele percebe algo, o relógio entra em câmera lenta sozinho. Nada é pré-calculado.
          </p>
        </div>
        <div className="lab-pick" role="group" aria-label="Cenário">
          {SCENARIOS.map((s) => (
            <button key={s.id} type="button" aria-pressed={scenario === s.id} className={`lab-option${scenario === s.id ? ' on' : ''}`} onClick={() => scenario !== s.id && setScenario(s.id)}>
              <b>{s.title}</b>
              <span className="small">{s.text}</span>
            </button>
          ))}
        </div>
      </section>

      <section className="card lab-controls" aria-label="Controles da simulação">
        <div className="lab-clock">
          <Icon name="clock" size={22} />
          <div>
            <b>{lab?.clock ? `${dm(lab.clock)} ${hms(lab.clock)}` : '—'}</b>
            <span className={`small${lab?.slow ? ' slow' : ''}`}>{lab ? speedText(lab) : 'preparando o servidor…'}</span>
          </div>
        </div>
        <div className="lab-progress" role="progressbar" aria-label="Progresso da simulação" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round((lab?.progress ?? 0) * 100)}>
          <span style={{ width: `${Math.round((lab?.progress ?? 0) * 100)}%` }} />
        </div>
        <div className="lab-buttons">
          {ended ? (
            <button type="button" className="btn" onClick={again}>
              <Icon name="play" /> Rodar de novo
            </button>
          ) : lab?.state === 'pausado' ? (
            <button type="button" className="btn btn-primary" onClick={() => control({ acao: 'tocar' })} disabled={!labId}>
              <Icon name="play" /> Continuar
            </button>
          ) : (
            <button type="button" className="btn" onClick={() => control({ acao: 'pausar' })} disabled={!labId}>
              <span className="pause-ico" aria-hidden="true" /> Pausar
            </button>
          )}
          <div className="seg" role="group" aria-label="Velocidade">
            {SPEED_OPTIONS.map((o) => {
              const on = o.value === 'auto' ? lab?.speed_mode === 'auto' : lab?.speed_mode !== 'auto' && lab?.speed === o.value;
              return (
                <button key={o.value} type="button" aria-pressed={on} className={on ? 'on' : ''} disabled={!labId || ended} onClick={() => control({ acao: 'velocidade', valor: o.value })}>
                  {o.label}
                </button>
              );
            })}
          </div>
          <button type="button" className="btn btn-ghost" onClick={() => control({ acao: 'fim' })} disabled={!labId || ended}>
            Pular para o fim
          </button>
        </div>
      </section>

      {error && (
        <div className="notice sev-alta" role="alert" style={{ '--c': 'var(--high)', '--cs': 'var(--high-soft)' }}>
          <Icon name="alert" />
          <span style={{ flex: 1 }}>{error}</span>
          <button type="button" className="btn btn-sm" onClick={again}>
            Tentar de novo
          </button>
        </div>
      )}

      <div className="stats lab-stats" aria-label="Contadores ao vivo">
        <div className="stat">
          <span>linhas lidas</span>
          <b>{n(counters?.linhas ?? 0)}</b>
        </div>
        <div className="stat">
          <span>eventos de segurança</span>
          <b>{n(counters?.eventos_seguranca ?? 0)}</b>
        </div>
        <div className="stat">
          <span>alertas da Guarda</span>
          <b>{n(counters?.alertas ?? 0)}</b>
        </div>
        <div className={`stat${nNotices ? ' hot' : ''}`}>
          <span>avisos no celular</span>
          <b>
            {n(nNotices)}
            {lab?.first_alert_ms !== null && lab?.first_alert_ms !== undefined && <small> · 1º em {n(lab.first_alert_ms)} ms</small>}
          </b>
        </div>
      </div>

      {ended && (
        <section className="card card-pad lab-end" ref={endRef} aria-labelledby="lab-end-t">
          <div>
            <h2 id="lab-end-t" className="card-title">{stopped ? `${stopped}: ${n(lab.lines)} linhas processadas` : `Pronto: ${n(lab.lines)} linhas em ${Math.round(lab.elapsed_ms / 1000)} s`}</h2>
            <p className="muted">
              {summary} — o resto ficou na triagem, explicado no diário. O laboratório agora é uma análise completa: relatório auditado, evidência clicável e perguntas.
              {lab.skipped ? ' Você pulou para o fim: nessa corrida, mudanças próximas da história chegam no mesmo aviso. Na velocidade automática, cada uma vira um aviso próprio.' : ''}
            </p>
          </div>
          <div className="row">
            <button type="button" className="btn btn-primary" onClick={() => onOpen(lab.id)}>
              <Icon name="file" /> Abrir o caso e gerar o relatório
            </button>
            <button type="button" className="btn" onClick={again}>
              <Icon name="play" /> Rodar de novo
            </button>
          </div>
          {!stopped && <ShareResult key={lab.id} labId={lab.id} notify={notify} />}
        </section>
      )}

      <div className="lab-grid">
        <section className="lab-col" aria-labelledby="servidor-t">
          <div className="lab-col-head">
            <h2 id="servidor-t" className="card-title">
              O servidor
            </h2>
            <span className="muted small legend">
              <i className="k-ataque" /> ação de ataque <i className="k-sinal" /> tentativa / varredura <i className="k-normal" /> tráfego comum (amostra)
            </span>
          </div>
          <Terminal lines={lines} />
          <Diary notes={notes} />
        </section>

        <section className="lab-col" aria-labelledby="sentinela-t">
          <div className="lab-col-head">
            <h2 id="sentinela-t" className="card-title">
              O que o Sentinela vê
            </h2>
            {view && <Sev value={view.assessment.severity} />}
          </div>
          <div className={`card card-pad lab-verdict v-${view?.assessment.verdict ?? 'sem_sinal'}`}>
            <span className="small muted">Veredito agora</span>
            <b>{verdict ? verdict.label : 'Lendo…'}</b>
            <span className="small">{view?.assessment.why?.[0] ?? 'Tráfego normal, robôs de busca e a radiação de fundo da internet.'}</span>
            <ChainBar stages={c?.stages ?? []} />
            {counters && (
              <span className="small muted">
                {n(counters.alertas)} alertas · {caseAlerts} no caso · {n(noise)} ruído na triagem
              </span>
            )}
          </div>
          {c ? (
            <CaseCard c={c} ov={view} onEvidence={setEvidence} />
          ) : (
            <div className="card card-pad lab-wait">
              <Spinner label="Vigiando" />
              <span className="muted">Nenhum caso ainda. Ruído de robô e erro de senha não viram caso: a Guarda espera a história.</span>
            </div>
          )}
        </section>

        <aside className="lab-col lab-phone-col" aria-labelledby="celular-t" ref={phoneRef}>
          <div className="lab-col-head">
            <h2 id="celular-t" className="card-title">
              No celular do dono
            </h2>
            <span className="muted small">Telegram, ntfy, Discord ou Slack</span>
          </div>
          <PhoneLink key={labId} labId={labId} notify={notify} />
          <Phone notices={notices} clock={phoneClock} alerts={noise} onEvidence={setEvidence} />
        </aside>
      </div>

      {/* anuncio do fim para leitor de tela: a regiao existe antes de o texto chegar */}
      <p className="sr-only" role="status">
        {ended ? (stopped ? `${stopped}.` : `Simulação concluída: ${summary}.`) : ''}
      </p>


      {peek && (
        <div className="lab-peek" role="status">
          <span>
            <b>No celular do dono:</b> {peek.title}
          </span>
          <button
            type="button"
            className="btn btn-sm btn-primary"
            onClick={() => {
              phoneRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
              setPeek(null);
            }}
          >
            Ver
          </button>
        </div>
      )}

      {evidence && labId && <EvidenceDrawer id={labId} eventId={evidence} event={view?.events?.[evidence]} onClose={() => setEvidence(null)} />}
    </div>
  );
}
