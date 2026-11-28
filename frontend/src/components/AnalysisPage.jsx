import { useEffect, useRef, useState } from 'react';
import * as api from '../lib/api.js';
import { bytes, duration, n } from '../lib/format.js';
import { useKept } from '../lib/keep.js';
import { Empty, Icon } from './ui.jsx';
import Workspace from './Workspace.jsx';

const ACTIVE = new Set(['receiving', 'queued', 'processing']);

function Processing({ a }) {
  const started = useRef(Date.now());
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 250);
    return () => clearInterval(t);
  }, []);
  const p = a?.progress ?? {};
  const total = p.bytes || 0;
  const pct = total ? Math.min(100, Math.round(((p.bytes_done ?? 0) / total) * 100)) : 0;
  const stage = a?.status === 'queued' ? 'fila' : p.stage ?? 'lendo';
  const reading = stage === 'lendo' || stage === 'fila';
  const steps = [
    { label: 'Ler e normalizar cada linha (SSH, sudo, web…)', done: !reading, now: reading },
    { label: 'Guarda: aplicar as regras de detecção', done: !reading, now: reading },
    { label: 'Correlacionar alertas em casos', done: stage === 'pronto', now: stage === 'correlacionando' },
    { label: 'Montar a linha do tempo e o contexto auditável', done: stage === 'pronto', now: stage === 'correlacionando' },
  ];
  // anuncio para leitor de tela: uma frase por estagio, nao a cada contador
  const announce = stage === 'fila' ? 'Análise na fila' : reading ? 'Lendo os logs' : 'Correlacionando';

  return (
    <section className="processing" aria-labelledby="proc-title">
      <div className="card card-pad stack" style={{ gap: 22 }}>
        <div className="stack" style={{ gap: 6 }}>
          <span className="eyebrow">
            <Icon name="bolt" size={16} /> Análise em andamento
          </span>
          <h1 id="proc-title" style={{ fontSize: 26 }}>
            {a?.name ?? 'Preparando'}
          </h1>
          <p className="muted">
            {stage === 'fila'
              ? `Na fila${a?.queue_position ? ` — posição ${a.queue_position}` : ''}. Começa assim que a análise da frente terminar.`
              : `Lendo ${bytes(total)} em ${a?.parsed_files ?? a?.files?.length ?? 0} arquivo(s). Nada é pré-calculado: o pipeline inteiro roda agora.`}
          </p>
        </div>

        <div className="stack" style={{ gap: 8 }}>
          <div className={`progress${stage === 'fila' ? ' indeterminate' : ''}`} role="progressbar" aria-label="Progresso da leitura" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}>
            <div style={{ width: `${pct}%` }} />
          </div>
          <div className="row small muted" style={{ justifyContent: 'space-between' }}>
            <span className="num">
              {bytes(p.bytes_done ?? 0)} de {bytes(total)}
            </span>
            <span className="num">{pct}%</span>
          </div>
        </div>

        <div className="stats" aria-hidden="true">
          <div className="stat">
            <b>{n(p.lines)}</b>
            <span>linhas lidas</span>
          </div>
          <div className="stat">
            <b>{n(p.security_events)}</b>
            <span>eventos de segurança</span>
          </div>
          <div className="stat hot">
            <b>{n(p.alerts)}</b>
            <span>alertas da Guarda</span>
          </div>
          <div className="stat">
            <b>{duration(now - started.current)}</b>
            <span>tempo</span>
          </div>
        </div>

        <ol className="checklist">
          {steps.map((s) => (
            <li key={s.label} className={s.done ? 'done' : s.now ? 'now' : ''}>
              <span className="mark">{s.done ? <Icon name="check" /> : null}</span>
              {s.label}
            </li>
          ))}
        </ol>
        <p className="sr-only" role="status" aria-live="polite">
          {announce}
        </p>
      </div>
    </section>
  );
}

export default function AnalysisPage({ id, config, onHome, homeLabel, notify, onTitle }) {
  // a ultima foto da analise fica guardada: quem volta para ela ve a pagina na hora
  // (e na mesma altura), enquanto a foto nova chega por tras
  const [a, setA] = useKept(`analise:${id}:estado`, null);
  const [ov, setOv] = useKept(`analise:${id}:visao`, null);
  const [err, setErr] = useState(null);
  const [retrying, setRetrying] = useState(false);
  const cached = useRef(Boolean(ov));

  useEffect(() => {
    let stop = false;
    let timer;
    let failures = 0;
    let shown = cached.current; // ja ha uma foto na tela: erro passageiro nao a apaga
    const tick = async () => {
      try {
        const cur = await api.getAnalysis(id);
        if (stop) return;
        setA(cur);
        onTitle?.(cur.name);
        if (cur.status === 'ready' || cur.status === 'live') {
          const o = await api.getOverview(id);
          if (stop) return;
          setOv(o);
          shown = true;
          failures = 0;
          setRetrying(false);
          // ao vivo (modo vigia, laboratorio em andamento): a foto se renova sozinha
          if (cur.status === 'live') timer = setTimeout(tick, 5_000);
          return;
        }
        if (cur.status === 'error') return setErr({ kind: 'falha', message: cur.error ?? 'A análise falhou' });
        failures = 0;
        timer = setTimeout(tick, ACTIVE.has(cur.status) ? 350 : 1000);
      } catch (e) {
        if (stop) return;
        failures += 1;
        // so "nao encontrada" (404) e perda de verdade; rede caindo ou servidor
        // reiniciando e passageiro: mantem o que esta na tela e tenta de novo, cada vez mais devagar
        if (e.status === 404 || (!shown && failures > 3)) return setErr({ kind: 'perdida', message: e.message });
        setRetrying(true);
        timer = setTimeout(tick, Math.min(60_000, 2_000 * 2 ** (failures - 1)));
      }
    };
    tick();
    return () => {
      stop = true;
      clearTimeout(timer);
      onTitle?.(null);
    };
  }, [id, onTitle]);

  if (err) {
    return (
      <div className="container page">
        <div className="card">
          <Empty icon="info" title={err.kind === 'falha' ? 'A análise não pôde ser concluída' : 'Não foi possível abrir esta análise'}>
            {err.message}.{' '}
            {err.kind === 'falha'
              ? 'Confira se os arquivos são logs de texto (auth.log, syslog, access.log, .csv ou um .zip com eles).'
              : 'Análises ficam só na memória do servidor e expiram depois de um tempo sem uso.'}
            <div style={{ marginTop: 14 }}>
              <button type="button" className="btn btn-primary" onClick={onHome}>
                <Icon name="back" /> {homeLabel ?? (err.kind === 'falha' ? 'Tentar outros arquivos' : 'Voltar ao início')}
              </button>
            </div>
          </Empty>
        </div>
      </div>
    );
  }

  if (!ov) {
    return (
      <div className="container page">
        <Processing a={a} />
      </div>
    );
  }

  return (
    <>
      {a?.status === 'live' && (
        <div className="container live-strip" role="status">
          <span className="live-dot" aria-hidden="true" /> <b>Ao vivo</b>
          <span className="muted small">
            {retrying ? 'sem resposta do servidor agora — mostrando a última foto e tentando de novo…' : a.origin === 'vigia' ? 'o Sentinela está seguindo os logs deste servidor; a página se atualiza sozinha.' : 'a simulação ainda está rodando; a página se atualiza sozinha.'}
          </span>
        </div>
      )}
      <Workspace analysis={a} overview={ov} config={config} notify={notify} onAnalysis={setA} />
    </>
  );
}
