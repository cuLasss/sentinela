import { useCallback, useMemo, useRef, useState } from 'react';
import { n, when, span, STAGES, VERDICT } from '../lib/format.js';
import { useKept } from '../lib/keep.js';
import { Icon, Sev } from './ui.jsx';
import CaseView from './CaseView.jsx';
import AlertsView from './AlertsView.jsx';
import ActorsView from './ActorsView.jsx';
import ReportView from './ReportView.jsx';
import ChatView from './ChatView.jsx';
import RulesView from './RulesView.jsx';
import EvidenceDrawer from './EvidenceDrawer.jsx';
import KeyModal from './KeyModal.jsx';

function Funnel({ f }) {
  // "eventos de seguranca" sao os do sistema (SSH, sudo, cron...); ataque pelo site
  // aparece ao lado, para nao parecer "0 eventos" num caso so de web
  const steps = [
    { v: f.lines, label: 'linhas de log' },
    { v: f.security_events, label: f.web_attacks ? `eventos de segurança (+ ${n(f.web_attacks)} ataque${f.web_attacks === 1 ? '' : 's'} pelo site)` : 'eventos de segurança' },
    { v: f.alerts, label: 'alertas da Guarda' },
    { v: f.cases, label: f.cases === 1 ? 'caso aberto' : 'casos abertos', hit: f.cases > 0 },
  ];
  return (
    <section className="card" aria-labelledby="funil-t">
      <div className="card-head">
        <h2 id="funil-t" className="card-title">
          Do log ao caso
        </h2>
      </div>
      <div className="funnel">
        {steps.map((s, i) => (
          <div key={s.label}>
            {i > 0 && <div className="funnel-arrow" aria-hidden="true" />}
            <div className={`funnel-step${s.hit ? ' hit' : ''}`}>
              <span>{s.label}</span>
              <b>{n(s.v)}</b>
            </div>
          </div>
        ))}
        {f.web_requests > 0 && <p className="muted small" style={{ padding: '6px 10px 0' }}>+ {n(f.web_requests)} requisições web lidas</p>}
      </div>
    </section>
  );
}

function KillChain({ stages }) {
  const on = new Set(stages);
  return (
    <section className="card" aria-labelledby="cadeia-t">
      <div className="card-head">
        <h2 id="cadeia-t" className="card-title">
          Cadeia do ataque
        </h2>
        <span className="muted small">{on.size ? `${on.size} de ${STAGES.length} fases` : 'nenhuma fase'}</span>
      </div>
      <ol className="chain">
        {STAGES.map((s) => (
          <li key={s.id} className={on.has(s.id) ? 'on' : ''}>
            <span className="node" aria-hidden="true" />
            <span>
              {s.label}
              <small>{on.has(s.id) ? `observado · ${s.help}` : s.help}</small>
              <span className="sr-only">{on.has(s.id) ? ' (observado neste caso)' : ' (não observado)'}</span>
            </span>
          </li>
        ))}
      </ol>
    </section>
  );
}

function Sources({ overview }) {
  const w = overview.window;
  return (
    <section className="card" aria-labelledby="fontes-t">
      <div className="card-head">
        <h2 id="fontes-t" className="card-title">
          Fontes
        </h2>
      </div>
      <dl className="kv">
        {overview.sources.map((s) => (
          <div key={s.file}>
            <dt className="mono" style={{ overflowWrap: 'anywhere' }}>
              {s.file}
            </dt>
            <dd>
              {s.error ? <span style={{ color: 'var(--crit)' }}>não lido</span> : `${n(s.lines)} linhas · ${s.format}`}
            </dd>
          </div>
        ))}
        {w?.from && (
          <div>
            <dt>Período (UTC)</dt>
            <dd>
              {when(w.from)} → {when(w.to)}
              <br />
              <span className="muted">{span(w.from, w.to)}</span>
            </dd>
          </div>
        )}
      </dl>
    </section>
  );
}

const TABS = [
  { id: 'caso', label: 'Caso', icon: 'target' },
  { id: 'alertas', label: 'Alertas', icon: 'alert' },
  { id: 'atores', label: 'Atores', icon: 'globe' },
  { id: 'relatorio', label: 'Relatório', icon: 'file' },
  { id: 'perguntar', label: 'Perguntar', icon: 'message' },
  { id: 'regras', label: 'Regras', icon: 'book' },
];

export default function Workspace({ analysis, overview, config, notify, onAnalysis }) {
  // aba, relatorio e conversa ficam guardados por analise: trocar de pagina e voltar
  // nao gera o relatorio de novo (nem gasta a chave de IA de novo)
  const key = overview.id;
  const [tab, setTab] = useKept(`analise:${key}:aba`, 'caso');
  const [evidence, setEvidence] = useState(null);
  const [keyOpen, setKeyOpen] = useState(false);
  const [report, setReport] = useKept(`analise:${key}:relatorio`, { status: 'idle' });
  const [chat, setChat] = useKept(`analise:${key}:conversa`, []);
  const [autoReport, setAutoReport] = useState(false);
  const tabRefs = useRef({});

  const ov = overview;
  const f = ov.funnel;
  const as = ov.assessment;
  // nenhuma linha num formato que ele le: "sem sinal" soaria como "esta tudo bem"
  const verdict = as.unrecognized ? { label: 'Formato não reconhecido', icon: 'info' } : VERDICT[as.verdict] ?? VERDICT.sem_sinal;
  const stages = useMemo(() => [...new Set(ov.cases.flatMap((c) => c.stages))], [ov]);
  const openEvidence = useCallback((id) => setEvidence(id), []);
  const hasKey = Boolean(analysis?.hasApiKey);

  const counts = { caso: ov.cases.length || null, alertas: ov.alerts.length, atores: f.actors_total };

  const onTabKey = (e, i) => {
    const k = e.key;
    if (!['ArrowRight', 'ArrowLeft', 'Home', 'End'].includes(k)) return;
    e.preventDefault();
    const next = k === 'Home' ? 0 : k === 'End' ? TABS.length - 1 : (i + (k === 'ArrowRight' ? 1 : -1) + TABS.length) % TABS.length;
    setTab(TABS[next].id);
    tabRefs.current[TABS[next].id]?.focus();
  };

  const goReport = () => {
    setTab('relatorio');
    if (report.status === 'idle') setAutoReport(true);
  };
  const autoStarted = useCallback(() => setAutoReport(false), []);

  return (
    <div className="container page">
      <section className={`verdict sev-${as.severity}`} aria-labelledby="veredito">
        <div className="verdict-icon" aria-hidden="true">
          <Icon name={verdict.icon} />
        </div>
        <div style={{ minWidth: 0 }}>
          <div className="row" style={{ gap: 10 }}>
            <h1 id="veredito" className="sr-only">
              Resultado da análise
            </h1>
            <h2>{verdict.label}</h2>
            <Sev value={as.severity} />
          </div>
          <p>{as.why[0]}</p>
        </div>
        <div className="actions">
          <button type="button" className="btn btn-primary" onClick={goReport}>
            <Icon name="file" /> {report.status === 'done' ? 'Ver relatório' : 'Gerar relatório'}
          </button>
          <button type="button" className="btn" onClick={() => setKeyOpen(true)} aria-haspopup="dialog">
            <Icon name={hasKey ? 'check' : 'key'} /> {hasKey ? `IA: ${analysis.provider?.model ?? 'conectada'}` : 'Conectar IA'}
          </button>
        </div>
      </section>

      <div className="workspace">
        <aside className="side" aria-label="Resumo da análise">
          <Funnel f={f} />
          <KillChain stages={stages} />
          <Sources overview={ov} />
        </aside>

        <div style={{ minWidth: 0 }}>
          <div className="tabs" role="tablist" aria-label="Seções do caso">
            {TABS.map((t, i) => (
              <button
                key={t.id}
                ref={(el) => (tabRefs.current[t.id] = el)}
                type="button"
                role="tab"
                id={`tab-${t.id}`}
                className="tab"
                aria-selected={tab === t.id}
                aria-controls={`painel-${t.id}`}
                tabIndex={tab === t.id ? 0 : -1}
                onClick={() => setTab(t.id)}
                onKeyDown={(e) => onTabKey(e, i)}
              >
                <Icon name={t.icon} />
                {t.label}
                {counts[t.id] ? <span className="count">{n(counts[t.id])}</span> : null}
              </button>
            ))}
          </div>

          <div role="tabpanel" id={`painel-${tab}`} aria-labelledby={`tab-${tab}`} tabIndex={0} style={{ outline: 'none' }}>
            {tab === 'caso' && <CaseView overview={ov} onEvidence={openEvidence} onTab={setTab} />}
            {tab === 'alertas' && <AlertsView overview={ov} onEvidence={openEvidence} />}
            {tab === 'atores' && <ActorsView overview={ov} onEvidence={openEvidence} />}
            {tab === 'relatorio' && (
              <ReportView
                id={ov.id}
                overview={ov}
                hasKey={hasKey}
                provider={analysis?.provider}
                state={report}
                setState={setReport}
                autoStart={autoReport}
                onAutoStarted={autoStarted}
                onEvidence={openEvidence}
                onConnect={() => setKeyOpen(true)}
                notify={notify}
              />
            )}
            {tab === 'perguntar' && <ChatView id={ov.id} overview={ov} hasKey={hasKey} messages={chat} setMessages={setChat} onEvidence={openEvidence} onConnect={() => setKeyOpen(true)} />}
            {tab === 'regras' && <RulesView alertsByRule={ov.alerts_by_rule} />}
          </div>
        </div>
      </div>

      {evidence && <EvidenceDrawer id={ov.id} eventId={evidence} event={ov.events[evidence]} onClose={() => setEvidence(null)} />}
      {keyOpen && (
        <KeyModal
          id={ov.id}
          config={config}
          current={analysis?.provider}
          hasKey={hasKey}
          onClose={() => setKeyOpen(false)}
          onSaved={(info) => onAnalysis({ ...analysis, hasApiKey: info.hasApiKey, provider: info.provider ?? null })}
          notify={notify}
        />
      )}
    </div>
  );
}
