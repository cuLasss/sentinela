import { useState } from 'react';

const n = (v) => (v ?? 0).toLocaleString('pt-BR');
const dmy = (iso) => (iso ? `${iso.slice(8, 10)}/${iso.slice(5, 7)} ${iso.slice(11, 16)}` : '—');

const VERDICT_LABEL = { ok: 'OK', falha: 'Falha', truncada: 'Truncada', ruido: 'Ruído' };
const VERDICT_ORDER = ['ok', 'falha', 'truncada', 'ruido'];

/** Barra empilhada por veredito — cores de status (nunca cor sozinha: numero sempre no segmento). */
function VerdictBar({ byVerdict }) {
  const [table, setTable] = useState(false);
  const total = Object.values(byVerdict ?? {}).reduce((a, b) => a + (b ?? 0), 0) || 1;
  return (
    <div>
      <div className="tr-toggle-row">
        <button className="tbl-toggle" onClick={() => setTable((t) => !t)}>{table ? 'ver gráfico' : 'ver como tabela'}</button>
      </div>
      {table ? (
        <table className="tr-table" style={{ width: '100%', fontSize: 12 }}>
          <thead><tr><th style={{ textAlign: 'left' }}>veredito</th><th style={{ textAlign: 'right' }}>sessões</th><th style={{ textAlign: 'right' }}>%</th></tr></thead>
          <tbody>
            {VERDICT_ORDER.map((v) => (
              <tr key={v}><td>{VERDICT_LABEL[v]}</td><td style={{ textAlign: 'right' }}>{n(byVerdict?.[v])}</td><td style={{ textAlign: 'right' }}>{(((byVerdict?.[v] ?? 0) / total) * 100).toFixed(1)}%</td></tr>
            ))}
          </tbody>
        </table>
      ) : (
        <>
          <div className="tr-stackbar">
            {VERDICT_ORDER.map((v) => {
              const count = byVerdict?.[v] ?? 0;
              if (!count) return null;
              const pct = (count / total) * 100;
              return (
                <div key={v} className={`seg ${v} ${pct < 6 ? 'empty-label' : ''}`} style={{ width: `${pct}%` }} title={`${VERDICT_LABEL[v]}: ${count}`}>
                  <span>{n(count)}</span>
                </div>
              );
            })}
          </div>
          <div className="tr-legend">
            {VERDICT_ORDER.map((v) => (
              <div className="it" key={v}><span className={`sw ${v}`} />{VERDICT_LABEL[v]} ({n(byVerdict?.[v])})</div>
            ))}
          </div>
        </>
      )}
    </div>
  );
}

/** Barras ranqueadas — uma cor so, comprimento e o dado. */
function RankBars({ items }) {
  const [table, setTable] = useState(false);
  const max = items[0]?.[1] ?? 1;
  return (
    <div>
      <div className="tr-toggle-row">
        <button className="tbl-toggle" onClick={() => setTable((t) => !t)}>{table ? 'ver gráfico' : 'ver como tabela'}</button>
      </div>
      {table ? (
        <table className="tr-table" style={{ width: '100%', fontSize: 12 }}>
          <thead><tr><th style={{ textAlign: 'left' }}>passo</th><th style={{ textAlign: 'right' }}>ocorrências</th></tr></thead>
          <tbody>{items.map(([k, v]) => <tr key={k}><td className="mono">{k}</td><td style={{ textAlign: 'right' }}>{n(v)}</td></tr>)}</tbody>
        </table>
      ) : (
        items.map(([k, v]) => (
          <div className="tr-rankrow" key={k}>
            <span className="name" title={k}>{k}</span>
            <span className="track"><span className="fill" style={{ width: `${(v / max) * 100}%` }} /></span>
            <span className="val">{n(v)}</span>
          </div>
        ))
      )}
    </div>
  );
}

/** Meter de orcamento de contexto — preenchido/trilho na mesma rampa de cor. */
function BudgetMeter({ used, target }) {
  if (target == null) return null;
  const pct = Math.min(100, ((used ?? 0) / target) * 100);
  return (
    <div className="tr-meter">
      <div className="tr-meter-track"><div className="tr-meter-fill" style={{ width: `${pct}%` }} /></div>
      <div className="tr-meter-label">{n(used)} de {n(target)} tokens do orçamento</div>
    </div>
  );
}

/**
 * Tela 2 — Funil (SDD §11). O numero que ninguem esquece fica em cima:
 * linhas → sessoes → com falha → no contexto. Embaixo, os modos de falha
 * (um representante por modo) e as anomalias por periodo.
 */
export function FunnelBar({ analysis, funnel }) {
  const f = funnel?.funnel ?? analysis?.funnel;
  if (!f) return null;
  const shown = funnel?.budget ? `${funnel.failure_modes?.length ?? 0}` : '—';
  return (
    <div className="funnel">
      <div className="fstat"><b className="num">{n(f.lines)}</b><span className="lbl">linhas</span></div>
      <div className="fstat"><b className="num">{n(f.sessions)}</b><span className="lbl">sessões</span></div>
      <div className="fstat danger"><b className="num">{n(f.by_verdict?.falha)}</b><span className="lbl">com falha</span></div>
      <div className="fstat hero"><b className="num">{shown}</b><span className="lbl">modos de falha</span></div>
      <div className="fstat alert"><b className="num">{n(f.by_severity?.critica)}</b><span className="lbl">críticas</span></div>
      <div className="fstat"><b className="num">{analysis?.tokens_estimate ? `~${n(analysis.tokens_estimate)}` : '—'}</b><span className="lbl">tokens p/ IA</span></div>
    </div>
  );
}

export default function Funnel({ analysis, funnel, onOpenSession }) {
  if (!funnel) return <div className="blank"><span className="lbl">funil</span><h2>processando…</h2></div>;
  const f = funnel.funnel;
  const reduction = f.sessions ? (f.lines / f.sessions).toFixed(0) : 0;
  const steps = Object.entries(f.failed_steps ?? {}).sort((a, b) => b[1] - a[1]);
  const topModes = (funnel.failure_modes ?? []).slice(0, 8);
  const maxMode = topModes[0]?.count ?? 1;
  const sev = f.by_severity ?? {};

  return (
    <div className="tab-full funil">
      {/* KPI hero row */}
      <div className="tr-kpi-row">
        <div className="tr-kpi"><b className="num">{n(f.lines)}</b><span className="lbl">linhas</span></div>
        <div className="tr-kpi"><b className="num">{n(f.sessions)}</b><span className="lbl">sessões</span></div>
        <div className="tr-kpi danger"><b className="num">{n(f.by_verdict?.falha)}</b><span className="lbl">com falha</span></div>
        <div className="tr-kpi accent"><b className="num">{n(reduction)}×</b><span className="lbl">linhas por sessão</span></div>
        <div className="tr-kpi"><b className="num">{n(f.orphans)}</b><span className="lbl">órfãs (parser)</span></div>
      </div>

      <div className="tr-grid-2">
        {/* coluna esquerda */}
        <div>
          <div className="tr-card">
            <header><h3>Distribuição por veredito</h3></header>
            <div className="body"><VerdictBar byVerdict={f.by_verdict} /></div>
          </div>

          <div className="tr-card">
            <header><h3>Passos que mais falham</h3></header>
            <div className="body">
              {steps.length > 0 ? <RankBars items={steps} /> : <p className="dim">Nenhum passo de ciclo com falha explícita neste lote.</p>}
            </div>
          </div>

          {topModes.length > 0 && (
            <div className="tr-card">
              <header><h3>Modos de falha</h3></header>
              <div className="body">
                {topModes.map((m) => (
                  <div
                    className="tr-rankrow mode-row"
                    key={m.key}
                    onClick={() => onOpenSession(m.representative)}
                    title="abrir a sessão representante"
                    style={{ cursor: 'pointer' }}
                  >
                    <span className="name" title={m.key}>{m.key.replace(/^passo:|^erro:/, '')}</span>
                    <span className="track"><span className="fill" style={{ width: `${(m.count / maxMode) * 100}%` }} /></span>
                    <span className="val">{n(m.count)}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* coluna direita */}
        <div>
          <div className="tr-card">
            <header><h3>Orçamento de contexto</h3></header>
            <div className="body"><BudgetMeter used={funnel.budget?.used_tokens} target={funnel.budget?.target_tokens} /></div>
          </div>

          <div className="tr-card">
            <header><h3>Sessões fora de ciclo</h3></header>
            <div className="body">
              <ul className="mini">
                <li><span>eventos</span><b className="num">{n(f.outside_cycle?.events)}</b></li>
                <li><span>erros</span><b className="num">{n(f.outside_cycle?.errors)}</b></li>
                <li><span>warnings</span><b className="num">{n(f.outside_cycle?.warnings)}</b></li>
              </ul>
            </div>
          </div>

          <div className="tr-card">
            <header><h3>Contexto do lote</h3></header>
            <div className="body">
              <ul className="mini">
                <li><span>arquivos</span><b>{n(analysis.files?.length)} · {analysis.format ?? '—'}</b></li>
                <li><span>janela</span><b>{dmy(funnel.window?.from)} → {dmy(funnel.window?.to)}</b></li>
                <li><span>severidade</span><b><span className="danger">{n(sev.critica)} crítica</span> · {n(sev.alta)} alta · {n(sev.media)} média</b></li>
                <li><span>tempo</span><b>{analysis.progress?.elapsed_ms ? `${(analysis.progress.elapsed_ms / 1000).toFixed(1)} s` : '—'}</b></li>
              </ul>
            </div>
          </div>
        </div>
      </div>

      {funnel.gaps?.length > 0 && (
        <div className="tr-gaps">
          <span style={{ color: 'var(--amber)' }}>⚠</span>
          <div>
            <b style={{ fontSize: 12 }}>Lacunas declaradas</b>
            <ul>{funnel.gaps.map((g, i) => <li key={i}>{g}</li>)}</ul>
          </div>
        </div>
      )}

      {f.handshake?.ghosts > 0 && (
        <section className="card handshake" style={{ marginTop: 'var(--gutter, 12px)' }}>
          <header><span className="lbl">handshake de liberação · violação do TDS §2.14</span></header>
          <div className="body">
            <p className="fine" style={{ marginBottom: 8 }}>
              O TDS diz que <b>Pallet Released</b> e <b>Presence Pallet</b> são mutuamente exclusivos. Quando ficam ON juntos, o ISR
              (que lê nível, não borda) reabre ciclo sobre o pallet que ainda está saindo — <b>ciclo fantasma</b>.
            </p>
            <div className="hs-grid">
              <div><b className="num">{n(f.handshake.releases)}</b><span>liberações</span></div>
              <div><b className="num alert">{n(f.handshake.violations)}</b><span>com os dois sinais ON</span></div>
              <div><b className="num alert">{n(f.handshake.ghosts)}</b><span>ciclos fantasma</span></div>
              <div><b className="num danger">{n(f.handshake.ghosts_failed)}</b><span>fantasmas que falharam</span></div>
              <div><b className="num">{n(f.handshake.clean)}</b><span>ciclos limpos</span></div>
              <div><b className="num">{n(f.handshake.clean_failed)}</b><span>limpos que falharam</span></div>
            </div>
            <p className="fine" style={{ marginTop: 8 }}>
              <b>{Math.round((f.handshake.ghosts_failed / Math.max(1, f.handshake.ghosts)) * 100)}%</b> dos fantasmas falharam contra{' '}
              <b>{Math.round((f.handshake.clean_failed / Math.max(1, f.handshake.clean)) * 100)}%</b> dos limpos. O erro de escrita no RFID é o
              sintoma; a causa é a corrida no handshake.
            </p>
          </div>
        </section>
      )}

      {funnel.anomalies?.length > 0 && (
        <section className="card" style={{ marginTop: 'var(--gutter, 12px)' }}>
          <header><span className="lbl">anomalias · não existiam no primeiro dia e surgiram depois</span></header>
          <div className="body">
            <ul className="modes">
              {funnel.anomalies.slice(0, 12).map((a, i) => (
                <li key={i} className="anom">
                  <span className={`sev sev-${a.severity}`}>{a.severity === 'err' ? 'err' : 'warn'}</span>
                  <span className="num">×{a.count}</span>
                  <span className="mono k">{a.signature}</span>
                  <span className="fine">surgiu em {a.first_day.slice(8, 10)}/{a.first_day.slice(5, 7)} · {a.days.length} dia{a.days.length > 1 ? 's' : ''}</span>
                </li>
              ))}
            </ul>
          </div>
        </section>
      )}
    </div>
  );
}
