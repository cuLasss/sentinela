import { useEffect, useState } from 'react';
import { getSession } from '../lib/api.js';
import AnalysisChat from './AnalysisChat.jsx';

const n = (v) => (v ?? 0).toLocaleString('pt-BR');
const hms = (iso) => (iso ? iso.slice(11, 19) : '—');
const dmy = (iso) => (iso ? `${iso.slice(8, 10)}/${iso.slice(5, 7)}` : '');
const dur = (ms) => (ms == null ? '—' : ms < 1000 ? `${ms} ms` : ms < 60_000 ? `${(ms / 1000).toFixed(1)} s` : `${Math.round(ms / 60_000)} min`);
const LV = { err: 'err', warning: 'warning', info: 'info', debug: 'debug' };

/**
 * Tela 4 — Caso: timeline da sessão escolhida (Sessões navega até aqui) +
 * chat no escopo do lote na lateral. Relatório continua em aba própria.
 */
export default function Caso({ analysisId, sessionId, funnel, ai, onEvidence, onVerify }) {
  const [detail, setDetail] = useState(null);
  const [error, setError] = useState(null);
  const [lv, setLv] = useState('tudo'); // filtro da timeline: tudo | sinais | erros

  useEffect(() => {
    setDetail(null);
    setError(null);
    getSession(analysisId, sessionId).then((r) => setDetail(r.session)).catch((e) => setError(e.message));
  }, [analysisId, sessionId]);

  return (
    <div className="tab-chat">
      <div className="chat-col" style={{ overflowY: 'auto' }}>
        {error && <div className="note err" style={{ margin: 14 }}>{error}</div>}
        {!detail && !error && <p className="fine" style={{ padding: 14 }}>carregando {sessionId}…</p>}
        {detail && (
          <>
            <header className="case-head">
              <div>
                <span className="mono">{detail.session_id}</span>
                <h2>
                  <span className={`sev sev-${detail.severity === 'critica' ? 'err' : detail.severity === 'alta' ? 'warning' : 'info'}`}>{detail.severity}</span>{' '}
                  {detail.failed_step ? `falhou em ${detail.failed_step}` : detail.verdict}
                </h2>
                <div className="fine">
                  estação {detail.station ?? '—'} · {dmy(detail.opened_at)} {hms(detail.opened_at)} → {hms(detail.closed_at)} ({dur(detail.duration_ms)}) ·{' '}
                  {n(detail.events_total)} eventos · <b className="danger">{n(detail.errors)} erros</b> · {n(detail.warnings)} warnings · liberou: {detail.release_seen ? 'sim' : 'não'}
                </div>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: 8 }}>
                <div className="fine mono" title={detail.files?.join('\n')}>{detail.files?.length} arquivo{detail.files?.length > 1 ? 's' : ''}</div>
                {detail.verdict === 'falha' && (
                  <button
                    className="btn-primary btn-sm"
                    disabled={!ai}
                    title={ai ? 'Envia esta falha para o agente de IA e traz causa raiz, correlação, impactados, severidade, ações corretivas e evidências' : 'Ative um modelo na lateral para verificar'}
                    onClick={() => onVerify?.()}
                  >
                    Verificar falhas
                  </button>
                )}
              </div>
            </header>
            <div className="evlist">
              <div className="row between" style={{ padding: '8px var(--gut) 0', flexWrap: 'wrap' }}>
                <p className="fine" style={{ margin: 0 }}>
                  {detail.events_kept} linhas retidas de {n(detail.events_total)}: vizinhança do primeiro erro, erros e warnings. Clique no id para ver a linha crua.
                </p>
                <div className="seg">
                  {[['tudo', detail.events.length], ['sinais', detail.events.filter((e) => e.level === 'err' || e.level === 'warning').length], ['erros', detail.events.filter((e) => e.level === 'err').length]].map(([k, c]) => (
                    <button key={k} className={`btn-sm ${lv === k ? 'on' : ''}`} onClick={() => setLv(k)}>{k} <span className="num">{c}</span></button>
                  ))}
                </div>
              </div>
              {detail.events.filter((e) => lv === 'tudo' || e.level === 'err' || (lv === 'sinais' && e.level === 'warning')).map((e, i) => (
                <div className={`ev lv-${LV[e.level]}`} key={i}>
                  <time dateTime={e.ts} title={e.ts}>{hms(e.ts)}<small>{e.ts.slice(20, 23)}</small></time>
                  <div>
                    <div className="ev-msg">{e.message.split('\n')[0]}</div>
                    <div className="ev-meta">
                      <span className={`sev sev-${e.level}`}>{e.level}</span>
                      {e.method && <span className="tag" title={e.method}>{e.method.split('.').slice(-2).join('.')}</span>}
                      {e.stack_head && <span className="tag" title={e.stack_head}>⇐ {e.stack_head.split('.').slice(-2).join('.')}</span>}
                      {e.thread && <span className="tag dim">t{e.thread}</span>}
                      <button
                        className="evlink"
                        onClick={() => onEvidence(e.event_id ? { event: e.event_id } : { file: e.raw_ref.file, line: e.raw_ref.line_no })}
                        title={`${e.raw_ref.file}:${e.raw_ref.line_no}`}
                      >
                        {e.event_id ?? `linha ${e.raw_ref.line_no}`}
                      </button>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </>
        )}
      </div>

      <aside className="chat-cfg" style={{ display: 'flex', flexDirection: 'column', overflow: 'hidden', padding: 0 }}>
        <div className="chat-col" style={{ flex: 1, overflow: 'hidden' }}>
          <AnalysisChat analysisId={analysisId} funnel={funnel} ai={ai} onEvidence={onEvidence} />
        </div>
      </aside>
    </div>
  );
}
