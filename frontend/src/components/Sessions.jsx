import { useEffect, useState } from 'react';
import { getSessions } from '../lib/api.js';

const n = (v) => (v ?? 0).toLocaleString('pt-BR');
const hms = (iso) => (iso ? iso.slice(11, 19) : '—');
const dmy = (iso) => (iso ? `${iso.slice(8, 10)}/${iso.slice(5, 7)}` : '');
const dur = (ms) => (ms == null ? '—' : ms < 1000 ? `${ms} ms` : ms < 60_000 ? `${(ms / 1000).toFixed(1)} s` : `${Math.round(ms / 60_000)} min`);

const VERDICTS = [
  { id: 'falha', label: 'Falha' },
  { id: 'ok', label: 'OK' },
  { id: 'truncada', label: 'Truncada' },
  { id: 'ruido', label: 'Ruído' },
  { id: null, label: 'Todas' },
];

/**
 * Tela 3 — Sessões (SDD §11): lista filtrável por veredito. Clicar abre a
 * sessão na tela "Caso" (navegação, não split-panel).
 */
export default function Sessions({ analysisId, version, onOpen }) {
  const [verdict, setVerdict] = useState('falha');
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);

  // `version` = updated_at da analise: a porta B ao vivo re-analisa e a lista
  // precisa acompanhar sem o usuario trocar de filtro
  useEffect(() => {
    setData(null);
    getSessions(analysisId, { verdict, limit: 400 })
      .then(setData)
      .catch((e) => setError(e.message));
  }, [analysisId, verdict, version]);

  return (
    <div className="tab-full" style={{ display: 'block', overflowY: 'auto', padding: 'var(--gut)' }}>
      <h2 style={{ marginTop: 0 }}>Sessões</h2>

      <div className="tr-filterbar" style={{ display: 'flex', gap: 6, marginBottom: 14 }}>
        {VERDICTS.map((v) => (
          <button key={v.id ?? 'all'} className={`chip ${verdict === v.id ? 'on' : ''}`} onClick={() => setVerdict(v.id)}>
            {v.label}
          </button>
        ))}
      </div>

      {error && <div className="note err">{error}</div>}
      {!data && !error && <p className="dim">Carregando…</p>}

      {data && (
        <>
          <p className="dim" style={{ marginTop: 0 }}>{n(data.total)} sessão(ões)</p>
          <table className="tr-table" style={{ width: '100%' }}>
            <thead>
              <tr>
                <th style={{ textAlign: 'left' }}>id</th>
                <th style={{ textAlign: 'left' }}>estação</th>
                <th style={{ textAlign: 'left' }}>abertura</th>
                <th style={{ textAlign: 'left' }}>duração</th>
                <th style={{ textAlign: 'left' }}>veredito</th>
                <th style={{ textAlign: 'left' }}>severidade</th>
                <th style={{ textAlign: 'left' }}>passo</th>
                <th style={{ textAlign: 'right' }}>erros</th>
                <th style={{ textAlign: 'right' }}>warnings</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((s) => (
                <tr key={s.session_id} style={{ cursor: 'pointer' }} onClick={() => onOpen(s.session_id)}>
                  <td className="mono">{s.session_id}</td>
                  <td>{s.station ?? '—'}</td>
                  <td>{dmy(s.opened_at)} {hms(s.opened_at)}</td>
                  <td>{dur(s.duration_ms)}</td>
                  <td><span className={`tr-badge v-${s.verdict}`}>{s.verdict}</span></td>
                  <td><span className={`tr-badge s-${s.severity}`}>{s.severity}</span></td>
                  <td>{s.failed_step ?? '—'}</td>
                  <td style={{ textAlign: 'right' }}>{n(s.errors)}</td>
                  <td style={{ textAlign: 'right' }}>{n(s.warnings)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {data.items.length === 0 && <p className="dim">Nenhuma sessão com esse veredito.</p>}
        </>
      )}
    </div>
  );
}
