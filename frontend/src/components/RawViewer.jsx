import { useEffect, useState } from 'react';
import { getRaw } from '../lib/api.js';

/**
 * Evidencia clicavel (SDD M7): a linha crua do arquivo, com vizinhanca.
 * E o que separa investigacao de alucinacao — toda afirmacao do relatorio
 * termina aqui, num nome de arquivo e num numero de linha.
 */
export default function RawViewer({ analysisId, target, onClose }) {
  const [around, setAround] = useState(6);
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    if (!target) return;
    setError(null);
    getRaw(analysisId, { ...target, around })
      .then(setData)
      .catch((e) => setError(e.message));
  }, [analysisId, target?.event, target?.file, target?.line, around]);

  useEffect(() => {
    const onKey = (e) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  if (!target) return null;

  return (
    <div className="modal-bg" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <header>
          <div>
            <span className="lbl">evidência {target.event ?? ''}</span>
            {data && (
              <div className="mono fine" title={data.file}>
                {data.file} · linha {data.line_no}
              </div>
            )}
          </div>
          <div className="seg">
            <button className="btn-sm" onClick={() => setAround((a) => Math.min(60, a + 10))}>+10 linhas</button>
            <button className="btn-sm btn-danger" onClick={onClose}>fechar</button>
          </div>
        </header>
        {error && <div className="note err" style={{ margin: 12 }}>{error}</div>}
        <div className="rawlines">
          {data?.lines.map((l) => (
            <div key={l.line_no} className={`rawline ${l.hit ? 'hit' : ''}`}>
              <span className="ln">{l.line_no}</span>
              <span className="tx">{l.text || ' '}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
