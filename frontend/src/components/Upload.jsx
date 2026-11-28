import { useEffect, useRef, useState } from 'react';
import { uploadAnalysis, listCache, openCache } from '../lib/api.js';

// O cache continua valendo (a analise por pasta ainda abre em ~0,2 s); o que
// sai e so o atalho na tela. Ligar de volta e trocar isto para true.
const MOSTRAR_LOTES = false;

const mb = (b) => (b / 1048576).toFixed(b > 10 * 1048576 ? 0 : 1) + ' MB';

/**
 * Tela 1 — Fontes (SDD §11). Duas portas, mesmo destino:
 * Aqui e SO upload: arquivos que o operador escolhe da propria maquina. Pasta
 * no servidor e monitoramento continuo vivem no modo "Servidor ao vivo" — ter
 * as duas coisas nas duas telas so fazia o operador perguntar qual usar.
 *
 * O arquivo nunca fica em memoria no navegador: vai em multipart direto pro
 * disco do backend, e a barra mostra o progresso real.
 */
export default function Upload({ onCreated }) {
  const [files, setFiles] = useState([]);
  const [name, setName] = useState('');
  const [drag, setDrag] = useState(false);
  const [prog, setProg] = useState(null); // {loaded,total}
  const [busy, setBusy] = useState(null);
  const [error, setError] = useState(null);
  const input = useRef(null);
  // lotes ja analisados: abrir custa ~0,2 s em vez de reprocessar tudo
  const [lotes, setLotes] = useState([]);
  const [abrindo, setAbrindo] = useState(null);

  useEffect(() => {
    listCache().then((r) => setLotes(r.lotes)).catch(() => {});
  }, []);

  async function abrirLote(l) {
    setAbrindo(l.chave);
    setError(null);
    try {
      const r = await openCache(l.chave);
      onCreated(r.analysis);
    } catch (e) {
      setError(e.message);
    } finally {
      setAbrindo(null);
    }
  }

  const total = files.reduce((a, f) => a + f.size, 0);

  function addFiles(list) {
    const ok = [...list].filter((f) => /\.(txt|log|csv|zip)$/i.test(f.name) || !/\./.test(f.name));
    setFiles((p) => {
      const seen = new Set(p.map((f) => f.name + f.size));
      return [...p, ...ok.filter((f) => !seen.has(f.name + f.size))];
    });
  }

  async function sendFiles() {
    if (!files.length) return;
    setBusy('upload');
    setError(null);
    try {
      const r = await uploadAnalysis(files, { name: name.trim() || undefined, onProgress: (loaded, t) => setProg({ loaded, total: t }) });
      onCreated(r.analysis);
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(null);
      setProg(null);
    }
  }


  return (
    <div className="tab-full">
      <div className="fontes-col">
      <div className="card fontes-name">
        <div className="body row between">
          <div className="field" style={{ flex: 1, margin: 0 }}>
            <span className="lbl">nome da análise (opcional)</span>
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="ex.: Linha de Montagem · 29/07" />
          </div>
        </div>
        {error && <div className="note err" style={{ margin: '0 14px 14px' }}>{error}</div>}
      </div>

      {MOSTRAR_LOTES && lotes.length > 0 && (
        <section className="card lotes">
          <header><span className="lbl">lotes já analisados · abrem na hora</span></header>
          <div className="body">
            {lotes.map((l) => (
              <button key={l.chave} className="lote" onClick={() => abrirLote(l)} disabled={Boolean(abrindo)} title={l.dir}>
                <div>
                  <b>{l.nome}</b>
                  <span className="fine mono">{l.dir}</span>
                </div>
                <span className="fine nums">
                  {(l.linhas ?? 0).toLocaleString('pt-BR')} linhas · {l.arquivos} arquivos ·{' '}
                  <b className="danger">{(l.com_falha ?? 0).toLocaleString('pt-BR')}</b> de {(l.sessoes ?? 0).toLocaleString('pt-BR')} sessões com falha
                </span>
                <span className="abrir">{abrindo === l.chave ? 'abrindo…' : 'abrir'}</span>
              </button>
            ))}
          </div>
        </section>
      )}

      <div className="fontes">
        <section className="card">
          <header><span className="lbl">arquivos de log</span></header>
          <div className="body">
            <div
              className={`drop ${drag ? 'on' : ''}`}
              onDragOver={(e) => { e.preventDefault(); setDrag(true); }}
              onDragLeave={() => setDrag(false)}
              onDrop={(e) => { e.preventDefault(); setDrag(false); addFiles(e.dataTransfer.files); }}
              onClick={() => input.current?.click()}
            >
              <input ref={input} type="file" multiple hidden accept=".txt,.log,.csv,.zip" onChange={(e) => addFiles(e.target.files)} />
              <b>arraste os arquivos de log aqui</b>
              <span className="fine">.txt · .log · .csv · .zip — vários de uma vez, sem limite de tamanho. Zips são expandidos no servidor (subpastas e zip dentro de zip incluídos).</span>
            </div>

            {files.length > 0 && (
              <>
                <div className="filelist">
                  {files.slice(0, 8).map((f) => (
                    <div key={f.name + f.size} className="file">
                      <span className="mono">{f.name}</span>
                      <span className="dim">{mb(f.size)}</span>
                    </div>
                  ))}
                  {files.length > 8 && <div className="fine">… e mais {files.length - 8} arquivos</div>}
                </div>
                <div className="row between">
                  <span className="fine"><b className="num">{files.length}</b> arquivos · <b className="num">{mb(total)}</b></span>
                  <button className="btn-sm" onClick={() => setFiles([])}>limpar</button>
                </div>
              </>
            )}

            {prog && (
              <div className="pbar" title={`${mb(prog.loaded)} de ${mb(prog.total)}`}>
                <i style={{ width: `${Math.round((prog.loaded / prog.total) * 100)}%` }} />
                <span>{Math.round((prog.loaded / prog.total) * 100)}% · {mb(prog.loaded)}</span>
              </div>
            )}

            <button className="btn-primary" style={{ width: '100%' }} disabled={!files.length || busy} onClick={sendFiles}>
              {busy === 'upload' ? 'enviando…' : `Analisar ${files.length || ''} arquivo${files.length === 1 ? '' : 's'}`}
            </button>
          </div>
        </section>

      </div>

      </div>
    </div>
  );
}
