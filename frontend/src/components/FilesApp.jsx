import { useEffect, useState } from 'react';
import * as api from '../lib/api.js';
import Upload from './Upload.jsx';
import Funnel from './Funnel.jsx';
import Sessions from './Sessions.jsx';
import Caso from './Caso.jsx';
import Report from './Report.jsx';
import RawViewer from './RawViewer.jsx';
import Graph from './Graph.jsx';
import ProviderCard from './ProviderCard.jsx';
import Memoria from './Memoria.jsx';
import AnalysisChat from './AnalysisChat.jsx';
import Brand from './Brand.jsx';

const n = (v) => (v ?? 0).toLocaleString('pt-BR');
const mb = (b) => `${(b / 1048576).toFixed(0)} MB`;

/**
 * Modo "arquivos" — as cinco telas do SDD §11 em cima do mesmo shell do
 * coletor SSH: fontes · funil · sessoes (+caso) · relatorio · chat.
 * A evidencia crua e um modal acessivel de qualquer tela.
 */
export default function FilesApp({ onHome }) {
  const [analysis, setAnalysis] = useState(null);
  const [funnel, setFunnel] = useState(null);
  const [aba, setAba] = useState('fontes');
  const [sel, setSel] = useState(null);
  const [ai, setAi] = useState(null);
  const [raw, setRaw] = useState(null);
  const [report, setReport] = useState(null);
  const [autoStart, setAutoStart] = useState(false); // "Verificar falhas" no Caso dispara o relatorio sozinho
  const [error, setError] = useState(null);

  // polling enquanto processa; ao ficar pronta, carrega o funil e muda de tela
  useEffect(() => {
    if (!analysis || !['receiving', 'processing'].includes(analysis.status)) return;
    const t = setInterval(async () => {
      try {
        const r = await api.getAnalysis(analysis.id);
        setAnalysis(r.analysis);
        if (r.analysis.status === 'ready') {
          const f = await api.getFunnel(analysis.id);
          setFunnel(f);
          setAba('funil');
        } else if (r.analysis.status === 'error') setError(r.analysis.error);
      } catch (e) {
        setError(e.message);
      }
    }, 500);
    return () => clearInterval(t);
  }, [analysis?.id, analysis?.status]);

  // porta B ao vivo: enquanto a pasta e monitorada, acompanha e recarrega o que
  // mudou — funil, lista de sessoes e relatorio (o antigo descrevia outro lote)
  useEffect(() => {
    if (!analysis?.watch) return;
    const t = setInterval(async () => {
      try {
        const r = await api.getAnalysis(analysis.id);
        const changed = r.analysis.updated_at !== analysis.updated_at;
        setAnalysis(r.analysis);
        if (changed) {
          setFunnel(await api.getFunnel(analysis.id));
          setSel(null);
          setReport(null);
        }
      } catch {
        /* proxima volta */
      }
    }, 2000);
    return () => clearInterval(t);
  }, [analysis?.id, analysis?.watch?.started_at, analysis?.updated_at]);

  async function toggleWatch() {
    try {
      const r = analysis.watch ? await api.stopWatch(analysis.id) : await api.startWatch(analysis.id, 5000);
      const a = await api.getAnalysis(analysis.id);
      setAnalysis(a.analysis);
      if (r?.error) setError(r.error);
    } catch (e) {
      setError(e.message);
    }
  }

  function reset() {
    if (analysis) api.deleteAnalysis(analysis.id).catch(() => {});
    setAnalysis(null);
    setFunnel(null);
    setSel(null);
    setAi(null);
    setReport(null);
    setAba('fontes');
  }

  const ready = analysis?.status === 'ready';
  const p = analysis?.progress;
  const abas = [
    { id: 'fontes', rotulo: 'Fontes', n: analysis?.files?.length },
    { id: 'funil', rotulo: 'Funil', n: funnel?.failure_modes?.length, off: !ready },
    { id: 'grafo', rotulo: 'Grafo', n: funnel?.topology?.nodes?.length, off: !ready },
    { id: 'sessoes', rotulo: 'Sessões', n: funnel?.funnel?.by_verdict?.falha, off: !ready },
    { id: 'caso', rotulo: 'Caso', off: !sel },
    { id: 'relatorio', rotulo: 'Relatório', off: !ready },
    // memoria de casos (SDD §17): o numero e quantos precedentes ja entraram no prompt
    { id: 'chat', rotulo: 'Chat com IA', off: !ready },
    { id: 'memoria', rotulo: 'Memória', n: analysis?.precedents || null, off: !ready },
  ];

  return (
    <div className="app">
      <aside className="rail">
        <Brand tagline="causa raiz" />

        <div className="host">
          <div className="host-top">
            <span className="live">
              <i className={`dot ${ready ? 'on' : analysis ? 'busy' : 'off'}`} />
              {analysis ? analysis.name : 'nova análise'}
            </span>
            <button className="btn-sm btn-danger" onClick={analysis ? reset : onHome} title={analysis ? 'descartar análise' : 'voltar'}>
              {analysis ? 'nova' : 'voltar'}
            </button>
          </div>
          {analysis && (
            <>
              <div className="host-sub">
                {n(analysis.files.length)} arquivos · {mb(p.bytes)} · {analysis.format ?? ''}
              </div>
              <div className="host-meta">
                {analysis.status === 'processing' && `${p.files_done}/${p.files_total} · ${n(p.lines)} linhas`}
                {analysis.status === 'receiving' && 'recebendo…'}
                {ready && `${n(p.lines)} linhas em ${(p.elapsed_ms / 1000).toFixed(1)} s`}
                {analysis.status === 'error' && <span className="danger">erro</span>}
              </div>
              {analysis.watch && (
                <div className="host-meta live-meta" title={`a cada ${analysis.watch.interval_ms / 1000} s · ${analysis.watch.runs} re-análises`}>
                  <i className={`dot ${analysis.watch.running ? 'busy' : 'on'}`} /> ao vivo · atualizado {analysis.watch.last_change?.slice(11, 19) ?? '—'}
                  {analysis.watch.error && <span className="danger"> · {analysis.watch.error}</span>}
                </div>
              )}
              {analysis.status === 'processing' && (
                <div className="pbar slim"><i style={{ width: `${Math.round((p.files_done / Math.max(1, p.files_total)) * 100)}%` }} /></div>
              )}
            </>
          )}
        </div>

        <nav className="nav">
          {abas.map((a) => (
            <button key={a.id} className={aba === a.id ? 'on' : ''} disabled={a.off} onClick={() => setAba(a.id)}>
              {a.rotulo}
              {a.n != null && <span className="num">{a.n}</span>}
            </button>
          ))}
        </nav>

        {ready && (
          <div className="rail-foot">
            <ProviderCard
              sessionId={analysis.id}
              active={ai}
              onSubmitKey={(cfg) => api.setAnalysisKey(analysis.id, cfg)}
              onActivate={(cfg, spec) => setAi({ label: spec?.label ?? cfg.provider, model: cfg.model, supportsCaching: spec?.supportsCaching ?? false })}
              onDeactivate={() => { setAi(null); api.clearAnalysisKey(analysis.id).catch(() => {}); }}
            />
          </div>
        )}
      </aside>

      <main className="main">
        {error && <div style={{ padding: '10px var(--gut) 0' }}><div className="note err">{error}</div></div>}

        {aba === 'fontes' && !analysis && <Upload onCreated={(a) => { setAnalysis(a); setError(null); }} />}
        {aba === 'fontes' && analysis && (
          <div className="tab-full">
            <div className="card" style={{ margin: 'var(--gut)' }}>
              <header className="row between">
                <span className="lbl">fontes desta análise{analysis.source_dir ? ` · ${analysis.source_dir}` : ''}</span>
                {analysis.source_dir && ready && (
                  <button className={`btn-sm ${analysis.watch ? 'on' : ''}`} onClick={toggleWatch}>
                    {analysis.watch ? 'parar de monitorar' : 'monitorar pasta (ao vivo)'}
                  </button>
                )}
              </header>
              <div className="body">
                {analysis.source_dir && (
                  <p className="fine" style={{ marginBottom: 10 }}>
                    Monitorar = a cada 5 s a pasta é comparada; arquivo novo ou que cresceu dispara uma re-análise silenciosa e a tela se atualiza. É por aqui que o gerador de log entra.
                  </p>
                )}
                <div className="filelist tall">
                  {analysis.files.map((f) => (
                    <div key={f.name} className="file"><span className="mono">{f.name}</span><span className="dim">{mb(f.bytes)}</span></div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}

        {aba === 'funil' && <Funnel analysis={analysis} funnel={funnel} onOpenSession={(sid) => { setSel(sid); setAba('caso'); }} />}

        {aba === 'grafo' && <Graph topology={funnel?.topology} onEvidence={setRaw} />}

        {aba === 'sessoes' && <Sessions analysisId={analysis.id} version={analysis.updated_at} onOpen={(sid) => { setSel(sid); setAba('caso'); }} />}

        {aba === 'caso' && sel && (
          <Caso
            analysisId={analysis.id}
            sessionId={sel}
            funnel={funnel}
            ai={ai}
            onEvidence={setRaw}
            onVerify={() => { setAutoStart(true); setAba('relatorio'); }}
          />
        )}
        {aba === 'caso' && !sel && <p className="dim" style={{ padding: 'var(--gut)' }}>Escolha uma sessão na aba Sessões.</p>}

        {aba === 'relatorio' && (
          <div className="tab-chat">
            <div className="chat-col">
              {/* releitura da analise ao fim do relatorio: `hasReport`, `precedents` e
                  `saved_case` mudam no backend e a aba Memoria depende deles */}
              <Report
                analysisId={analysis.id}
                ai={ai}
                onEvidence={setRaw}
                autoStart={autoStart}
                onAutoStarted={() => setAutoStart(false)}
                onReport={(r) => {
                  setReport(r);
                  api.getAnalysis(analysis.id).then((x) => setAnalysis(x.analysis)).catch(() => {});
                }}
              />
            </div>
            <aside className="chat-cfg">
              <div className="bloco">
                <h3>como ler</h3>
                <ul className="mini">
                  <li className="dim"><span>Toda afirmação cita <b>ev_00000</b>. Clique para abrir a linha crua.</span></li>
                  <li className="dim"><span>Hipóteses rivais ficam visíveis. Confiança é limitada pela cobertura de evidência.</span></li>
                  <li className="dim"><span>O revisor lista no fim o que removeu e por quê.</span></li>
                </ul>
              </div>
              {analysis.precedents > 0 && (
                <div className="bloco">
                  <h3>memória de casos</h3>
                  <ul className="mini">
                    <li className="dim"><span>{analysis.precedents} caso(s) anterior(es) parecido(s) entraram no contexto como precedente.</span></li>
                    <li className="dim"><span>Precedente orienta hipótese; <b>não</b> substitui evidência deste lote.</span></li>
                  </ul>
                  <button className="btn-sm" style={{ marginTop: 8 }} onClick={() => setAba('memoria')}>ver na aba Memória</button>
                </div>
              )}
              {funnel?.gaps?.length > 0 && (
                <div className="bloco">
                  <h3>lacunas declaradas</h3>
                  <ul className="mini">{funnel.gaps.map((g, i) => <li key={i} className="dim" title={g}><span>{g}</span></li>)}</ul>
                </div>
              )}
            </aside>
          </div>
        )}

        {aba === 'chat' && (
          <div className="tab-chat">
            <div className="chat-col">
              <AnalysisChat analysisId={analysis.id} funnel={funnel} ai={ai} onEvidence={setRaw} />
            </div>
            <aside className="chat-cfg">
              <ProviderCard
                sessionId={analysis.id}
                active={ai}
                onSubmitKey={(cfg) => api.setAnalysisKey(analysis.id, cfg)}
                onActivate={(cfg, spec) => setAi({ label: spec?.label ?? cfg.provider, model: cfg.model, supportsCaching: spec?.supportsCaching ?? false })}
                onDeactivate={() => { setAi(null); api.clearAnalysisKey(analysis.id).catch(() => {}); }}
              />
              <div className="bloco">
                <h3>o que a IA enxerga</h3>
                <ul className="mini">
                  <li className="dim"><span>~{n(analysis.tokens_estimate)} tokens: funil, assinaturas, modos de falha, handshake, grafo e <b>produção</b>.</span></li>
                  <li className="dim"><span>Contagens vêm do índice, contadas em código — não da amostra.</span></li>
                  <li className="dim"><span>Toda afirmação cita <b>ev_00000</b>; clique para abrir a linha crua.</span></li>
                </ul>
              </div>
              {funnel?.funnel?.producao?.liberadas > 0 && (
                <div className="bloco">
                  <h3>produção no lote</h3>
                  <ul className="mini">
                    <li><span>peças liberadas</span><span className="num">{n(funnel.funnel.producao.liberadas)}</span></li>
                    <li><span>desenhos distintos</span><span className="num">{n(funnel.funnel.producao.pecas?.length)}</span></li>
                    <li><span>peças/hora ativa</span><span className="num">{n(funnel.funnel.producao.media_por_hora_ativa)}</span></li>
                    {funnel.funnel.producao.status_resultado?.Scrap ? (
                      <li><span>operações Scrap</span><span className="num danger">{n(funnel.funnel.producao.status_resultado.Scrap)}</span></li>
                    ) : null}
                  </ul>
                </div>
              )}
            </aside>
          </div>
        )}

        {aba === 'memoria' && (
          <Memoria
            analysis={analysis}
            onSaved={() => api.getAnalysis(analysis.id).then((r) => setAnalysis(r.analysis)).catch(() => {})}
          />
        )}
      </main>

      {raw && <RawViewer analysisId={analysis.id} target={raw} onClose={() => setRaw(null)} />}
    </div>
  );
}
