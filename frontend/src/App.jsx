import { useEffect, useRef, useState } from 'react';
import * as api from './lib/api.js';
import ConnectForm from './components/ConnectForm.jsx';
import Rail from './components/Rail.jsx';
import TabServidor from './components/TabServidor.jsx';
import TabIndice from './components/TabIndice.jsx';
import WindowPicker from './components/WindowPicker.jsx';
import ProviderCard from './components/ProviderCard.jsx';
import Evidence from './components/Evidence.jsx';
import Chat from './components/Chat.jsx';
import SourcePicker from './components/SourcePicker.jsx';
import Report from './components/Report.jsx';
import FilesApp from './components/FilesApp.jsx';
import Brand from './components/Brand.jsx';

const KEEP = 40;
const push = (arr = [], v) => [...arr, v].slice(-KEEP);
const n = (v) => (v ?? 0).toLocaleString('pt-BR');
const RANK = { emerg: 0, alert: 1, crit: 2, err: 3 };
// pulso da sonda de mudanca. 2 s da sensacao de tempo real e custa ~150 ms de
// SSH; a coleta cara so acontece quando a assinatura muda.
const PULSO_MS = 2000;

/**
 * Duas portas de entrada, mesmo pipeline (SDD §3):
 *   arquivos  — upload ou pasta no servidor (Trilha A)
 *   servidor  — coleta ao vivo por SSH (o coletor original)
 * A escolha e a primeira tela; depois cada modo tem o seu shell.
 */
function Home({ onPick }) {
  return (
    <div className="app solo">
      <div className="home">
        <Brand variant="hero" tagline="análise de causa raiz em logs" />
        <p className="fine">De 1,4 milhão de linhas a uma decisão com evidência. Escolha por onde o log entra:</p>
        <div className="home-grid">
          <button className="home-card" onClick={() => onPick('files')}>
            <span className="lbl">porta A</span>
            <b>Arquivos de log</b>
            <span className="fine">Upload de .txt · .log · .csv · .zip — vários e grandes. Para um incidente específico, com relatório e evidência.</span>
          </button>
          <button className="home-card" onClick={() => onPick('ssh')}>
            <span className="lbl">porta B</span>
            <b>Servidor ao vivo</b>
            <span className="fine">Conecta por SSH, escolhe a pasta de logs e acompanha ao vivo — nada instalado no alvo.</span>
          </button>
        </div>
      </div>
    </div>
  );
}

export default function App() {
  const [mode, setMode] = useState('home');
  const [session, setSession] = useState(null);
  const [metrics, setMetrics] = useState(null);
  const [history, setHistory] = useState({ mem: [], swap: [], cpu: [], disk: {} });
  const [live, setLive] = useState(false);
  const [bundle, setBundle] = useState(null);
  const [ai, setAi] = useState(null);
  const [focus, setFocus] = useState([]);
  const [aba, setAba] = useState('servidor');
  const [busy, setBusy] = useState(null);
  const [error, setError] = useState(null);
  const [warning, setWarning] = useState(null);
  const [fontes, setFontes] = useState([]); // sourceIds; vazio = todas
  const [aoVivo, setAoVivo] = useState(null); // { seconds, window } — recoleta periodica
  const [ultimaColeta, setUltimaColeta] = useState(null);
  const [estadoVivo, setEstadoVivo] = useState(null); // vigiando | coletando
  const [liveErro, setLiveErro] = useState(null);
  const hist = useRef(history);
  const coletando = useRef(false);

  useEffect(() => {
    if (!session) return;
    setLive(true);
    const stop = api.watchMetrics(session.id, {
      onMetrics: (m) => {
        setMetrics(m);
        setLive(true);
        const h = hist.current;
        const disk = { ...h.disk };
        for (const d of m.disks ?? []) disk[d.mount] = push(disk[d.mount], d.used_pct);
        hist.current = {
          mem: push(h.mem, m.mem_used_pct),
          swap: push(h.swap, m.swap_total_kb ? (m.swap_used_kb / m.swap_total_kb) * 100 : 0),
          cpu: push(h.cpu, m.cpu_used_pct ?? 0),
          disk,
        };
        setHistory(hist.current);
      },
      onError: () => setLive(false),
    });
    return () => {
      stop();
      setLive(false);
    };
  }, [session?.id]);

  async function connect(creds) {
    setBusy('connect');
    setError(null);
    setWarning(null);
    try {
      const res = await api.connect(creds);
      setSession(res.session);
      if (res.warning) setWarning(res.warning);
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(null);
    }
  }

  async function disconnect() {
    if (session) await api.disconnect(session.id).catch(() => {});
    setSession(null);
    setMetrics(null);
    setBundle(null);
    setAi(null);
    setAba('servidor');
    hist.current = { mem: [], swap: [], cpu: [], disk: {} };
    setHistory(hist.current);
    setMode('home');
  }

  async function collect(win, { silencioso = false } = {}) {
    if (coletando.current) return; // laco ao vivo nao empilha coleta em cima de coleta
    coletando.current = true;
    if (!silencioso) setBusy('collect');
    setError(null);
    try {
      const res = await api.buildBundle(session.id, { ...win, sourceIds: fontes.length ? fontes : undefined });
      setBundle(res.bundle);
      setUltimaColeta(new Date());
      if (!silencioso) {
        setFocus([]);
        // coletou: leva para onde o dado acabou de aparecer
        if (aba === 'servidor' || aba === 'fontes') setAba('eventos');
      }
    } catch (e) {
      setError(e.message);
    } finally {
      coletando.current = false;
      if (!silencioso) setBusy(null);
    }
  }

  /**
   * Monitoramento ao vivo — sem minutagem, dirigido por MUDANCA.
   *
   * A cada PULSO o front pergunta ao servidor uma assinatura barata do estado
   * das fontes (tamanho + mtime; ~150 ms). Se a assinatura mudou, recoleta a
   * janela; se nao mudou, nao gasta nada. E isso que torna o ao vivo preciso
   * sem afogar o host: o ritmo passa a ser o do servidor, nao o de um contador.
   *
   * Mora aqui, no App, entao sobrevive a recoleta manual, troca de aba e troca
   * de fonte — o que morre e a analise de UMA janela, nao a assinatura.
   */
  useEffect(() => {
    if (!session || !aoVivo) return;
    let vivo = true;
    let assinatura = null;
    let timer = null;

    const passo = async () => {
      if (!vivo) return;
      try {
        const r = await api.probeSources(session.id, fontes.length ? fontes : undefined);
        if (!vivo) return;
        if (r.signature !== assinatura) {
          const primeira = assinatura === null;
          assinatura = r.signature;
          // na primeira volta coleta de qualquer jeito (e o "ligar" do operador)
          setEstadoVivo('coletando');
          await collect(aoVivo.window, { silencioso: !primeira || Boolean(bundle) });
        }
        setLiveErro(null);
      } catch (e) {
        // servidor caiu ou sessao expirou: mostra e continua tentando
        if (vivo) setLiveErro(e.message);
      } finally {
        if (vivo) {
          setEstadoVivo('vigiando');
          timer = setTimeout(passo, PULSO_MS);
        }
      }
    };
    passo();

    return () => {
      vivo = false;
      clearTimeout(timer);
      setEstadoVivo(null);
    };
  }, [session?.id, aoVivo, fontes.join(',')]);

  if (mode === 'home') return <Home onPick={setMode} />;
  if (mode === 'files') return <FilesApp onHome={() => setMode('home')} />;

  if (!session) {
    return (
      <div className="app solo">
        <ConnectForm onConnect={connect} busy={busy === 'connect'} error={error} />
        <button className="btn-sm home-back" onClick={() => setMode('home')}>← voltar</button>
      </div>
    );
  }

  const fp = session.fingerprint;
  const r = bundle?.reduction;
  const ix = bundle?.index;
  const novos = bundle?.events.filter((e) => e.baseline_count === 0).length ?? 0;
  const graves = bundle?.events.filter((e) => RANK[e.severity] !== undefined).length ?? 0;

  const abas = [
    { id: 'servidor', rotulo: 'Servidor' },
    { id: 'fontes', rotulo: 'Fontes', n: fontes.length || session.sources?.length },
    { id: 'eventos', rotulo: 'Eventos', n: bundle?.events.length },
    { id: 'visitantes', rotulo: 'Visitantes', n: ix?.totais.visitantes },
    { id: 'sessoes', rotulo: 'Sessões', n: ix?.totais.sessoes },
    { id: 'rotas', rotulo: 'Rotas', n: ix?.totais.rotas },
    { id: 'relatorio', rotulo: 'Relatório', off: !bundle },
    { id: 'chat', rotulo: 'Chat com IA' },
  ];

  return (
    <div className="app">
      <Rail session={session} live={live} abas={abas} aba={aba} onAba={setAba} onDisconnect={disconnect} />

      <main className="main">
        {fp && (
          <WindowPicker
            timezone={fp.timezone}
            utcOffsetMin={fp.utc_offset_min ?? 0}
            onCollect={collect}
            busy={busy === 'collect'}
            active={Boolean(bundle)}
            fontes={fontes.length || (session.sources?.length ?? 0)}
            live={aoVivo}
            onLive={setAoVivo}
            ultimaColeta={ultimaColeta}
            estado={estadoVivo}
          />
        )}

        {r && (
          <div className="funnel">
            <div className="fstat"><b className="num">{n(r.total_lines_scanned)}</b><span className="lbl">linhas</span></div>
            <div className="fstat"><b className="num">{n(r.total_events_out)}</b><span className="lbl">eventos</span></div>
            <div className="fstat hero"><b className="num">{r.compression_ratio}×</b><span className="lbl">redução</span></div>
            <div className="fstat alert"><b className="num">{n(novos)}</b><span className="lbl">novos</span></div>
            <div className="fstat danger"><b className="num">{n(graves)}</b><span className="lbl">≥ err</span></div>
            <div className="fstat"><b className="num">{bundle.sources.length}</b><span className="lbl">fontes</span></div>
          </div>
        )}

        {(error || warning) && (
          <div style={{ padding: '10px var(--gut) 0' }}>
            {error && <div className="note err">{error}</div>}
            {liveErro && <div className="note warn">ao vivo: {liveErro} — continuando a tentar</div>}
            {warning && <div className="note warn">{warning}</div>}
          </div>
        )}

        {aba === 'servidor' && <TabServidor session={session} metrics={metrics} history={history} />}

        {aba === 'fontes' && (
          <SourcePicker
            session={session}
            selected={fontes}
            onSelected={setFontes}
            onSourcesChanged={(sources) => setSession((s) => ({ ...s, sources }))}
          />
        )}

        {aba === 'eventos' && (
          <div className="tab-full">
            <Evidence
              bundle={bundle}
              timezone={fp?.timezone}
              utcOffsetMin={fp?.utc_offset_min ?? 0}
              focus={focus}
              onFocus={setFocus}
            />
          </div>
        )}

        {['visitantes', 'sessoes', 'rotas'].includes(aba) && <TabIndice bundle={bundle} tipo={aba} />}

        {aba === 'relatorio' && (
          <div className="tab-chat">
            <div className="chat-col">
              {/* a janela do bundle segue junto: o relatorio descreve o que foi
                  coletado, nao o que o servidor tem agora */}
              <Report
                analysisId={session.id}
                escopo="servidor"
                janela={bundle ? { from: bundle.window.from, to: bundle.window.to } : null}
                ai={ai}
              />
            </div>
            <aside className="chat-cfg">
              <ProviderCard
                sessionId={session.id}
                active={ai}
                onActivate={(cfg, spec) => setAi({ label: spec?.label ?? cfg.provider, model: cfg.model, supportsCaching: spec?.supportsCaching ?? false })}
                onDeactivate={() => { setAi(null); api.clearApiKey(session.id).catch(() => {}); }}
              />
              <div className="bloco">
                <h3>como ler</h3>
                <ul className="mini">
                  <li className="dim"><span>Os sete campos do desafio, sobre a janela coletada.</span></li>
                  <li className="dim"><span>O Revisor derruba o que não tem lastro no contexto.</span></li>
                  <li className="dim"><span>Exporte em PDF, Word ou Markdown pelo cabeçalho.</span></li>
                </ul>
              </div>
            </aside>
          </div>
        )}

        {aba === 'chat' && (
          <div className="tab-chat">
            <div className="chat-col">
              <Chat sessionId={session.id} bundle={bundle} ai={ai} focus={focus} />
            </div>
            <aside className="chat-cfg">
              <ProviderCard
                sessionId={session.id}
                active={ai}
                onActivate={(cfg, spec) =>
                  setAi({
                    label: spec?.label ?? cfg.provider,
                    model: cfg.model,
                    supportsCaching: spec?.supportsCaching ?? false,
                  })
                }
                onDeactivate={() => {
                  setAi(null);
                  api.clearApiKey(session.id).catch(() => {});
                }}
              />
              {r?.notes?.length > 0 && (
                <div className="bloco">
                  <h3>cobertura</h3>
                  <ul className="mini">
                    {r.notes.map((t, i) => (
                      <li key={i} className="dim" title={t}>
                        <span>{t}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </aside>
          </div>
        )}
      </main>
    </div>
  );
}
