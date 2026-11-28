import { lazy, Suspense, useCallback, useEffect, useState } from 'react';
import * as api from './lib/api.js';
import { Brand, Icon, Spinner } from './components/ui.jsx';
import Landing from './components/landing/Landing.jsx';

// so a apresentacao vem no primeiro carregamento; o resto chega quando alguem abre
const Home = lazy(() => import('./components/Home.jsx'));
const AnalysisPage = lazy(() => import('./components/AnalysisPage.jsx'));
const LabView = lazy(() => import('./components/LabView.jsx'));
const SharedResult = lazy(() => import('./components/SharedResult.jsx'));

/**
 * Rota minima por hash: "#/analise/an_xxx" sobrevive a um recarregamento;
 * "#/ao-vivo" e o laboratorio; "#/analisar" a ferramenta; "#/resultado/<link>"
 * um resultado compartilhado (o conteudo vem no proprio link, depois do #, que
 * o navegador nem manda ao servidor ao abrir a pagina).
 */
const parseHash = () => {
  const h = window.location.hash;
  if (/^#\/ao-vivo\b/.test(h)) return { view: 'lab' };
  if (/^#\/analisar\b/.test(h)) return { view: 'ferramenta' };
  if (/^#\/sobre\b/.test(h)) return { view: 'sobre' };
  const r = /^#\/resultado\/([\w.-]+)/.exec(h);
  if (r) return { view: 'resultado', token: r[1] };
  const m = /^#\/analise\/(an_[0-9a-f]+)/.exec(h);
  return m ? { view: 'analise', id: m[1] } : { view: 'inicio' };
};

const HASH = { inicio: '/', ferramenta: '/analisar', lab: '/ao-vivo', sobre: '/sobre' };

function useTheme() {
  const [theme, setTheme] = useState(() => {
    try {
      return localStorage.getItem('sentinela:tema') || (window.matchMedia?.('(prefers-color-scheme: light)').matches ? 'light' : 'dark');
    } catch {
      return 'dark';
    }
  });
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem('sentinela:tema', theme);
    } catch {
      /* navegacao privada */
    }
  }, [theme]);
  return [theme, () => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))];
}

/** O topo fica transparente enquanto a apresentacao mostra a chuva de log. */
function useOverHero(active) {
  const [over, setOver] = useState(active);
  useEffect(() => {
    if (!active) return setOver(false);
    const on = () => setOver(window.scrollY < 40);
    on();
    window.addEventListener('scroll', on, { passive: true });
    return () => window.removeEventListener('scroll', on);
  }, [active]);
  return over;
}

const Loading = () => (
  <div className="container page row" style={{ minHeight: '40vh', justifyContent: 'center' }}>
    <Spinner /> <span className="muted">Carregando…</span>
  </div>
);

export default function App() {
  const [route, setRoute] = useState(parseHash);
  const [config, setConfig] = useState(null);
  const [theme, toggleTheme] = useTheme();
  const [toast, setToast] = useState(null);
  const [title, setTitle] = useState(null);

  useEffect(() => {
    const on = () => setRoute(parseHash());
    window.addEventListener('hashchange', on);
    api.getConfig().then(setConfig).catch(() => setConfig({ public_demo: false, max_upload_mb: 50 }));
    return () => window.removeEventListener('hashchange', on);
  }, []);

  useEffect(() => {
    if (!toast) return undefined;
    const t = setTimeout(() => setToast(null), 7000);
    return () => clearTimeout(t);
  }, [toast]);

  const go = useCallback((next) => {
    window.location.hash = next.view === 'analise' ? `/analise/${next.id}` : HASH[next.view] ?? '/';
    setRoute(next);
    window.scrollTo({ top: 0 });
  }, []);

  const notify = useCallback((message) => setToast(String(message?.message ?? message)), []);

  // instalado (modo vigia, uso privado), o inicio e a ferramenta; na demonstracao publica, a apresentacao
  const landing = route.view === 'sobre' || (route.view === 'inicio' && config?.public_demo === true);
  const tool = route.view === 'ferramenta' || (route.view === 'inicio' && config && !config.public_demo);
  const overHero = useOverHero(landing);
  const toLab = () => go({ view: 'lab' });
  const toTool = () => go({ view: 'ferramenta' });
  const toHome = () => go({ view: 'inicio' });

  let page;
  if (landing) page = <Landing onLive={toLab} onTool={toTool} notify={notify} />;
  else if (tool) page = <Home config={config} onOpen={(id) => go({ view: 'analise', id })} onLive={toLab} notify={notify} />;
  else if (route.view === 'lab') page = <LabView onOpen={(id) => go({ view: 'analise', id })} notify={notify} />;
  else if (route.view === 'resultado') page = <SharedResult token={route.token} onLive={toLab} onHome={toHome} />;
  else if (route.view === 'analise') page = <AnalysisPage key={route.id} id={route.id} config={config} onHome={toTool} notify={notify} onTitle={setTitle} />;
  else page = <Loading />; // a configuracao ainda nao chegou: nada de piscar a pagina errada

  return (
    <>
      <a className="skip-link" href="#conteudo">
        Pular para o conteúdo
      </a>
      <header className={`topbar${overHero ? ' over-hero' : ''}`}>
        <div className="container topbar-inner">
          <Brand onClick={toHome} />
          {route.view === 'analise' && title && (
            <nav className="crumb" aria-label="Você está em">
              <Icon name="chevron" size={16} />
              <strong title={title}>{title}</strong>
            </nav>
          )}
          <span className="spacer" />
          {landing && (
            <button type="button" className="btn btn-ghost hide-sm" onClick={toTool}>
              <Icon name="upload" /> Analisar logs
            </button>
          )}
          {route.view !== 'lab' && (
            <button type="button" className="btn btn-ghost live-link" onClick={toLab}>
              <span className="live-dot" aria-hidden="true" /> Ao vivo
            </button>
          )}
          {route.view === 'analise' && (
            <button type="button" className="btn btn-ghost hide-sm" onClick={toTool}>
              <Icon name="plus" /> Nova análise
            </button>
          )}
          <button type="button" className="btn btn-ghost icon-btn" onClick={toggleTheme} aria-label={theme === 'dark' ? 'Usar tema claro' : 'Usar tema escuro'} title={theme === 'dark' ? 'Tema claro' : 'Tema escuro'}>
            <Icon name={theme === 'dark' ? 'sun' : 'moon'} />
          </button>
        </div>
      </header>

      <main id="conteudo" tabIndex={-1} style={{ outline: 'none' }}>
        <Suspense fallback={<Loading />}>{page}</Suspense>
      </main>

      <footer className="footer">
        <div className="container">
          <span>Sentinela · detecção e investigação de incidentes em logs · código aberto (MIT)</span>
          <span>Feito em Barbacena/MG pelo time Error 404 · Hack Brasil 2026</span>
          <span>
            Logs de demonstração 100% sintéticos ·{' '}
            <a href="https://github.com/cuLasss/sentinela" target="_blank" rel="noopener noreferrer">
              código no GitHub
            </a>{' '}
            ·{' '}
            <a href="/.well-known/security.txt" target="_blank" rel="noopener noreferrer">
              reportar falha
            </a>
          </span>
        </div>
      </footer>

      {toast && (
        <div className="toast" role="alert">
          <Icon name="alert" size={18} />
          <span style={{ flex: 1 }}>{toast}</span>
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => setToast(null)} aria-label="Fechar aviso">
            <Icon name="x" />
          </button>
        </div>
      )}
    </>
  );
}
