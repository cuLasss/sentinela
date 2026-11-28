import { useCallback, useEffect, useState } from 'react';
import * as api from './lib/api.js';
import { Brand, Icon } from './components/ui.jsx';
import Home from './components/Home.jsx';
import AnalysisPage from './components/AnalysisPage.jsx';
import LabView from './components/LabView.jsx';

/** Rota minima por hash: "#/analise/an_xxx" sobrevive a um recarregamento; "#/ao-vivo" e o laboratorio. */
const parseHash = () => {
  if (/^#\/ao-vivo\b/.test(window.location.hash)) return { view: 'lab' };
  const m = /^#\/analise\/(an_[0-9a-f]+)/.exec(window.location.hash);
  return m ? { view: 'analise', id: m[1] } : { view: 'inicio' };
};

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
    window.location.hash = next.view === 'analise' ? `/analise/${next.id}` : next.view === 'lab' ? '/ao-vivo' : '/';
    setRoute(next);
    window.scrollTo({ top: 0 });
  }, []);

  const notify = useCallback((message) => setToast(String(message?.message ?? message)), []);

  return (
    <>
      <a className="skip-link" href="#conteudo">
        Pular para o conteúdo
      </a>
      <header className="topbar">
        <div className="container topbar-inner">
          <Brand onClick={() => go({ view: 'inicio' })} />
          {route.view === 'analise' && title && (
            <nav className="crumb" aria-label="Você está em">
              <Icon name="chevron" size={16} />
              <strong title={title}>{title}</strong>
            </nav>
          )}
          <span className="spacer" />
          {route.view !== 'lab' && (
            <button type="button" className="btn btn-ghost live-link" onClick={() => go({ view: 'lab' })}>
              <span className="live-dot" aria-hidden="true" /> Ao vivo
            </button>
          )}
          {route.view === 'analise' && (
            <button type="button" className="btn btn-ghost hide-sm" onClick={() => go({ view: 'inicio' })}>
              <Icon name="plus" /> Nova análise
            </button>
          )}
          <button type="button" className="btn btn-ghost icon-btn" onClick={toggleTheme} aria-label={theme === 'dark' ? 'Usar tema claro' : 'Usar tema escuro'} title={theme === 'dark' ? 'Tema claro' : 'Tema escuro'}>
            <Icon name={theme === 'dark' ? 'sun' : 'moon'} />
          </button>
        </div>
      </header>

      <main id="conteudo" tabIndex={-1} style={{ outline: 'none' }}>
        {route.view === 'inicio' ? (
          <Home config={config} onOpen={(id) => go({ view: 'analise', id })} onLive={() => go({ view: 'lab' })} notify={notify} />
        ) : route.view === 'lab' ? (
          <LabView onOpen={(id) => go({ view: 'analise', id })} notify={notify} />
        ) : (
          <AnalysisPage key={route.id} id={route.id} config={config} onHome={() => go({ view: 'inicio' })} notify={notify} onTitle={setTitle} />
        )}
      </main>

      <footer className="footer">
        <div className="container">
          <span>Sentinela · detecção e investigação de incidentes em logs · código aberto (MIT)</span>
          <span>
            Logs de demonstração 100% sintéticos ·{' '}
            <a href="https://github.com/cuLasss/sentinela" target="_blank" rel="noopener noreferrer">
              código no GitHub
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
