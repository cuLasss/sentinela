import { Component, lazy, Suspense, useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { flushSync } from 'react-dom';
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
const hashOf = (r) => `#${r.view === 'analise' ? `/analise/${r.id}` : HASH[r.view] ?? '/'}`;
const routeKey = (r) => `${r.view}:${r.id ?? r.token ?? ''}`;

/**
 * Volta ao ponto onde a pessoa estava. A pagina pode ainda estar crescendo (conteudo
 * chegando), entao tenta por alguns quadros ate alcancar a altura guardada.
 */
function scrollBackTo(y) {
  let tries = 0;
  const step = () => {
    window.scrollTo(0, y);
    if (Math.abs(window.scrollY - y) > 2 && ++tries < 30) requestAnimationFrame(step);
  };
  step();
}
const TITLE = {
  inicio: 'Sentinela — descubra se o seu servidor foi invadido',
  sobre: 'Sentinela — descubra se o seu servidor foi invadido',
  ferramenta: 'Analisar logs — Sentinela',
  lab: 'Laboratório ao vivo — Sentinela',
};
const RELOADED = 'sentinela:recarregou';

/**
 * Rede de protecao das paginas carregadas sob demanda: se um pedaco do front nao
 * chega (rede, ou o site foi publicado de novo e a pagina aberta pede um arquivo
 * que nao existe mais), recarrega uma vez sozinho; se ainda assim falhar, mostra
 * um botao — nunca a tela em branco.
 */
class Boundary extends Component {
  constructor(props) {
    super(props);
    this.state = { err: null };
  }
  static getDerivedStateFromError(err) {
    return { err };
  }
  componentDidCatch(err) {
    if (!/dynamically imported module|Importing a module script failed|error loading dynamically|Failed to fetch/i.test(String(err?.message ?? err))) return;
    try {
      if (sessionStorage.getItem(RELOADED)) return;
      sessionStorage.setItem(RELOADED, '1');
      window.location.reload();
    } catch {
      /* sem sessionStorage: fica o botao */
    }
  }
  render() {
    if (!this.state.err) return this.props.children;
    return (
      <div className="container page">
        <div className="card card-pad stack" role="alert">
          <h1 className="section-title">Esta parte do site não carregou</h1>
          <p className="muted">Pode ter sido a rede, ou uma versão nova do Sentinela acabou de ser publicada.</p>
          <div>
            <button type="button" className="btn btn-primary" onClick={() => window.location.reload()}>
              Recarregar
            </button>
          </div>
        </div>
      </div>
    );
  }
}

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

/** Sentinela instalado: a chave de acesso que o instalador mostrou (fica em /etc/sentinela/sentinela.env). */
function Enter() {
  const [chave, setChave] = useState('');
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      await api.enter(chave);
      window.location.reload();
    } catch (x) {
      setErr(x.message);
      setBusy(false);
    }
  };
  return (
    <div className="container page">
      <form className="card card-pad stack enter" onSubmit={submit}>
        <h1 className="section-title">Entrar no Sentinela</h1>
        <p className="muted small">Este Sentinela lê os logs do servidor, então a tela pede a chave de acesso. O instalador mostrou a chave; ela também fica em /etc/sentinela/sentinela.env (SENTINELA_CHAVE).</p>
        <label className="field">
          <span>Chave de acesso</span>
          <input className="input" type="password" autoComplete="current-password" value={chave} onChange={(e) => setChave(e.target.value)} autoFocus />
        </label>
        {err && (
          <p className="small" role="alert" style={{ color: 'var(--crit)' }}>
            {err}
          </p>
        )}
        <div>
          <button type="submit" className="btn btn-primary" disabled={busy || !chave.trim()}>
            {busy ? <Spinner label="Entrando" /> : <Icon name="lock" />} Entrar
          </button>
        </div>
      </form>
    </div>
  );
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
  const [mustEnter, setMustEnter] = useState(false);
  // de onde cada pagina foi aberta (a analise pelo teste ou pelo laboratorio, o
  // laboratorio pelo inicio...): vira o "Voltar" do topo daquela pagina
  const backs = useRef(new Map());
  const routeRef = useRef(route);
  routeRef.current = route;
  // a altura de cada pagina quando a pessoa saiu dela: voltar (pelo botao do site ou
  // pelo do navegador) devolve ao mesmo ponto; ir para uma pagina nova comeca no topo
  const scrolls = useRef(new Map());
  const pendingY = useRef(null);
  // os hashchange que o proprio go() vai causar (chegam depois, um por troca)
  const ownHashes = useRef(new Set());

  useEffect(() => {
    // so endereco de rota ("#/...") muda de pagina; ancora dentro da pagina
    // ("#conteudo", o atalho de teclado) nao pode tirar ninguem do laboratorio
    const on = (e) => {
      const h = window.location.hash;
      if (h && h !== '#' && !h.startsWith('#/')) return;
      let arrived = h;
      try {
        arrived = new URL(e.newURL).hash;
      } catch {
        /* sem newURL: vale o endereco atual */
      }
      if (ownHashes.current.delete(arrived)) return;
      // voltar/avancar do navegador: guarda a altura de onde sai, devolve a de onde volta
      const cur = routeRef.current;
      const next = parseHash();
      if (routeKey(next) === routeKey(cur)) return;
      scrolls.current.set(routeKey(cur), window.scrollY);
      pendingY.current = scrolls.current.get(routeKey(next)) ?? 0;
      // a pagina nova monta ja, para a rolagem acertar antes do proximo quadro
      flushSync(() => setRoute(next));
    };
    window.addEventListener('hashchange', on);
    const enter = () => setMustEnter(true);
    window.addEventListener('sentinela:entrar', enter);
    api
      .getConfig()
      .then((c) => {
        setConfig(c);
        if (c.acesso?.exige && !c.acesso.liberado) setMustEnter(true);
      })
      .catch(() => setConfig({ public_demo: false, max_upload_mb: 50 }));
    // abriu bem: uma falha futura de carregamento pode recarregar sozinha de novo
    const t = setTimeout(() => {
      try {
        sessionStorage.removeItem(RELOADED);
      } catch {
        /* nada */
      }
    }, 10_000);
    return () => {
      window.removeEventListener('hashchange', on);
      window.removeEventListener('sentinela:entrar', enter);
      clearTimeout(t);
    };
  }, []);

  // troca de pagina: o foco vai para o conteudo novo (teclado e leitor de tela
  // nao ficam perdidos no topo) e a aba diz onde a pessoa esta
  const mainRef = useRef(null);
  const firstRoute = useRef(true);
  useEffect(() => {
    if (firstRoute.current) {
      firstRoute.current = false;
      return;
    }
    mainRef.current?.focus({ preventScroll: true });
  }, [route]);
  useEffect(() => {
    if (route.view === 'resultado') return; // a pagina do resultado poe o proprio titulo
    document.title = route.view === 'analise' ? `${title ?? 'Análise'} — Sentinela` : TITLE[route.view] ?? TITLE.inicio;
  }, [route, title]);

  useEffect(() => {
    if (!toast) return undefined;
    const t = setTimeout(() => setToast(null), 7000);
    return () => clearTimeout(t);
  }, [toast]);

  /**
   * Troca de pagina. `restore`: volta para a altura em que a pessoa estava naquela
   * pagina (o "Voltar"); sem ele, a pagina nova comeca no topo. `from`: a analise
   * aberta ganha um "Voltar" para a origem (rotulo e destino).
   */
  const go = useCallback((next, { restore = false, from = null } = {}) => {
    scrolls.current.set(routeKey(routeRef.current), window.scrollY);
    const hash = hashOf(next);
    if (window.location.hash !== hash) {
      ownHashes.current.add(hash);
      setTimeout(() => ownHashes.current.delete(hash), 1_000); // o evento chega antes disso
      window.location.hash = hash.slice(1);
      // a entrada nova da historia fica sabendo que a anterior e a origem: o "Voltar"
      // do site vira o voltar do navegador (sem empilhar mais uma entrada)
      if (from) {
        try {
          window.history.replaceState({ ...(window.history.state ?? {}), sentinelaVoltar: true }, '');
        } catch {
          /* sem historia: o "Voltar" navega normalmente */
        }
      }
    }
    if (from) backs.current.set(routeKey(next), from);
    else backs.current.delete(routeKey(next));
    setRoute(next);
    if (restore) pendingY.current = scrolls.current.get(routeKey(next)) ?? 0;
    else {
      pendingY.current = null;
      window.scrollTo(0, 0);
    }
  }, []);

  // a pagina nova ja esta na tela: devolve a rolagem guardada (antes de pintar)
  useLayoutEffect(() => {
    if (pendingY.current === null) return;
    const y = pendingY.current;
    pendingY.current = null;
    scrollBackTo(y);
  }, [route]);

  const notify = useCallback((message) => setToast(String(message?.message ?? message)), []);

  // instalado (modo vigia, uso privado), o inicio e a ferramenta; na demonstracao publica, a apresentacao
  const landing = route.view === 'sobre' || (route.view === 'inicio' && config?.public_demo === true);
  const tool = route.view === 'ferramenta' || (route.view === 'inicio' && config && !config.public_demo);
  const overHero = useOverHero(landing);
  // o laboratorio aberto de qualquer pagina ganha o "Voltar" para ela
  const BACK_LABEL = { inicio: landing ? 'Voltar ao início' : 'Voltar', sobre: 'Voltar ao início', analise: 'Voltar à análise', resultado: 'Voltar ao resultado' };
  const toLab = () => go({ view: 'lab' }, { from: { view: route.view, id: route.id, token: route.token, label: BACK_LABEL[route.view] ?? 'Voltar' } });
  const toTool = () => go({ view: 'ferramenta' });
  const toHome = () => go({ view: 'inicio' });
  // "Voltar" para a origem: mesma pagina, mesma altura, com o que estava la (o teste
  // e a rodada do laboratorio ficam guardados)
  const backHere = backs.current.get(routeKey(route)) ?? null;
  const goBack = () => {
    // a entrada anterior da historia e a origem: volta por ela (o voltar do navegador
    // depois continua coerente); senao, navega para a origem na altura guardada
    if (window.history.state?.sentinelaVoltar) window.history.back();
    else go({ view: backHere.view, id: backHere.id, token: backHere.token }, { restore: true });
  };

  let page;
  if (mustEnter) page = <Enter />;
  else if (landing) page = <Landing onLive={toLab} onTool={toTool} onOpen={(id, label = 'Voltar ao teste') => go({ view: 'analise', id }, { from: { view: route.view, label } })} notify={notify} />;
  else if (tool) page = <Home config={config} onOpen={(id) => go({ view: 'analise', id })} onLive={toLab} notify={notify} />;
  else if (route.view === 'lab') page = <LabView onOpen={(id) => go({ view: 'analise', id }, { from: { view: 'lab', label: 'Voltar ao laboratório' } })} notify={notify} />;
  else if (route.view === 'resultado') page = <SharedResult token={route.token} onLive={toLab} onHome={toHome} />;
  else if (route.view === 'analise') page = <AnalysisPage key={route.id} id={route.id} config={config} onHome={backHere ? goBack : toTool} homeLabel={backHere?.label} notify={notify} onTitle={setTitle} />;
  else page = <Loading />; // a configuracao ainda nao chegou: nada de piscar a pagina errada

  return (
    <>
      <a
        className="skip-link"
        href="#conteudo"
        onClick={(e) => {
          e.preventDefault();
          mainRef.current?.focus();
        }}
      >
        Pular para o conteúdo
      </a>
      <header className={`topbar${overHero ? ' over-hero' : ''}${backHere ? ' has-back' : ''}`}>
        <div className="container topbar-inner">
          <Brand onClick={toHome} />
          {backHere ? (
            <button type="button" className="btn btn-ghost back-btn" onClick={goBack} aria-label={backHere.label}>
              <Icon name="back" />
              <span className="back-long">{backHere.label}</span>
              <span className="back-short" aria-hidden="true">
                Voltar
              </span>
            </button>
          ) : (
            route.view === 'analise' &&
            title && (
              <nav className="crumb" aria-label="Você está em">
                <Icon name="chevron" size={16} />
                <strong title={title}>{title}</strong>
              </nav>
            )
          )}
          <span className="spacer" />
          {(landing || route.view === 'lab') && (
            <button type="button" className="btn btn-ghost" onClick={toTool} aria-label="Analisar arquivos de log">
              <Icon name="upload" /> <span className="hide-sm">Analisar arquivos</span>
            </button>
          )}
          {route.view !== 'lab' && (
            <button type="button" className="btn btn-ghost live-link" onClick={toLab}>
              <span className="live-dot" aria-hidden="true" /> Ao vivo
            </button>
          )}
          {route.view === 'analise' && (
            <button type="button" className="btn btn-ghost hide-sm new-btn" onClick={toTool}>
              <Icon name="plus" /> Nova análise
            </button>
          )}
          <button type="button" className="btn btn-ghost icon-btn" onClick={toggleTheme} aria-label={theme === 'dark' ? 'Usar tema claro' : 'Usar tema escuro'} title={theme === 'dark' ? 'Tema claro' : 'Tema escuro'}>
            <Icon name={theme === 'dark' ? 'sun' : 'moon'} />
          </button>
        </div>
      </header>

      <main id="conteudo" ref={mainRef} tabIndex={-1} style={{ outline: 'none' }}>
        <Boundary key={`${route.view}:${route.id ?? ''}`}>
          <Suspense fallback={<Loading />}>{page}</Suspense>
        </Boundary>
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
