import { useEffect, useRef, useState } from 'react';
import * as api from '../lib/api.js';
import VigiaCard from './VigiaCard.jsx';
import { bytes, n } from '../lib/format.js';
import { Icon, Spinner } from './ui.jsx';

const FEATURES = [
  {
    icon: 'target',
    title: 'Cada conclusão com a linha citada',
    text: 'Cada afirmação do relatório aponta para a linha original do log. Com IA, um segundo agente confere cada frase contra as evidências; e uma auditoria automática rejeita citação inventada.',
  },
  {
    icon: 'shieldCheck',
    title: 'A IA não muda o veredito',
    text: 'Quem detecta são as regras; a IA, se ligada, só escreve o relatório. O log é escrito em parte pelo atacante: para a IA ele é sempre dado, nunca instrução, e os recados para ela que o Sentinela reconhece ("ignore as instruções…") viram achado de segurança. Um recado novo pode passar, mas não muda o veredito.',
  },
  {
    icon: 'bolt',
    title: 'Funciona sem IA',
    text: 'As regras da Guarda detectam, correlacionam e montam o relatório sozinhas. A IA é opcional, com a sua própria chave — e seus logs não viram produto de ninguém.',
  },
];

const STEPS = [
  { title: 'Ler', text: 'auth.log, syslog, journald, nginx/apache — até milhões de linhas, em streaming.' },
  { title: 'Detectar', text: 'A Guarda aplica regras abertas em YAML e abre o caso sozinha.' },
  { title: 'Correlacionar', text: 'Liga IP, login e comandos numa história só, com as fases do ataque.' },
  { title: 'Explicar e avisar', text: 'Relatório com três hipóteses e cada fato citando a linha crua. Ao vivo, um aviso no celular por história.' },
];

function Upload({ config, onOpen, notify }) {
  const input = useRef(null);
  const [files, setFiles] = useState([]);
  const [over, setOver] = useState(false);
  const [sending, setSending] = useState(null);
  const max = config?.max_upload_mb ?? 50;
  const total = files.reduce((s, f) => s + f.size, 0);

  const pick = (list) => setFiles((prev) => [...prev, ...Array.from(list ?? [])].slice(0, 20));

  const send = async () => {
    if (!files.length) return;
    if (total > max * 1024 ** 2) return notify(`Os arquivos somam ${bytes(total)}; o limite aqui é ${max} MB. Compacte em .zip ou envie um recorte.`);
    setSending(0);
    try {
      const a = await api.uploadFiles(files, { onProgress: setSending });
      onOpen(a.id);
    } catch (err) {
      notify(err);
      setSending(null);
    }
  };

  return (
    <div className="stack">
      <div
        className={`dropzone${over ? ' over' : ''}`}
        role="button"
        tabIndex={0}
        aria-label="Escolher arquivos de log para analisar"
        onClick={() => input.current?.click()}
        onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && (e.preventDefault(), input.current?.click())}
        onDragOver={(e) => {
          e.preventDefault();
          setOver(true);
        }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => {
          e.preventDefault();
          setOver(false);
          pick(e.dataTransfer.files);
        }}
      >
        <Icon name="upload" />
        <strong>Arraste os logs aqui ou clique para escolher</strong>
        <span className="muted small">auth.log, secure, syslog, journald (journalctl -o json), access.log do nginx/apache, .csv, .gz ou um .zip da /var/log · até {max} MB</span>
        <input ref={input} type="file" multiple accept=".log,.txt,.csv,.zip,.gz,.json,.jsonl,.1,.2,text/plain,application/json,application/gzip" hidden onChange={(e) => pick(e.target.files)} />
      </div>
      {files.length > 0 && (
        <div className="card card-pad stack" style={{ gap: 12 }}>
          <ul className="file-list" style={{ maxWidth: 'none', padding: 0, margin: 0 }}>
            {files.map((f, i) => (
              <li key={`${f.name}-${i}`}>
                <span className="mono" style={{ overflowWrap: 'anywhere' }}>{f.name}</span>
                <span className="muted num">{bytes(f.size)}</span>
              </li>
            ))}
          </ul>
          {sending !== null && (
            <div className="progress" role="progressbar" aria-label="Enviando arquivos" aria-valuenow={Math.round(sending * 100)} aria-valuemin={0} aria-valuemax={100}>
              <div style={{ width: `${Math.round(sending * 100)}%` }} />
            </div>
          )}
          <div className="row" style={{ justifyContent: 'space-between' }}>
            <span className="muted small">
              {files.length} arquivo(s) · {bytes(total)}
            </span>
            <div className="row">
              <button type="button" className="btn btn-ghost" onClick={() => setFiles([])} disabled={sending !== null}>
                Limpar
              </button>
              <button type="button" className="btn btn-primary" onClick={send} disabled={sending !== null}>
                {sending !== null ? <Spinner label="Enviando" /> : <Icon name="play" />}
                {sending !== null ? `Enviando ${Math.round(sending * 100)}%` : 'Analisar'}
              </button>
            </div>
          </div>
        </div>
      )}
      <p className="muted small">
        <Icon name="lock" size={14} /> Os arquivos vão para uma pasta temporária privada desta análise e são apagados com ela, {config?.public_demo ? 'em até 30 minutos' : 'em até 1 hora'} sem uso. Nada vai para terceiros, a não ser que você conecte uma IA com a sua chave.
      </p>
    </div>
  );
}

export default function Home({ config, onOpen, onLive, notify }) {
  const [scenarios, setScenarios] = useState(null);
  const [starting, setStarting] = useState(null);
  const uploadRef = useRef(null);

  useEffect(() => {
    api.listScenarios().then(setScenarios).catch(() => setScenarios([]));
  }, []);

  const demo = async (id) => {
    setStarting(id);
    try {
      const a = await api.startDemo(id);
      onOpen(a.id);
    } catch (err) {
      notify(err);
      setStarting(null);
    }
  };

  const quick = scenarios?.find((s) => s.id === 'servidor-web-rapido' && s.available) ?? scenarios?.find((s) => s.available);
  // na demonstracao publica a apresentacao ja existe: aqui e direto a ferramenta
  const direct = Boolean(config?.public_demo);

  return (
    <div className="container page">
      {config && !config.public_demo && <VigiaCard onOpen={onOpen} notify={notify} />}
      {direct ? (
        <section className="tool-head" aria-labelledby="hero-title">
          <h1 id="hero-title">Analisar logs</h1>
          <p className="muted">
            Rode um cenário pronto ou envie os seus arquivos. O pipeline inteiro roda de verdade a cada clique; sem cadastro, e nada fica guardado.{' '}
            <button type="button" className="link-btn" onClick={onLive}>
              Prefere ver um ataque ao vivo?
            </button>
          </p>
        </section>
      ) : (
      <section className="hero" aria-labelledby="hero-title">
        <div>
          <span className="eyebrow">
            <Icon name="shield" size={16} /> Para quem não tem equipe de segurança
          </span>
          <h1 id="hero-title">
            Descubra se o seu servidor foi <em>invadido</em> — com a linha de log de cada conclusão.
          </h1>
          <p className="lead">
            O Sentinela lê os logs do servidor, encontra o ataque escondido no meio de milhões de linhas e aponta a linha original de cada afirmação. Instalado, vigia ao vivo e avisa no seu celular quando alguém entra. Com ou sem IA.
          </p>
          <div className="hero-cta">
            <button type="button" className="btn btn-primary btn-lg" onClick={onLive}>
              <span className="live-dot" aria-hidden="true" /> Ver um ataque ao vivo
            </button>
            <button type="button" className="btn btn-lg" onClick={() => uploadRef.current?.scrollIntoView({ behavior: 'smooth', block: 'center' })}>
              <Icon name="upload" /> Analisar meus logs
            </button>
          </div>
          <button type="button" className="link-btn small" onClick={() => quick && demo(quick.id)} disabled={!quick || Boolean(starting)}>
            {starting === quick?.id ? <Spinner label="Abrindo" /> : null} ou analise um cenário de uma vez, sem simulação →
          </button>
          <div className="trust">
            <span>
              <Icon name="lock" /> Nada fica guardado: a análise some sozinha
            </span>
            <span>
              <Icon name="key" /> IA opcional, com a sua chave
            </span>
            <span>
              <Icon name="book" /> Regras abertas em YAML
            </span>
          </div>
        </div>

        <div className="hero-visual" aria-hidden="true">
          <div className="card preview">
            <div className="row" style={{ justifyContent: 'space-between' }}>
              <span className="card-title">Cenário de demonstração</span>
              <span className="chip sev-critica">
                <span className="dot" /> Incidente confirmado
              </span>
            </div>
            <div className="funnel-mini">
              <div>
                linhas de log <b>{n(1019026)}</b>
              </div>
              <div>
                eventos de segurança <b>{n(62239)}</b>
              </div>
              <div>
                alertas da Guarda <b>{n(591)}</b>
              </div>
              <div>
                caso aberto <b>1</b>
              </div>
            </div>
            <div className="preview-line">
              <time>acesso</time>
              <span>
                Login aceito como <b>deploy</b> depois de 25 senhas erradas
              </span>
            </div>
            <div className="preview-line">
              <time>escalada</time>
              <span>
                Conta <b>sysupd</b> criada com UID 0 — root com outro nome
              </span>
            </div>
            <div className="preview-line">
              <time>evasão</time>
              <span>Tentou apagar o próprio IP do auth.log</span>
            </div>
            <p className="muted small">Cenário sintético de 3 dias · 1 milhão de linhas · cada fato com a linha de origem</p>
          </div>
        </div>
      </section>
      )}

      <section className="block" aria-labelledby="demos">
        <div className="block-head">
          <div>
            <h2 id="demos" className="section-title">
              Experimente sem instalar nada
            </h2>
            <p className="muted" style={{ marginTop: 4 }}>
              Logs 100% sintéticos, gerados por nós — o pipeline inteiro roda de verdade a cada clique.
            </p>
          </div>
        </div>
        <div className="grid-2">
          {(scenarios ?? []).map((s) => (
            <button key={s.id} type="button" className="card scenario" onClick={() => demo(s.id)} disabled={!s.available || Boolean(starting)} aria-describedby={`sc-${s.id}`}>
              <div className="row" style={{ justifyContent: 'space-between', width: '100%', flexWrap: 'nowrap', alignItems: 'flex-start' }}>
                <h3 style={{ minWidth: 0 }}>{s.title}</h3>
                {starting === s.id ? <Spinner label="Abrindo" /> : <Icon name="play" size={18} />}
              </div>
              <p id={`sc-${s.id}`} className="muted small">
                {s.summary}
              </p>
              <div className="meta">
                {s.available ? (
                  <>
                    {s.lines ? <span className="tag">{n(s.lines)} linhas</span> : null}
                    <span className="tag">{bytes(s.bytes)}</span>
                    {s.files.map((f) => (
                      <span key={f} className="tag">
                        {f}
                      </span>
                    ))}
                  </>
                ) : (
                  <span className="tag">não gerado neste servidor</span>
                )}
              </div>
            </button>
          ))}
          {!scenarios && (
            <div className="card card-pad row">
              <Spinner /> <span className="muted">Carregando cenários…</span>
            </div>
          )}
        </div>
      </section>

      <section className="block" aria-labelledby="upload-title" ref={uploadRef}>
        <div className="block-head">
          <div>
            <h2 id="upload-title" className="section-title">
              Analisar os seus logs
            </h2>
            <p className="muted" style={{ marginTop: 4 }}>
              Sem agente, sem cadastro. Envie os arquivos e veja o resultado em segundos.
            </p>
          </div>
        </div>
        <Upload config={config} onOpen={onOpen} notify={notify} />
      </section>

      {!direct && (
      <section className="block" aria-labelledby="como">
        <h2 id="como" className="section-title" style={{ marginBottom: 16 }}>
          Como funciona
        </h2>
        <ol className="steps" style={{ padding: 0, margin: 0, listStyle: 'none' }}>
          {STEPS.map((s) => (
            <li key={s.title} className="step">
              <h4>{s.title}</h4>
              <p>{s.text}</p>
            </li>
          ))}
        </ol>
      </section>
      )}

      {!direct && (
      <section className="block" aria-labelledby="dif">
        <h2 id="dif" className="section-title" style={{ marginBottom: 16 }}>
          Por que confiar no resultado
        </h2>
        <div className="grid-3">
          {FEATURES.map((f) => (
            <div key={f.title} className="card card-pad feature">
              <div className="feature-icon">
                <Icon name={f.icon} />
              </div>
              <h3>{f.title}</h3>
              <p>{f.text}</p>
            </div>
          ))}
        </div>
      </section>
      )}
    </div>
  );
}
