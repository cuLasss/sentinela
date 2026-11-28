import { useEffect, useRef, useState } from 'react';
import * as api from '../../lib/api.js';
import { Icon, Spinner } from '../ui.jsx';
import { useInView, useReducedMotion } from './hooks.js';

/**
 * O barulho virando um caso. Quando a secao aparece, os numeros descem sozinhos
 * (uns 3 s) e param no caso; sem depender de rolar a pagina. Depois, cada etapa abre
 * com um clique. Os numeros e as linhas sao do cenario de demonstracao de 3 dias
 * (sintetico), medidos pelo motor de verdade, e o botao roda esse cenario agora, para
 * quem quiser conferir.
 */
const STAGES = [
  { value: 1_019_026, unit: 'linhas de log', title: 'Três dias de um servidor comum.', text: 'Cliente comprando, robô do Google, cron rodando, gente errando senha. Ninguém lê isso. É aí que o ataque se esconde.' },
  { value: 62_239, unit: 'eventos de segurança', title: 'O que tem cheiro de segurança.', text: 'Senha errada, usuário que não existe, robô procurando /.env, comando com sudo. O resto é tráfego normal e sai da frente.' },
  { value: 591, unit: 'alertas da Guarda', title: 'As regras levantam a mão.', text: '25 regras abertas, em YAML, que você lê e edita. Força bruta, conta com UID 0, web shell, apagar rastro.' },
  { value: 1, unit: 'caso, com as linhas citadas', title: 'E ligam tudo numa história só.', text: '25 senhas erradas do mesmo IP, o login aceito como deploy, uma conta root disfarçada e o IP apagado do auth.log. Um caso, com cada linha citada.' },
];

// trechos dos dois arquivos do cenario, em ordem de horario.
// nivel: 0 ruido comum · 1 evento de seguranca · 2 alerta · 3 o caso
const LINES = [
  [0, '25/11 00:00:00', '198.19.43.133 "GET /carrinho" 200 29565 iPhone'],
  [0, '25/11 00:00:00', 'CRON: session opened for user root(uid=0)', true],
  [0, '25/11 00:00:03', '198.19.166.25 "GET /produtos/3404" 200', true],
  [0, '25/11 00:00:04', '192.0.2.11 "GET /produtos/1699" 200 Googlebot/2.1', true],
  [1, '25/11 00:08:05', 'sshd: Invalid user jenkins from 198.19.157.16'],
  [2, '25/11 00:23:49', '198.19.28.182 "GET /.env" 404 Go-http-client'],
  [2, '25/11 00:23:53', '198.19.28.182 "GET /wp-login.php" 404', true],
  [1, '25/11 00:40:37', 'sshd: Failed password for deploy from 198.19.151.38'],
  [0, '25/11 09:27:00', 'sshd: session opened for user deploy(uid=1002)'],
  [3, '27/11 01:47:55', 'sshd: Failed password for deploy from 203.0.113.47'],
  [3, '27/11 01:47:58', 'sshd: Accepted password for deploy from 203.0.113.47'],
  [3, '27/11 01:48:41', 'sudo: deploy : COMMAND=/usr/sbin/useradd -o -u 0 sysupd'],
  [3, '27/11 01:48:49', 'sudo: deploy : COMMAND=/bin/sed -i /203.0.113.47/d auth.log'],
  [3, '27/11 09:12:03', 'sshd: Accepted password for sysupd from 198.51.100.77'],
];

const nf = new Intl.NumberFormat('pt-BR');
const LOG_MAX = Math.log10(STAGES[0].value);
const ease = (x) => 1 - (1 - x) ** 3;
const STEP_MS = 1_000; // uma etapa por segundo: o caso chega uns 3 s depois de a secao aparecer
const MOVE_MS = 650; // a descida do numero entre duas etapas
const SCENARIO = 'servidor-web-comprometido';

export default function Funnel({ onOpen, notify }) {
  const reduce = useReducedMotion();
  // a sequencia comeca quando o NUMERO aparece inteiro (nao a secao: em tela baixa,
  // como celular deitado, a secao inteira nunca cabe e o numero ficaria parado)
  const [ref, inView] = useInView({ threshold: 0.9 });
  // a etapa na tela; ate a secao aparecer, a primeira (o milhao de linhas)
  const [stage, setStage] = useState(reduce ? 3 : 0);
  // ate onde a sequencia ja chegou (as barras so enchem ate ai)
  const [reached, setReached] = useState(reduce ? 3 : 0);
  const [auto, setAuto] = useState(!reduce);
  const [shown, setShown] = useState(STAGES[reduce ? 3 : 0].value);
  const [moving, setMoving] = useState(false);
  const [running, setRunning] = useState(false);
  const value = useRef(shown);

  // a sequencia: entrou na tela, desce sozinha ate o caso (uma vez)
  useEffect(() => {
    if (!auto || !inView) return undefined;
    const timers = [1, 2, 3].map((i) =>
      setTimeout(() => {
        setStage(i);
        setReached(i);
        if (i === 3) setAuto(false);
      }, 350 + (i - 1) * STEP_MS),
    );
    return () => timers.forEach(clearTimeout);
  }, [auto, inView]);

  // o numero escorre ate a etapa nova; descida em escala logaritmica: de 62 mil
  // para 591 nao "pula"
  useEffect(() => {
    const to = STAGES[stage].value;
    const from = value.current;
    if (from === to) return undefined;
    if (reduce) {
      value.current = to;
      setShown(to);
      return undefined;
    }
    let raf = 0;
    const t0 = performance.now();
    setMoving(true);
    const frame = (t) => {
      const k = ease(Math.min(1, (t - t0) / MOVE_MS));
      const v = 10 ** (Math.log10(from) + (Math.log10(to) - Math.log10(from)) * k);
      value.current = k < 1 ? v : to;
      setShown(Math.round(value.current));
      if (k < 1) raf = requestAnimationFrame(frame);
      else setMoving(false);
    };
    raf = requestAnimationFrame(frame);
    return () => {
      cancelAnimationFrame(raf);
      setMoving(false);
    };
  }, [stage, reduce]);

  const pick = (i) => {
    setAuto(false);
    setReached(3);
    setStage(i);
  };

  // o mesmo cenario, rodado agora pelo motor (a pessoa ve os contadores subindo)
  const runIt = async () => {
    setRunning(true);
    try {
      const a = await api.startDemo(SCENARIO);
      onOpen?.(a.id, 'Voltar ao início');
    } catch (err) {
      notify?.(err);
      setRunning(false);
    }
  };

  return (
    <section id="barulho" className={`ld-sec ld-funnel${reduce ? ' still' : ''}`} aria-labelledby="barulho-t">
      <div className="container ld-funnel-grid">
        <div className="ld-funnel-left">
          <p className="ld-kicker">
            <span>02</span> em escala
          </p>
          <h2 id="barulho-t" className="ld-h2">
            Um milhão de linhas viram um caso.
          </h2>
          <div className={`ld-count${moving ? ' moving' : ''}`} aria-live="off" ref={ref}>
            <b className="num">{nf.format(shown)}</b>
            <span>{STAGES[stage].unit}</span>
          </div>
          <ol className="ld-bars" aria-label="Do log ao caso: escolha uma etapa">
            {STAGES.map((s, i) => (
              <li key={s.unit} className={`${i <= reached ? 'done' : ''}${i === stage ? ' on' : ''}`}>
                <button type="button" onClick={() => pick(i)} aria-pressed={i === stage}>
                  <span className="ld-bar" style={{ '--w': `${Math.max(2, (Math.log10(s.value + 1) / LOG_MAX) * 100)}%` }} />
                  <span className="ld-bar-label">
                    <b className="num">{nf.format(s.value)}</b> {s.unit}
                  </span>
                </button>
              </li>
            ))}
          </ol>
          <div className="ld-funnel-run">
            <button type="button" className="btn" onClick={runIt} disabled={running}>
              {running ? <Spinner label="Abrindo" /> : <Icon name="play" />} Rodar estes números agora
            </button>
            <span className="muted small">o mesmo cenário (3 dias, sintético) passa pelo motor na sua frente, em uns 20 s</span>
          </div>
        </div>
        <div className="ld-funnel-right">
          <div className={`ld-term lvl-${stage}`} aria-hidden="true">
            <div className="ld-term-bar">
              <i />
              <i />
              <i />
              <span>web-01 · trechos de auth.log e access.log</span>
            </div>
            {LINES.map(([lvl, ts, txt, hideSm]) => (
              <div key={ts + txt} className={`ld-tl l${lvl}${lvl >= stage ? ' keep' : ''}${hideSm ? ' m-hide' : ''}`}>
                <time>{ts}</time>
                <span>{txt}</span>
              </div>
            ))}
          </div>
          <div className="ld-steps">
            {STAGES.map((s, i) => (
              <div key={s.title} className={`ld-step${i === stage ? ' on' : ''}`}>
                <h3>{s.title}</h3>
                <p>{s.text}</p>
              </div>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}
