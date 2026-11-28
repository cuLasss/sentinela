import { useRef } from 'react';
import { useReducedMotion, useScrollProgress } from './hooks.js';

/**
 * O barulho virando um caso, conforme a pessoa rola: o numero grande desce de
 * 1.019.026 linhas para 1 caso e as linhas do log ao lado apagam as que nao
 * importam naquela etapa. Numeros e linhas sao do cenario de demonstracao de
 * 3 dias (sintetico), medidos pelo motor de verdade.
 */
const STAGES = [
  { value: 1_019_026, unit: 'linhas de log', title: 'Três dias de um servidor comum.', text: 'Cliente comprando, robô do Google, cron rodando, gente errando senha. Ninguém lê isso. É aí que o ataque se esconde.' },
  { value: 62_239, unit: 'eventos de segurança', title: 'O que tem cheiro de segurança.', text: 'Senha errada, usuário que não existe, robô procurando /.env, comando com sudo. O resto é tráfego normal e sai da frente.' },
  { value: 591, unit: 'alertas da Guarda', title: 'As regras levantam a mão.', text: '24 regras abertas, em YAML, que você lê e edita. Força bruta, conta com UID 0, web shell, apagar rastro.' },
  { value: 1, unit: 'caso, com prova', title: 'E ligam tudo numa história só.', text: '27 senhas erradas do mesmo IP, login aceito como deploy, uma conta root disfarçada e o IP apagado do auth.log. Um caso, com cada linha citada.' },
];

// nivel: 0 ruido comum · 1 evento de seguranca · 2 alerta · 3 o caso
const LINES = [
  [0, '25/11 00:00:00', '198.19.43.133 "GET /carrinho" 200 29565 iPhone'],
  [0, '25/11 00:00:04', '192.0.2.11 "GET /produtos/1699" 200 Googlebot/2.1', true],
  [1, '25/11 00:08:05', 'sshd: Invalid user jenkins from 198.19.157.16'],
  [0, '25/11 00:00:00', 'CRON: session opened for user root(uid=0)', true],
  [1, '25/11 00:23:49', '198.19.28.182 "GET /.env" 404 Go-http-client'],
  [1, '25/11 00:40:37', 'sshd: Failed password for deploy from 198.19.151.38'],
  [0, '25/11 09:27:00', 'sshd: session opened for user deploy(uid=1002)'],
  [2, '27/11 01:47:55', 'sshd: Failed password for deploy from 203.0.113.47'],
  [1, '25/11 00:23:53', '198.19.28.182 "GET /wp-login.php" 404', true],
  [3, '27/11 01:47:58', 'sshd: Accepted password for deploy from 203.0.113.47'],
  [0, '25/11 00:00:03', '198.19.166.25 "GET /produtos/3404" 200', true],
  [3, '27/11 01:48:41', 'sudo: deploy : COMMAND=/usr/sbin/useradd -o -u 0 sysupd'],
  [3, '27/11 01:48:49', 'sudo: deploy : COMMAND=/bin/sed -i /203.0.113.47/d auth.log'],
  [3, '27/11 09:12:03', 'sshd: Accepted password for sysupd from 198.51.100.77'],
];

const nf = new Intl.NumberFormat('pt-BR');
const LOG_MAX = Math.log10(STAGES[0].value);
const ease = (x) => 1 - (1 - x) ** 3;

export default function Funnel() {
  const reduce = useReducedMotion();
  const ref = useRef(null);
  const p = useScrollProgress(ref, { enabled: !reduce });
  // quatro trechos; dentro de cada um, os primeiros 45% fazem a transicao
  const seg = Math.min(3.999, p * 4);
  const stage = reduce ? 3 : Math.floor(seg);
  const local = seg - stage;
  const from = stage === 0 ? 0 : STAGES[stage - 1].value;
  const to = STAGES[stage].value;
  const k = reduce ? 1 : ease(Math.min(1, local / 0.45));
  // descida em escala logaritmica: de 62 mil para 591 nao "pula", escorre
  const value = stage === 0 ? Math.round(to * k) : Math.round(10 ** (Math.log10(from) + (Math.log10(to) - Math.log10(from)) * k));

  return (
    <section id="barulho" className={`ld-funnel${reduce ? ' still' : ''}`} ref={ref} aria-labelledby="barulho-t">
      <div className="ld-funnel-sticky">
        <div className="container ld-funnel-grid">
          <div className="ld-funnel-left">
            <p className="ld-kicker">
              <span>01</span> o barulho
            </p>
            <h2 id="barulho-t" className="ld-h2">
              Seu servidor fala o tempo todo. Quase ninguém escuta.
            </h2>
            <div className="ld-count" aria-live="off">
              <b className="num">{nf.format(value)}</b>
              {/* o rotulo acompanha o numero: no meio da descida, ainda e a etapa anterior */}
              <span>{STAGES[stage > 0 && k < 0.5 ? stage - 1 : stage].unit}</span>
            </div>
            <ol className="ld-bars" aria-label="Do log ao caso">
              {STAGES.map((s, i) => (
                <li key={s.unit} className={i < stage ? 'done' : i === stage ? 'on' : ''}>
                  <span className="ld-bar" style={{ '--w': `${Math.max(2, (Math.log10(s.value + 1) / LOG_MAX) * 100)}%` }} />
                  <span className="ld-bar-label">
                    <b className="num">{nf.format(s.value)}</b> {s.unit}
                  </span>
                </li>
              ))}
            </ol>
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
      </div>
    </section>
  );
}
