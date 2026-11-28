import { useEffect, useState } from 'react';
import * as api from '../../lib/api.js';
import { useInView } from './hooks.js';

const nf = new Intl.NumberFormat('pt-BR');
const nf1 = new Intl.NumberFormat('pt-BR', { maximumFractionDigits: 1 });

function since(s) {
  if (s < 3600) return `${Math.max(1, Math.round(s / 60))} min`;
  if (s < 86_400) return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
  const d = Math.floor(s / 86_400);
  return `${d} dia${d > 1 ? 's' : ''} e ${Math.floor((s % 86_400) / 3600)} h`;
}

const big = (n) => (n >= 1e6 ? `${nf1.format(n / 1e6)} mi` : n >= 1e4 ? `${nf1.format(n / 1e3)} mil` : nf.format(n));

/** Linha do uso de CPU dos ultimos minutos (SVG puro). */
function Spark({ series }) {
  if (!series?.length) return <svg className="ld-spark" viewBox="0 0 240 56" aria-hidden="true" />;
  const max = Math.max(5, ...series.map((s) => s[1]));
  const pts = series.map((s, i) => [series.length === 1 ? 240 : (i / (series.length - 1)) * 240, 52 - (s[1] / max) * 46]);
  const d = pts.map(([x, y], i) => `${i ? 'L' : 'M'}${x.toFixed(1)} ${y.toFixed(1)}`).join(' ');
  return (
    <svg className="ld-spark" viewBox="0 0 240 56" preserveAspectRatio="none" aria-hidden="true">
      <path d={`${d} L240 56 L0 56 Z`} className="area" />
      <path d={d} className="line" />
    </svg>
  );
}

/**
 * Transparencia de verdade: os numeros vem do proprio processo, neste servidor,
 * agora. So pergunta enquanto a secao esta na tela e a aba esta aberta.
 */
export default function LiveStats() {
  const [ref, inView] = useInView({ once: false, threshold: 0.05 });
  const [st, setSt] = useState(null);
  const [err, setErr] = useState(false);

  useEffect(() => {
    if (!inView) return undefined;
    let stop = false;
    let timer = 0;
    const tick = async () => {
      if (document.hidden) {
        timer = setTimeout(tick, 5_000);
        return;
      }
      try {
        const s = await api.getStatus();
        if (stop) return;
        setSt(s);
        setErr(false);
      } catch {
        if (!stop) setErr(true);
      }
      if (!stop) timer = setTimeout(tick, 5_000);
    };
    tick();
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, [inView]);

  const mem = st?.agora.memoria_mb ?? 0;
  const cap = st?.teto?.memoria_mb ?? null;
  const capCores = st?.teto?.nucleos ?? null;
  const cores = st?.maquina?.nucleos ?? null;

  return (
    <div className="ld-live" ref={ref}>
      <div className="ld-live-head">
        <span className={`ld-pulse${st && !err ? ' on' : ''}`} aria-hidden="true" />
        <span>{err ? 'sem resposta do servidor agora — tentando de novo' : st ? 'medido agora, neste servidor, a cada 5 segundos' : 'perguntando ao servidor…'}</span>
      </div>
      <div className="ld-live-grid">
        <div className="ld-meter">
          <span className="ld-meter-label">CPU do Sentinela</span>
          <b className="num">{st ? `${nf1.format(st.agora.cpu)}%` : '—'}</b>
          <span className="ld-meter-sub">
            de um núcleo{capCores ? ` · teto do serviço: ${nf1.format(capCores)} núcleo${capCores === 1 ? '' : 's'}` : cores ? ` · máquina com ${cores} núcleos` : ''}
          </span>
          <Spark series={st?.serie} />
        </div>
        <div className="ld-meter">
          <span className="ld-meter-label">memória</span>
          <b className="num">{st ? `${nf.format(mem)} MB` : '—'}</b>
          <span className="ld-meter-sub">{cap ? `de ${nf.format(cap)} MB permitidos pelo systemd` : 'memória residente do processo'}</span>
          <span className="ld-gauge" aria-hidden="true">
            <span style={{ width: `${cap ? Math.min(100, (mem / cap) * 100) : 0}%` }} />
          </span>
        </div>
        <div className="ld-meter">
          <span className="ld-meter-label">agora</span>
          <b className="num">{st ? nf.format(st.agora.analises_abertas) : '—'}</b>
          <span className="ld-meter-sub">
            análise{st?.agora.analises_abertas === 1 ? '' : 's'} aberta{st?.agora.analises_abertas === 1 ? '' : 's'} · {st ? nf.format(st.agora.laboratorios_rodando) : '—'} laboratório{st?.agora.laboratorios_rodando === 1 ? '' : 's'} rodando
          </span>
        </div>
        <div className="ld-meter">
          <span className="ld-meter-label">desde que ligou</span>
          <b className="num">{st ? big(st.total.lines + st.total.lab_lines) : '—'}</b>
          <span className="ld-meter-sub">
            linhas analisadas{st ? ` em ${since(st.ligado_ha_s)} · ${nf.format(st.total.labs)} laboratório${st.total.labs === 1 ? '' : 's'} até o fim` : ''}
          </span>
        </div>
      </div>
      <p className="ld-live-foot">
        {st?.recorde ? (
          <>
            Melhor vazão já medida nesta máquina: <b className="num">{nf.format(st.recorde.lines_per_s)}</b> linhas por segundo ({nf.format(st.recorde.lines)} linhas em {nf1.format(st.recorde.ms / 1000)} s
            {st.recorde.at ? `, em ${new Date(st.recorde.at).toLocaleDateString('pt-BR')}` : ''}).{' '}
          </>
        ) : null}
        Os números vêm do próprio processo (<code>process.cpuUsage</code> e memória residente) e do teto que o systemd impõe ao serviço. Nenhum IP, nome de máquina ou dado de visitante aparece aqui.
      </p>
    </div>
  );
}
