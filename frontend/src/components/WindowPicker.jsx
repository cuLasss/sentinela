import { useEffect, useRef, useState } from 'react';

const PRESETS = [['15m', 15], ['1h', 60], ['6h', 360], ['24h', 1440]];

function toUtc(local, offsetMin) {
  if (!local) return null;
  const [d, t] = local.split('T');
  const [y, mo, da] = d.split('-').map(Number);
  const [h, mi] = t.split(':').map(Number);
  return new Date(Date.UTC(y, mo - 1, da, h, mi) - offsetMin * 60_000);
}

export default function WindowPicker({ timezone, utcOffsetMin, onCollect, busy, active, fontes = 0, live, onLive, ultimaColeta, estado }) {
  // Varrer 1,7 GB no host leva quase um minuto. Sem contador, o botao parece
  // travado e o operador clica de novo — o cronometro transforma espera em
  // trabalho visivel.
  const [seg, setSeg] = useState(0);
  const t0 = useRef(0);
  useEffect(() => {
    if (!busy) { setSeg(0); return; }
    t0.current = Date.now();
    const id = setInterval(() => setSeg(Math.floor((Date.now() - t0.current) / 1000)), 250);
    return () => clearInterval(id);
  }, [busy]);
  const [custom, setCustom] = useState(false);
  const [minutes, setMinutes] = useState(360);
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');

  const uFrom = toUtc(from, utcOffsetMin);
  const uTo = toUtc(to, utcOffsetMin);
  const ok = uFrom && uTo && uFrom < uTo;

  // a janela vira uma spec reutilizavel: o laco ao vivo recoleta com ela, e
  // `lastMinutes` desliza sozinho (sempre "os ultimos N min a partir de agora")
  function spec() {
    if (!custom) return { lastMinutes: minutes, requestedByUser: `últimos ${minutes} min` };
    if (!ok) return null;
    return {
      from: uFrom.toISOString(),
      to: uTo.toISOString(),
      requestedByUser: `${from} a ${to} no fuso do servidor (${timezone})`,
    };
  }

  function collect() {
    const w = spec();
    if (w) onCollect(w);
  }

  // Sem escolha de intervalo: ou esta ao vivo, ou nao esta. Quem decide o ritmo
  // e a sonda de mudanca (o App recoleta quando o servidor MUDA, nao a cada N
  // segundos) — pedir minutagem ao operador era empurrar para ele uma decisao
  // que o sistema faz melhor.
  function alternarAoVivo() {
    if (live) return onLive(null);
    const w = spec();
    if (w) onLive({ window: w });
  }

  return (
    <div className="wbar">
      <div className="field">
        <span className="lbl">janela do incidente</span>
        <div className="seg">
          {PRESETS.map(([l, m]) => (
            <button key={m} className={!custom && minutes === m ? 'on' : ''} onClick={() => { setCustom(false); setMinutes(m); }}>
              {l}
            </button>
          ))}
          <button className={custom ? 'on' : ''} onClick={() => setCustom(true)}>intervalo</button>
        </div>
      </div>

      {custom && (
        <>
          <div className="field">
            <span className="lbl">de · hora do servidor</span>
            <input type="datetime-local" value={from} onChange={(e) => setFrom(e.target.value)} className="num" />
          </div>
          <div className="field">
            <span className="lbl">até</span>
            <input type="datetime-local" value={to} onChange={(e) => setTo(e.target.value)} className="num" />
          </div>
        </>
      )}

      {busy && fontes > 0 && (
        <span className="fine" style={{ alignSelf: 'center' }}>
          {fontes} fonte{fontes > 1 ? 's' : ''} · arquivos grandes são agregados no próprio servidor
        </span>
      )}
      <button className="btn-primary" onClick={collect} disabled={busy || (custom && !ok)}>
        {busy ? `varrendo… ${seg}s` : active ? 'recoletar' : 'Coletar contexto'}
      </button>

      <button
        className={`btn-live ${live ? 'on' : ''}`}
        onClick={alternarAoVivo}
        disabled={custom && !ok}
        title={live ? 'desligar o monitoramento contínuo' : 'monitorar continuamente: recoleta quando o servidor muda'}
      >
        <i className="dot" />
        {live ? 'AO VIVO' : 'ligar ao vivo'}
        {live && (
          <em>
            {estado === 'coletando' ? 'coletando…' : ultimaColeta ? `atualizado ${ultimaColeta.toLocaleTimeString('pt-BR')}` : 'aguardando mudança…'}
          </em>
        )}
      </button>

      {custom && ok && (
        <p className="utc-hint">
          consulta em UTC · {uFrom.toISOString().slice(0, 16).replace('T', ' ')} → {uTo.toISOString().slice(0, 16).replace('T', ' ')}
        </p>
      )}
    </div>
  );
}
