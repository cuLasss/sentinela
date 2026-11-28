import { useMemo, useState } from 'react';

const RANK = { emerg: 0, alert: 1, crit: 2, err: 3, warning: 4, notice: 5, info: 6, debug: 7 };

/**
 * Famílias de evento, na ordem em que um operador procura durante um incidente.
 * O prefixo é o mesmo vocabulário de `event_type` produzido pelo backend, então
 * o filtro escolhido aqui vai direto para o modelo como `focus` — a tela e o
 * contexto da IA passam a olhar exatamente o mesmo recorte.
 */
const FAMILIAS = [
  { id: 'auth', rotulo: 'acesso', prefixo: 'auth.' },
  { id: 'web', rotulo: 'web', prefixo: 'web.' },
  { id: 'app', rotulo: 'aplicação', prefixo: 'app.' },
  { id: 'systemd', rotulo: 'serviços', prefixo: 'systemd.' },
  { id: 'kernel', rotulo: 'kernel', prefixo: 'kernel.' },
  { id: 'disk', rotulo: 'disco', prefixo: 'disk.' },
  { id: 'net', rotulo: 'rede', prefixo: 'net.' },
];

// Sem isto, 40% dos eventos (os que nenhuma regra classificou) sumiriam ao ligar
// qualquer filtro — e o operador nao teria como saber que sumiram.
const OUTROS = '__sem_tipo__';
const casa = (e, prefixo) =>
  prefixo === OUTROS ? !e.event_type : (e.event_type ?? '').startsWith(prefixo);

const hhmmss = (iso) => iso.slice(11, 19);
const noServidor = (iso, off) => new Date(new Date(iso).getTime() + off * 60_000).toISOString().slice(11, 19);

export default function Evidence({ bundle, timezone, utcOffsetMin = 0, focus, onFocus }) {
  const [nivel, setNivel] = useState('todos');

  const familias = useMemo(() => {
    const evs = bundle?.events ?? [];
    const base = FAMILIAS.map((f) => ({ ...f, n: evs.filter((e) => casa(e, f.prefixo)).length }));
    const semTipo = evs.filter((e) => !e.event_type).length;
    if (semTipo) base.push({ id: 'outros', rotulo: 'outros', prefixo: OUTROS, n: semTipo });
    return base.filter((f) => f.n > 0);
  }, [bundle]);

  const eventos = useMemo(() => {
    let evs = bundle?.events ?? [];
    if (focus?.length) evs = evs.filter((e) => focus.some((p) => casa(e, p)));
    if (nivel === 'novos') evs = evs.filter((e) => e.baseline_count === 0);
    if (nivel === 'erros') evs = evs.filter((e) => RANK[e.severity] <= RANK.err);
    return evs;
  }, [bundle, focus, nivel]);

  if (!bundle) return null;

  const todos = bundle.events;
  const contar = (fn) => (focus?.length ? todos.filter((e) => focus.some((p) => casa(e, p))) : todos).filter(fn).length;

  const alterna = (prefixo) => {
    const atual = focus ?? [];
    onFocus(atual.includes(prefixo) ? atual.filter((p) => p !== prefixo) : [...atual, prefixo]);
  };

  return (
    <aside className="evidence">
      <header>
        <span className="lbl">
          evidência <span className="tz">· utc</span>
        </span>
        <div className="seg">
          {[
            ['todos', contar(() => true)],
            ['novos', contar((e) => e.baseline_count === 0)],
            ['erros', contar((e) => RANK[e.severity] <= RANK.err)],
          ].map(([k, n]) => (
            <button key={k} className={`btn-sm ${nivel === k ? 'on' : ''}`} onClick={() => setNivel(k)}>
              {k} <span className="num">{n}</span>
            </button>
          ))}
        </div>
      </header>

      {familias.length > 1 && (
        <div className="famrow">
          {familias.map((f) => (
            <button
              key={f.id}
              className={`chip ${focus?.includes(f.prefixo) ? 'on' : ''}`}
              onClick={() => alterna(f.prefixo)}
              title={`filtrar por ${f.prefixo}*`}
            >
              {f.rotulo} <span className="num">{f.n}</span>
            </button>
          ))}
          {focus?.length > 0 && (
            <button className="chip clear" onClick={() => onFocus([])}>limpar</button>
          )}
        </div>
      )}

      <div className="evlist">
        {eventos.length === 0 ? (
          <p className="fine" style={{ padding: '14px var(--gut)' }}>
            0 eventos · {nivel}
            {focus?.length ? ` · ${focus.join(', ')}` : ''} · janela{' '}
            {bundle.window.from.slice(11, 16)}–{bundle.window.to.slice(11, 16)} UTC
          </p>
        ) : (
          eventos.map((e, i) => (
            <div className="ev" key={`${e.ts}-${e.signature}-${i}`}>
              <time
                dateTime={e.ts}
                title={`${e.ts}\n${noServidor(e.ts, utcOffsetMin)} no servidor (${timezone ?? '?'})`}
              >
                {hhmmss(e.ts)}
              </time>
              <div>
                <div className="ev-msg">{e.message}</div>
                <div className="ev-meta">
                  <span className={`sev sev-${e.severity}`}>{e.severity}</span>
                  {e.event_type && <span className="tag">{e.event_type}</span>}
                  {e.count > 1 && <span className="tag count">×{e.count}</span>}
                  {e.baseline_count === 0 && <span className="tag new">novo</span>}
                  {e.unit && <span className="tag">{e.unit}</span>}
                </div>
              </div>
            </div>
          ))
        )}
      </div>
    </aside>
  );
}
