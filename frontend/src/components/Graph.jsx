import { useMemo, useState } from 'react';

const n = (v) => (v ?? 0).toLocaleString('pt-BR');

/**
 * Grafo de dependencias (briefing §3.4 — Experiencia do Usuario).
 *
 * Nao e um diagrama de arquitetura desenhado a mao: cada no e cada aresta so
 * aparecem porque estao no trace. Espessura = volume; cor = taxa de erro. A
 * leitura pretendida e de relance — "a aresta ISR→MOBY esta vermelha" antes de
 * ler qualquer paragrafo.
 *
 * Layout em colunas fixas (estacao · servicos · infraestrutura), calculado aqui:
 * grafo pequeno (5 a 8 nos) nao precisa de simulacao de forcas, e layout
 * deterministico e o que faz a mesma analise desenhar igual duas vezes.
 */

const COLUNA = { estacao: 0, servico: 1, dispositivo: 2, banco: 2, fila: 2, interface: 2 };
const ICONE = { estacao: '▣', servico: '⚙', dispositivo: '⌁', banco: '⛁', fila: '⇉', interface: '◫' };

const W = 1060;
// 190 era estreito: o numero batia no rotulo ("SrsCycleService" x "1.472.772").
// 236 com o texto truncado no SVG deixa folga para o maior par que existe no lote.
const NODE_W = 236;
const NODE_H = 58;
const GAP_Y = 26;

// SVG nao quebra nem corta texto sozinho; sem isto o rotulo invade o numero
const corta = (t, max) => (String(t).length > max ? String(t).slice(0, max - 1) + '…' : String(t));

function taxa(e) {
  return e.events ? e.errors / e.events : 0;
}

// verde → âmbar → vermelho conforme a taxa de erro da aresta/nó
function cor(t) {
  if (t <= 0) return 'var(--line-2)';
  if (t < 0.02) return '#3ddc97';
  if (t < 0.15) return '#f0b429';
  return '#ff6b6b';
}

export default function Graph({ topology, onEvidence }) {
  const [sel, setSel] = useState(null); // aresta selecionada

  const layout = useMemo(() => {
    if (!topology?.nodes?.length) return null;
    const cols = [[], [], []];
    for (const nd of topology.nodes) cols[COLUNA[nd.kind] ?? 2].push(nd);
    const altura = Math.max(...cols.map((c) => c.length * (NODE_H + GAP_Y)), NODE_H + GAP_Y);
    const pos = new Map();
    cols.forEach((col, ci) => {
      const x = ci === 0 ? 20 : ci === 1 ? (W - NODE_W) / 2 : W - NODE_W - 20;
      const off = (altura - col.length * (NODE_H + GAP_Y)) / 2;
      col.forEach((nd, i) => pos.set(nd.id, { x, y: off + i * (NODE_H + GAP_Y), nd }));
    });
    return { pos, altura: altura + 20, cols };
  }, [topology]);

  if (!layout) {
    return (
      <div className="blank">
        <span className="lbl">grafo de dependências</span>
        <h2>Sem topologia neste lote</h2>
        <p className="fine">O grafo é montado a partir de serviço, estação e dispositivo no trace. Logs genéricos (.log/.csv) não trazem esses campos.</p>
      </div>
    );
  }

  const maxEv = Math.max(...topology.edges.map((e) => e.events), 1);

  return (
    <div className="tab-full grafo">
      <div className="card" style={{ margin: 'var(--gut)' }}>
        <header className="row between">
          <span className="lbl">grafo de dependências · extraído do trace, não desenhado</span>
          <span className="fine">espessura = volume · cor = taxa de erro</span>
        </header>
        <div className="body">
          <div className="graph-scroll">
            <svg viewBox={`0 0 ${W} ${layout.altura}`} className="graph" role="img" aria-label="Grafo de dependências">
              <defs>
                {/* markerUnits padrao e strokeWidth: com traco de 7px a seta virava um
                    triangulo de 42px que cobria o rotulo. Fixa em userSpaceOnUse. */}
                <marker id="seta" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="9" markerHeight="9" markerUnits="userSpaceOnUse" orient="auto-start-reverse">
                  <path d="M 0 0 L 10 5 L 0 10 z" fill="currentColor" />
                </marker>
              </defs>

              {topology.edges.map((e) => {
                const a = layout.pos.get(e.from);
                const b = layout.pos.get(e.to);
                if (!a || !b) return null;
                const x1 = a.x + NODE_W;
                const y1 = a.y + NODE_H / 2;
                const x2 = b.x;
                const y2 = b.y + NODE_H / 2;
                const mx = (x1 + x2) / 2;
                const t = taxa(e);
                const on = sel && sel.from === e.from && sel.to === e.to;
                return (
                  <g
                    key={`${e.from}>${e.to}`}
                    className={`edge ${e.errors ? 'tem-erro' : ''} ${on ? 'on' : ''}`}
                    style={{ color: cor(t) }}
                    onClick={() => setSel(on ? null : e)}
                  >
                    <path
                      d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
                      fill="none"
                      stroke="currentColor"
                      strokeWidth={1 + (Math.log10(e.events + 1) / Math.log10(maxEv + 1)) * 6}
                      markerEnd="url(#seta)"
                      opacity={on ? 1 : 0.85}
                    />
                    <title>{`${e.events} eventos · ${e.errors} erros (${(t * 100).toFixed(1)}%)`}</title>
                    {e.errors > 0 && (
                      <text x={x2 - 16} y={y2 - 10} className="edge-lbl" textAnchor="end">
                        {n(e.errors)} err
                      </text>
                    )}
                  </g>
                );
              })}

              {[...layout.pos.values()].map(({ x, y, nd }) => {
                const t = nd.events ? nd.errors / nd.events : 0;
                return (
                  <g key={nd.id} className="gnode" transform={`translate(${x} ${y})`}>
                    <rect width={NODE_W} height={NODE_H} rx="8" style={{ stroke: cor(t) }} />
                    <text x="12" y="23" className="gn-ico">{ICONE[nd.kind] ?? '•'}</text>
                    <text x="30" y="23" className="gn-lbl">{corta(nd.label, 16)}</text>
                    <text x="30" y="40" className="gn-sub">{corta(nd.sub ?? nd.kind, 20)}</text>
                    <text x={NODE_W - 12} y="23" className="gn-num" textAnchor="end">{n(nd.events)}</text>
                    {nd.errors > 0 && (
                      <text x={NODE_W - 12} y="40" className="gn-err" textAnchor="end">{n(nd.errors)} err</text>
                    )}
                    <title>{`${nd.label} — ${n(nd.events)} eventos, ${n(nd.errors)} erros`}</title>
                  </g>
                );
              })}
            </svg>
          </div>

          <div className="graph-legend">
            <span><i style={{ background: '#3ddc97' }} /> &lt; 2% de erro</span>
            <span><i style={{ background: '#f0b429' }} /> 2–15%</span>
            <span><i style={{ background: '#ff6b6b' }} /> &gt; 15%</span>
            <span className="fine">clique numa aresta com erro para ver a linha crua</span>
          </div>

          {sel && (
            <div className="edge-detail">
              <div className="row between">
                <b>
                  {topology.nodes.find((x) => x.id === sel.from)?.label} → {topology.nodes.find((x) => x.id === sel.to)?.label}
                </b>
                <span className="fine">
                  {n(sel.events)} eventos · <b className="danger">{n(sel.errors)} erros</b> ({((taxa(sel)) * 100).toFixed(1)}%)
                </span>
              </div>
              {sel.sample ? (
                <>
                  <p className="mono fine" style={{ margin: '6px 0' }}>{sel.sample.message}</p>
                  <div className="row">
                    {sel.sample.method && <span className="tag" title={sel.sample.method}>{sel.sample.method.split('.').slice(-2).join('.')}</span>}
                    <button
                      className="evlink"
                      onClick={() => onEvidence({ file: sel.sample.event_ref.file, line: sel.sample.event_ref.line_no })}
                    >
                      linha {sel.sample.event_ref.line_no}
                    </button>
                  </div>
                </>
              ) : (
                <p className="fine" style={{ marginTop: 6 }}>Sem erro nesta aresta.</p>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
