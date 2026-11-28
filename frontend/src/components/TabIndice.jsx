import { useState } from 'react';

const n = (v) => (v ?? 0).toLocaleString('pt-BR');
const hora = (iso) => (iso ? iso.slice(11, 16) : '—');
const dur = (s) => (s >= 3600 ? `${(s / 3600).toFixed(1)}h` : s >= 60 ? `${Math.round(s / 60)}min` : `${s}s`);

/**
 * Abas de dado — visitantes, sessões e rotas saem direto do índice.
 *
 * Nenhuma delas consulta o servidor: os agregados já vieram prontos na coleta.
 * Trocar de aba é instantâneo porque não há trabalho a fazer, só a mesma tabela
 * já calculada sendo mostrada por outro recorte.
 */
export default function TabIndice({ bundle, tipo }) {
  const [ordem, setOrdem] = useState(null);
  const ix = bundle?.index;

  if (!ix) {
    return (
      <div className="tab vazio">
        <p>Colete uma janela para gerar o índice.</p>
      </div>
    );
  }

  const cfg = {
    visitantes: {
      chave: (r) => r.ip,
      linhas: ix.visitantes,
      total: ix.totais.visitantes,
      truncado: ix.truncado?.visitantes,
      cols: [
        ['ip', 'IP', (r) => r.ip, 'txt'],
        ['eventos', 'eventos', (r) => n(r.eventos), 'num'],
        ['graves', 'graves', (r) => n(r.graves), 'num'],
        ['sessoes', 'sessões', (r) => n(r.sessoes), 'num'],
        ['rotas', 'rotas', (r) => n(r.rotas), 'num'],
        ['primeiro', 'primeiro', (r) => hora(r.primeiro), 'num'],
        ['ultimo', 'último', (r) => hora(r.ultimo), 'num'],
        ['duracao_s', 'permanência', (r) => dur(r.duracao_s), 'num'],
      ],
    },
    sessoes: {
      // chave explicita por tipo: varias sessoes dividem o mesmo IP, entao uma
      // cadeia `ip ?? id` gerava chaves repetidas e o React duplicava linhas
      chave: (r) => r.id,
      linhas: ix.sessoes,
      total: ix.totais.sessoes,
      truncado: ix.truncado?.sessoes,
      cols: [
        ['id', 'sessão', (r) => r.id, 'txt'],
        ['ip', 'IP', (r) => r.ip ?? '—', 'txt'],
        ['eventos', 'eventos', (r) => n(r.eventos), 'num'],
        ['graves', 'graves', (r) => n(r.graves), 'num'],
        ['rotas', 'rotas', (r) => n(r.rotas), 'num'],
        ['inicio', 'início', (r) => hora(r.inicio), 'num'],
        ['duracao_s', 'duração', (r) => dur(r.duracao_s), 'num'],
      ],
    },
    rotas: {
      chave: (r) => r.rota,
      linhas: ix.rotas,
      total: ix.totais.rotas,
      truncado: ix.truncado?.rotas,
      cols: [
        ['rota', 'rota', (r) => r.rota, 'txt'],
        ['chamadas', 'chamadas', (r) => n(r.chamadas), 'num'],
        ['erros', 'erros', (r) => n(r.erros), 'num', (r) => r.erros > 0],
        ['p50_ms', 'p50', (r) => (r.p50_ms == null ? '—' : `${r.p50_ms}ms`), 'num'],
        ['p95_ms', 'p95', (r) => (r.p95_ms == null ? '—' : `${r.p95_ms}ms`), 'num'],
        ['p99_ms', 'p99', (r) => (r.p99_ms == null ? '—' : `${r.p99_ms}ms`), 'num', (r) => r.p99_ms >= 1000],
        ['max_ms', 'max', (r) => (r.max_ms == null ? '—' : `${r.max_ms}ms`), 'num', (r) => r.max_ms >= 1000],
      ],
    },
  }[tipo];

  let linhas = cfg.linhas ?? [];
  if (ordem) {
    const dir = ordem.dir;
    linhas = [...linhas].sort((a, b) => {
      const x = a[ordem.col], y = b[ordem.col];
      if (typeof x === 'number' && typeof y === 'number') return dir * (x - y);
      return dir * String(x ?? '').localeCompare(String(y ?? ''));
    });
  }

  const clicar = (col) =>
    setOrdem((o) => (o?.col === col ? { col, dir: -o.dir } : { col, dir: -1 }));

  return (
    <div className="tab">
      <div className="tab-head">
        <span className="lbl">
          {tipo} <b className="num">{n(cfg.total)}</b>
        </span>
        <span className="fine">
          janela {hora(bundle.window.from)}–{hora(bundle.window.to)} UTC
          {cfg.truncado > 0 && ` · lista mostra ${linhas.length}, total acima é exato`}
        </span>
      </div>

      {linhas.length === 0 ? (
        <p className="fine" style={{ padding: 'var(--gut)' }}>Nenhum registro nesta janela.</p>
      ) : (
        <div className="tabela-wrap">
          <table className="tabela">
            <thead>
              <tr>
                {cfg.cols.map(([k, rot, , tipoCol]) => (
                  <th key={k} className={tipoCol} onClick={() => clicar(k)}>
                    {rot}
                    {ordem?.col === k && <i>{ordem.dir === -1 ? '▾' : '▴'}</i>}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {linhas.map((r, i) => (
                <tr key={cfg.chave(r) ?? i}>
                  {cfg.cols.map(([k, , fn, tipoCol, alerta]) => (
                    <td key={k} className={`${tipoCol}${alerta?.(r) ? ' alerta' : ''}`} title={fn(r)}>
                      {fn(r)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
