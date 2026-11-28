import { useState } from 'react';
import { addSource } from '../lib/api.js';
import { ultimoCaminho, lerCaminhos, guardarCaminho } from '../lib/prefs.js';

const kb = (b) => (b == null ? '' : b > 1048576 ? `${(b / 1048576).toFixed(0)} MB` : `${Math.round(b / 1024)} KB`);

/**
 * Escolha das fontes de log no modo servidor ao vivo.
 *
 * A descoberta automatica varre /var/log ate 4 niveis — um gerador de log que
 * escreve em /opt/... ou /srv/... fica invisivel. Por isso o campo de caminho:
 * aponta uma PASTA (vira uma fonte por arquivo dentro) ou um arquivo.
 *
 * Nada selecionado = todas as fontes, que e o padrao do backend (`sourceIds`
 * nulo). Selecionar e um recorte, nao um requisito.
 */
export default function SourcePicker({ session, selected, onSelected, onSourcesChanged }) {
  const [path, setPath] = useState(() => ultimoCaminho('fontes'));
  const [historico, setHistorico] = useState(() => lerCaminhos('fontes'));
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  const [error, setError] = useState(null);

  const sources = session.sources ?? [];
  const marcada = (id) => selected.includes(id);

  function alterna(id) {
    onSelected(marcada(id) ? selected.filter((x) => x !== id) : [...selected, id]);
  }

  async function adicionar() {
    const p = path.trim();
    if (!p) return;
    setBusy(true);
    setError(null);
    setMsg(null);
    try {
      const r = await addSource(session.id, p);
      onSourcesChanged(r.sources);
      // apontar a pasta = monitorar exatamente ela. A selecao passa a ser o que
      // esta la dentro, mesmo que a descoberta automatica ja conhecesse os
      // arquivos — foi um ato deliberado do operador.
      onSelected(r.ids);
      setHistorico(guardarCaminho('fontes', p));
      setMsg(
        r.added > 0
          ? `${r.matched} arquivo${r.matched > 1 ? 's' : ''} · ${r.added} novo${r.added > 1 ? 's' : ''}. Selecionado só o que está em ${p}.`
          : `${r.matched} arquivo${r.matched > 1 ? 's' : ''} já conhecido${r.matched > 1 ? 's' : ''}. Selecionado só o que está em ${p}.`,
      );
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  const porTipo = { journald: [], file: [], docker: [] };
  for (const s of sources) (porTipo[s.kind] ?? porTipo.file).push(s);

  return (
    <div className="tab-full">
      <div className="fontes-col">
        <section className="card">
          <header><span className="lbl">pasta ou arquivo de log · o que a descoberta não achou</span></header>
          <div className="body">
            <div className="row" style={{ alignItems: 'flex-end' }}>
              <div className="field" style={{ flex: 1, margin: 0 }}>
                <span className="lbl">caminho no servidor</span>
                <input
                  value={path}
                  onChange={(e) => setPath(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && adicionar()}
                  placeholder="/opt/gerador/logs  ou  /srv/traces/app.log"
                  spellCheck={false}
                  list="dirs-fontes"
                />
                <datalist id="dirs-fontes">
                  {historico.map((d) => <option key={d} value={d} />)}
                </datalist>
              </div>
              <button className="btn-primary" onClick={adicionar} disabled={!path.trim() || busy}>
                {busy ? 'procurando…' : 'Adicionar'}
              </button>
            </div>
            <p className="fine" style={{ marginTop: 8 }}>
              Pasta vira uma fonte por arquivo legível dentro dela (um nível). Arquivo vira uma fonte só.
            </p>
            {msg && <div className="note" style={{ marginTop: 10 }}>{msg}</div>}
            {error && <div className="note err" style={{ marginTop: 10 }}>{error}</div>}
          </div>
        </section>

        <section className="card">
          <header className="row between">
            <span className="lbl">
              fontes monitoradas · {selected.length === 0 ? `todas (${sources.length})` : `${selected.length} de ${sources.length}`}
            </span>
            <div className="seg">
              <button className="btn-sm" onClick={() => onSelected([])}>todas</button>
              <button className="btn-sm" onClick={() => onSelected(sources.map((s) => s.id))}>marcar todas</button>
            </div>
          </header>
          <div className="body">
            <p className="fine" style={{ marginBottom: 10 }}>
              Sem marcar nada, a coleta usa todas as fontes. Marcar é um recorte — útil quando só uma pasta interessa.
            </p>
            <div className="srclist">
              {sources.map((s) => (
                <label key={s.id} className={`src ${marcada(s.id) ? 'on' : ''}`}>
                  <input type="checkbox" checked={marcada(s.id)} onChange={() => alterna(s.id)} />
                  <span className="mono nome" title={s.path ?? s.label}>{s.label}</span>
                  <span className="dim">
                    {s.kind === 'journald' ? `${s.units?.length ?? 0} units · ${s.journal_disk ?? ''}` : kb(s.bytes)}
                    {s.manual ? ' · manual' : ''}
                  </span>
                </label>
              ))}
              {sources.length === 0 && <p className="fine">Nenhuma fonte descoberta. Aponte um caminho acima.</p>}
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
