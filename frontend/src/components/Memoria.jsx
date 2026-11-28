import { useEffect, useState } from 'react';
import * as api from '../lib/api.js';
import Md from './Md.jsx';

const pct = (v) => `${Math.round((v ?? 0) * 100)}%`;
const dmy = (iso) => (iso ? `${iso.slice(8, 10)}/${iso.slice(5, 7)}/${iso.slice(0, 4)}` : '—');
const n = (v) => (v ?? 0).toLocaleString('pt-BR');

/**
 * Tela 6 — Memoria de casos (SDD §17).
 *
 * Esquerda: os casos parecidos com ESTE lote, que ja entraram no prompt como
 * <casos_anteriores> — com a similaridade e em QUE assinatura casaram, porque
 * "82% parecido" sem dizer em que nao convence ninguem.
 * Direita: a base inteira, e a validacao humana (o que faz a memoria valer mais
 * que um relatorio guardado).
 */
export default function Memoria({ analysis, onSaved }) {
  const [mem, setMem] = useState(null);
  const [prec, setPrec] = useState([]);
  const [cases, setCases] = useState([]);
  const [open, setOpen] = useState(null); // caso aberto (com relatorio)
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const [form, setForm] = useState({ by: '', notes: '', root_cause: '', tags: '', validated: true });

  async function refresh() {
    setError(null);
    try {
      const [m, p, c] = await Promise.all([api.getMemory(), api.getPrecedents(analysis.id), api.listCases()]);
      setMem(m.memory);
      setPrec(p.precedents);
      setCases(c.cases);
    } catch (e) {
      setError(e.message);
      // o banco pode estar fora: o status ainda responde e diz por que
      api.getMemory().then((m) => setMem(m.memory)).catch(() => {});
    }
  }

  useEffect(() => {
    refresh();
  }, [analysis.id, analysis.updated_at, analysis.hasReport]);

  async function salvar() {
    setBusy(true);
    setError(null);
    try {
      const r = await api.saveCase(analysis.id, { ...form, tags: form.tags });
      setPrec(r.precedents);
      onSaved?.(r.case);
      await refresh();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  async function marcar(cid, status) {
    try {
      await api.validateCase(cid, { status, by: form.by || undefined });
      await refresh();
      if (open?.id === cid) abrir(cid);
    } catch (e) {
      setError(e.message);
    }
  }

  async function abrir(cid) {
    try {
      setOpen((await api.getCase(cid, true)).case);
    } catch (e) {
      setError(e.message);
    }
  }

  async function apagar(cid) {
    try {
      await api.deleteCase(cid);
      if (open?.id === cid) setOpen(null);
      await refresh();
    } catch (e) {
      setError(e.message);
    }
  }

  const off = mem && !mem.enabled;

  return (
    <div className="tab-full memoria">
      {error && <div className="note err">{error}</div>}

      {off && (
        <div className="note err">
          <b>Memória desligada</b> — {mem.reason}. A análise roda igual; só não há precedente. Configure <span className="mono">MONGODB_URI</span> em <span className="mono">backend/.env.local</span>.
        </div>
      )}

      <div className="grid-2">
        <section className="card">
          <header className="row between">
            <span className="lbl">casos parecidos com este lote · já estão no prompt</span>
            <button className="btn-sm" onClick={refresh}>reconsultar</button>
          </header>
          <div className="body">
            {!prec.length && <p className="fine">Nenhum caso anterior compatível e parecido{mem?.enabled ? ` (a base tem ${n(mem.cases)} caso${mem.cases === 1 ? '' : 's'}; ${n(mem.eligible)} elegível(is) no contrato v${mem.schema_version})` : ''}. Salve este incidente ao lado e ele passa a orientar as próximas análises.</p>}
            <ul className="modes">
              {prec.map((p) => (
                <li key={p.id}>
                  <button className="mode" onClick={() => abrir(p.id)} title="abrir o relatório do caso">
                    <span className="num">{pct(p.similarity)}</span>
                    <span className="mono k">
                      {p.id} · {p.validation?.status === 'validado' ? '✅ validado' : p.validation?.status} · est.{p.source?.station ?? '?'} · {dmy(p.source?.window?.from ?? p.created_at)}
                    </span>
                    <span className="fine">
                      {p.matched?.length
                        ? `casou em ${p.matched.map((m) => `"${m.sig.slice(0, 46)}…" ×${m.there} lá / ×${m.here} aqui`).join(' · ')}`
                        : 'casou por modo de falha, passo do ciclo ou estação'}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
            {prec.length > 0 && (
              <p className="fine" style={{ marginTop: 10 }}>
                Precedente <b>não é evidência</b>: o modelo cita <span className="mono">[{prec[0].id}]</span> como caso anterior, e a evidência deste lote continua sendo o <span className="mono">ev_00000</span>.
              </p>
            )}
          </div>
        </section>

        <section className="card">
          <header><span className="lbl">salvar este incidente na memória</span></header>
          <div className="body">
            {!analysis.hasReport ? (
              <p className="fine">Gere (ou carregue) o relatório na aba <b>Relatório</b> primeiro — o caso guarda a impressão digital do lote <i>e</i> a conclusão.</p>
            ) : (
              <>
                <div className="field">
                  <label>quem validou</label>
                  <input value={form.by} onChange={(e) => setForm({ ...form, by: e.target.value })} placeholder="seu nome" />
                </div>
                <div className="field">
                  <label>causa raiz confirmada (opcional)</label>
                  <input value={form.root_cause} onChange={(e) => setForm({ ...form, root_cause: e.target.value })} placeholder="o que era, de fato" />
                </div>
                <div className="field">
                  <label>notas</label>
                  <input value={form.notes} onChange={(e) => setForm({ ...form, notes: e.target.value })} placeholder="o que foi conferido no chão de fábrica" />
                </div>
                <div className="field">
                  <label>etiquetas</label>
                  <input value={form.tags} onChange={(e) => setForm({ ...form, tags: e.target.value })} placeholder="moby, rfid, 9465" />
                </div>
                {/* o texto vai num <span> so: sem ele o flex do .chk espalha cada
                    palavra como item proprio e a frase quebra em colunas */}
                <label className="fine chk-mem">
                  <input type="checkbox" checked={form.validated} onChange={(e) => setForm({ ...form, validated: e.target.checked })} />
                  <span>marcar como <b>validado</b> — caso confirmado por pessoa pesa mais no ranking e no prompt</span>
                </label>
                <button className="btn-primary" disabled={busy || off} onClick={salvar}>
                  {busy ? 'salvando…' : analysis.saved_case ? 'salvar outra vez' : 'Salvar como caso'}
                </button>
                {analysis.saved_case && <p className="fine" style={{ marginTop: 8 }}>já salvo como <span className="mono">{analysis.saved_case}</span></p>}
              </>
            )}
          </div>
        </section>
      </div>

      <section className="card">
        <header className="row between">
          <span className="lbl">
            base de casos {mem?.enabled ? `· ${n(mem.cases)} caso(s), ${n(mem.validated)} validado(s), ${n(mem.eligible)} elegível(is) · contrato v${mem.schema_version} · ${mem.target}` : ''}
          </span>
        </header>
        <div className="body">
          {!cases.length && <p className="fine">A base está vazia.</p>}
          <div className="casos">
            {cases.map((c) => (
              <div key={c.id} className={`caso ${open?.id === c.id ? 'on' : ''}`}>
                <button className="caso-main" onClick={() => abrir(c.id)}>
                  <span className="mono id">{c.id}</span>
                  <span className={`sev sev-${c.schema_version === mem?.schema_version && !c.tags?.includes('semente') && c.validation?.status === 'validado' ? 'notice' : c.validation?.status === 'rejeitado' ? 'err' : 'warning'}`}>
                    {c.tags?.includes('semente') ? 'semente bloqueada' : c.schema_version === mem?.schema_version ? c.validation?.status : `legado v${c.schema_version}`}
                  </span>
                  <span className="dim">
                    {dmy(c.source?.window?.from ?? c.created_at)} · est.{c.source?.station ?? '?'} · {n(c.funnel?.lines)} linhas → {n(c.funnel?.by_verdict?.falha)} falhas · sev. {c.summary?.severidade ?? '?'}
                  </span>
                  <span className="fine">{(c.summary?.causa_raiz ?? '').slice(0, 120)}</span>
                </button>
                <div className="seg">
                  {c.validation?.status !== 'validado' && <button className="btn-sm" onClick={() => marcar(c.id, 'validado')} title="confirmei esta causa raiz">validar</button>}
                  {c.validation?.status !== 'rejeitado' && <button className="btn-sm" onClick={() => marcar(c.id, 'rejeitado')} title="conclusão errada: nunca mais entra em prompt">rejeitar</button>}
                  <button className="btn-sm btn-danger" onClick={() => apagar(c.id)}>apagar</button>
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {open && (
        <div className="modal-bg" onClick={() => setOpen(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <header>
              <div>
                <span className="lbl">{open.id} · {open.validation?.status}{open.validation?.by ? ` por ${open.validation.by}` : ''}</span>
                <div className="fine">
                  {open.source?.name} · {dmy(open.source?.window?.from ?? open.created_at)} · est.{open.source?.station ?? '?'} · {n(open.funnel?.lines)} linhas → {n(open.funnel?.by_verdict?.falha)} sessões com falha
                  {open.tags?.length ? ` · ${open.tags.join(', ')}` : ''}
                </div>
              </div>
              <button className="btn-sm" onClick={() => setOpen(null)}>fechar</button>
            </header>
            <div className="report-body" style={{ overflow: 'auto' }}>
              {open.validation?.root_cause && (
                <p className="note"><b>Causa raiz confirmada:</b> {open.validation.root_cause}</p>
              )}
              {open.validation?.notes && <p className="fine">{open.validation.notes}</p>}
              <Md text={open.report?.final ?? ''} />
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
