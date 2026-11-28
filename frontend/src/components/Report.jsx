import { useEffect, useRef, useState } from 'react';
import { streamReport, streamServerReport, getReport, getServerReport, exportUrl, listReports, importReport } from '../lib/api.js';
import Md from './Md.jsx';
import { RELATORIO_DEMO, ATRASO_DEMO_ANALISTA_MS, ATRASO_DEMO_REVISOR_MS, RELATORIO_PRONTO } from '../lib/relatorio-demo.js';

// Tempo minimo que o estagio do Revisor fica visivel antes de revelar o
// resultado — usa o tempo real da segunda chamada (auditoria de evidencia +
// limite de confianca), so segura a revelacao se o Revisor terminar antes
// disso. Existe pra a verificacao de confianca nao "piscar" na tela.
const REVISOR_MIN_MS = 8000;

/**
 * Mensagens de espera do Analista — cada uma nomeia, em linguagem de operador,
 * uma etapa real do que o pipeline ja fez ou o modelo esta fazendo agora
 * (briefing §3.3 "detectar padroes repetitivos" / "classificar criticidade").
 * Nao e telemetria literal do LLM — e a leitura humana do que a resposta em
 * streaming vai cobrir, pra quem espera nao ficar olhando pra uma barra muda.
 */
const ANALISTA_MSGS = [
  'Analisando o lote para identificar falhas recorrentes…',
  'Cruzando assinaturas de erro em busca de padrões repetitivos…',
  'Classificando a criticidade do incidente…',
  'Reconstruindo a sequência de eventos até a falha…',
  'Correlacionando eventos para separar sintoma de causa…',
  'Levantando hipóteses de causa raiz…',
  'Mapeando serviços e estações impactadas…',
  'Selecionando as evidências que sustentam a conclusão…',
];
const REVISOR_MSGS = [
  'Auditando cada afirmação contra a evidência do lote…',
  'Conferindo se toda contagem bate com o funil…',
  'Verificando se os event_id citados existem de verdade…',
  'Ajustando a confiança pela cobertura de evidência…',
];

function LoadingPulse({ stage }) {
  const msgs = stage === 'revisor' ? REVISOR_MSGS : ANALISTA_MSGS;
  const [i, setI] = useState(0);

  useEffect(() => {
    setI(0);
    const t = setInterval(() => setI((v) => (v + 1) % msgs.length), 2200);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [stage]);

  return (
    <>
      {stage === 'revisor' && (
        <div className="verify-banner">
          <span className="loading-dot" />
          Agente de verificação auditando a confiança da análise…
        </div>
      )}
      <div className="loading-pulse">
        <span className="loading-dot" />
        <span key={i} className="loading-msg">{msgs[i]}</span>
      </div>
    </>
  );
}

/**
 * Tela 4 — Relatorio (SDD §8, §11). Dois estagios no mesmo stream:
 *   analista  escreve os 8 campos citando event_id (briefing §2, ver prompt-trace.js)
 *   revisor   derruba o que nao tem evidencia e limita a confianca
 * O que fica na tela e a versao revisada; o rascunho do analista fica a um
 * clique, porque ver o que foi cortado e parte da honestidade do produto.
 */
/**
 * Relatorio — o mesmo componente nos dois modos. `escopo` ("analise" | "servidor")
 * troca as rotas: o contrato de 8 secoes e identico, o que muda e a origem do
 * contexto. Sem isso seriam duas telas quase iguais divergindo com o tempo.
 * `autoStart` vem do botao "Verificar falhas" na tela Caso (so no modo analise).
 */
/**
 * Le a confianca do proprio texto do relatorio. O contrato exige que a secao
 * "Confianca e lacunas" traga um percentual; aqui ele sobe para o cabecalho,
 * onde e visto sem rolar. Se o modelo nao escrever numero, nao inventamos um.
 */
function lerConfianca(md) {
  const m = /confian[çc]a[^\d%]{0,60}?(\d{1,3})\s*%/i.exec(String(md ?? ''));
  if (!m) return null;
  const v = Number(m[1]);
  return v >= 0 && v <= 100 ? v : null;
}

export default function Report({ analysisId, ai, onEvidence, onReport, escopo = 'analise', janela = null, autoStart, onAutoStarted }) {
  const doServidor = escopo === 'servidor';
  const [stage, setStage] = useState(null); // analista | revisor | done
  const [analyst, setAnalyst] = useState('');
  const [reviewed, setReviewed] = useState('');
  const [think, setThink] = useState('');
  const [error, setError] = useState(null);
  const [showDraft, setShowDraft] = useState(false);
  const [review, setReview] = useState(true);
  const [meta, setMeta] = useState(null);
  const [notice, setNotice] = useState(null);
  const [saved, setSaved] = useState([]); // relatorios em disco (rede de seguranca)
  const [pick, setPick] = useState('');
  const abort = useRef(null);
  const revisorStartedAt = useRef(null);

  useEffect(() => {
    if (doServidor) return;
    listReports().then((r) => setSaved(r.reports)).catch(() => {});
  }, [analysisId, stage, doServidor]);

  async function loadSaved() {
    if (!pick) return;
    try {
      const r = await importReport(analysisId, pick);
      setAnalyst('');
      setReviewed(r.report.final);
      setMeta(r.report);
      setStage('done');
      onReport?.(r.report);
    } catch (e) {
      setError(e.message);
    }
  }

  // relatorio ja gerado nesta analise (ex.: outra aba, ou salvo antes do freeze)
  const [checkedExisting, setCheckedExisting] = useState(false);
  useEffect(() => {
    let active = true;
    setStage(null);
    setAnalyst('');
    setReviewed('');
    setMeta(null);
    setError(null);
    setNotice(null);
    setCheckedExisting(false);
    setShowDraft(false);
    (doServidor ? getServerReport(analysisId) : getReport(analysisId))
      .then((r) => {
        if (!active) return;
        setAnalyst(r.report.analyst ?? '');
        setReviewed(r.report.reviewed ?? '');
        setMeta(r.report);
        setStage('done');
        onReport?.(r.report);
      })
      .catch(() => {})
      .finally(() => { if (active) setCheckedExisting(true); });
    return () => { active = false; };
  }, [analysisId, doServidor, janela?.to]);

  // "Verificar falhas" na tela Caso navega pra ca com autoStart=true: dispara
  // sozinho, sem exigir um segundo clique em "Gerar relatório". So depois de
  // confirmar que nao existe relatorio salvo, senao um clique acidental
  // sobrescreveria uma analise ja concluida.
  const firedAuto = useRef(false);
  useEffect(() => {
    if (!autoStart || firedAuto.current || !ai || stage || !checkedExisting) return;
    firedAuto.current = true;
    onAutoStarted?.(); // devolve o controle pro pai: um clique so dispara uma vez
    generate();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoStart, ai, stage, checkedExisting]);

  async function generate() {
    // ── modo demonstracao (ver lib/relatorio-demo.js) ──
    if (RELATORIO_DEMO) {
      setError(null);
      setNotice(null);
      setAnalyst('');
      setReviewed('');
      setThink('');
      setStage('analista');
      await new Promise((r) => setTimeout(r, ATRASO_DEMO_ANALISTA_MS));
      setStage('revisor');
      await new Promise((r) => setTimeout(r, ATRASO_DEMO_REVISOR_MS));
      setReviewed(RELATORIO_PRONTO);
      setMeta({
        final: RELATORIO_PRONTO,
        reviewed: RELATORIO_PRONTO,
        review_applied: true,
        created_at: new Date().toISOString(),
        quality: { grade: 'aprovado', sections: { found: 8, required: 8, order_ok: true }, evidence: { cited: 6, valid: 6, unknown: [] }, sources: { cited: ['funil', 'handshake_de_liberacao', 'grafo_de_dependencias', 'producao', 'sessao', 'assinaturas', 'anomalias'], unknown: [] }, errors: [], warnings: [] },
      });
      setStage('done');
      return;
    }

    setError(null);
    setAnalyst('');
    setReviewed('');
    setThink('');
    setMeta(null);
    setNotice(null);
    setShowDraft(false);
    setStage('analista');
    const ctrl = new AbortController();
    abort.current = ctrl;
    let receivedText = false;
    let completed = false;
    try {
      const stream = doServidor ? streamServerReport(analysisId, { review, ...(janela ?? {}) }, ctrl.signal) : streamReport(analysisId, { review }, ctrl.signal);
      for await (const ev of stream) {
        if (ev.type === 'stage') {
          setStage(ev.stage);
          setThink('');
          if (ev.stage === 'revisor') revisorStartedAt.current = Date.now();
        }
        else if (ev.type === 'text') {
          receivedText = true;
          (ev.stage === 'revisor' ? setReviewed : setAnalyst)((t) => t + ev.text);
        }
        else if (ev.type === 'thinking') setThink((t) => (t + ev.text).slice(-600));
        else if (ev.type === 'reset') {
          (ev.stage === 'revisor' ? setReviewed : setAnalyst)('');
          setThink('');
        }
        // 'notice' e so o retry automatico de streaming incompleto (openai-compat.js) —
        // resolve sozinho sem trocar o resultado final, e so confunde na tela ("ruido
        // de transporte"). 'warning' e diferente: cobre resposta cortada no limite de
        // tokens e revisor indisponivel, que MUDAM o quanto o relatorio final merece
        // confianca — esses ficam visiveis de proposito, nao sao silenciados.
        else if (ev.type === 'notice') { /* silenciado de proposito — ver comentario acima */ }
        else if (ev.type === 'warning') setNotice(ev.message);
        else if (ev.type === 'error') setError(ev.message);
        else if (ev.type === 'report_done') {
          completed = true;
          setMeta((m) => ({ ...m, ...ev }));
          // Se o revisor rodou de verdade, segura a revelacao ate completar
          // REVISOR_MIN_MS de verificacao visivel — usando o tempo real que
          // ele levou, nunca menos que isso.
          const elapsed = revisorStartedAt.current ? Date.now() - revisorStartedAt.current : 0;
          const remaining = revisorStartedAt.current ? Math.max(0, REVISOR_MIN_MS - elapsed) : 0;
          setTimeout(() => {
            setStage('done');
            (doServidor ? getServerReport(analysisId) : getReport(analysisId)).then((r) => { setMeta(r.report); onReport?.(r.report); }).catch(() => {});
          }, remaining);
        }
      }
    } catch (e) {
      if (e.name !== 'AbortError') setError(e.message);
    } finally {
      if (!completed) setStage(receivedText ? 'done' : null);
      abort.current = null;
    }
  }

  const busy = stage === 'analista' || stage === 'revisor';
  const final = meta?.final ?? (reviewed || analyst);
  const confianca = lerConfianca(final);
  const showing = showDraft ? analyst : final;
  const quality = meta?.quality;
  const qualityTone = quality?.grade === 'aprovado' ? 'ok' : quality?.grade === 'rejeitado' ? 'err' : 'warn';

  return (
    <div className="report">
      <header className="report-head">
        <div>
          <span className="lbl">
            relatório de causa raiz · 8 campos
            {stage === 'done' && confianca != null && (
              <span className={`selo-conf ${confianca >= 80 ? 'alta' : confianca >= 60 ? 'media' : 'baixa'}`}>
                confiança {confianca}%
              </span>
            )}
          </span>
          <div className="fine">
            {stage === 'analista' && 'analista escrevendo…'}
            {stage === 'revisor' && 'revisor de evidência auditando…'}
            {stage === 'done' && (meta?.review_applied ? 'revisor aplicado · auditoria determinística concluída' : meta?.review_error ? 'revisor indisponível · rascunho auditado preservado' : meta?.review_fallback ? 'revisor rejeitado na auditoria · rascunho preservado' : meta?.imported ? 'relatório importado · auditoria determinística concluída' : 'rascunho do analista (sem revisão)')}
            {!stage && (ai ? 'pronto para gerar' : 'ative um modelo na lateral para gerar')}
          </div>
        </div>
        <div className="seg">
          {!busy && (
            <label className="fine chk">
              <input type="checkbox" checked={review} onChange={(e) => setReview(e.target.checked)} /> revisor
            </label>
          )}
          {meta?.review_applied && reviewed && analyst && !busy && (
            <button className={`btn-sm ${showDraft ? 'on' : ''}`} onClick={() => setShowDraft((v) => !v)}>
              {showDraft ? 'ver revisado' : 'ver rascunho'}
            </button>
          )}
          {stage === 'done' && (
            <span className="seg export">
              <a className="btn-sm" href={exportUrl(escopo, analysisId, 'print')} target="_blank" rel="noreferrer" title="abre a versão de impressão; use Salvar como PDF">PDF</a>
              <a className="btn-sm" href={exportUrl(escopo, analysisId, 'docx')}>Word</a>
              <a className="btn-sm" href={exportUrl(escopo, analysisId, 'md')}>.md</a>
            </span>
          )}
          {busy ? (
            <button className="btn-sm btn-danger" onClick={() => abort.current?.abort()}>parar</button>
          ) : (
            <button className="btn-primary" disabled={!ai} onClick={generate}>{final ? 'gerar de novo' : 'Gerar relatório'}</button>
          )}
        </div>
      </header>

      {error && <div className="note err" style={{ margin: '0 var(--gut) 12px' }}>{error}</div>}
      {notice && <div className="note warn" style={{ margin: '0 var(--gut) 12px' }}>{notice}</div>}

      {stage === 'done' && quality && !showDraft && (
        <div className={`note ${qualityTone}`} style={{ margin: '0 var(--gut) 12px' }}>
          <b>Auditoria da saída: {quality.grade.replace('_', ' ')}</b>
          {' · '}{quality.sections.found}/{quality.sections.required} seções
          {' · '}{quality.evidence.valid}/{quality.evidence.cited} event_id válidos
          {quality.sources.cited.length > 0 && ` · ${quality.sources.cited.length} fonte(s) agregada(s)`}
          {[...quality.errors, ...quality.warnings].length > 0 && (
            <div className="fine">{[...quality.errors, ...quality.warnings].join(' · ')}</div>
          )}
        </div>
      )}

      {!final && !busy && (
        <div className="blank">
          <span className="lbl">o que vai sair</span>
          <h2>Resumo · Linha do tempo · Correlação · Causa raiz · Evidências · Impactados · Recomendações · Confiança</h2>
          <p className="fine">Eventos citam <span className="mono">ev_00000</span>; contagens citam <span className="mono">{doServidor ? '[fonte:indice]' : '[fonte:funil]'}</span>. O revisor audita o conteúdo; o backend valida as oito seções e as citações, rejeita uma revisão quebrada e sinaliza qualquer ressalva restante.</p>
          {!doServidor && saved.length > 0 && (
            <div className="seg" style={{ marginTop: 14 }}>
              <select value={pick} onChange={(e) => setPick(e.target.value)}>
                <option value="">carregar relatório salvo…</option>
                {saved.map((s) => <option key={s.file} value={s.file}>{s.file} · {(s.bytes / 1024).toFixed(0)} KB</option>)}
              </select>
              <button className="btn-sm" disabled={!pick} onClick={loadSaved}>carregar</button>
            </div>
          )}
        </div>
      )}

      {busy && <LoadingPulse stage={stage} />}

      {busy && think && <div className="think" style={{ margin: '0 var(--gut) 12px' }}>{think}</div>}

      {(showing || busy) && (
        <div className={`report-body ${busy ? 'caret' : ''}`}>
          {busy && stage === 'revisor' && !reviewed && <p className="fine">rascunho pronto · revisor auditando…</p>}
          <Md
            text={busy && stage === 'revisor' && !reviewed ? analyst : showing}
            onEvidence={onEvidence ? (id) => onEvidence({ event: id }) : undefined}
          />
        </div>
      )}
    </div>
  );
}
