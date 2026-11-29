import { useEffect, useLayoutEffect, useMemo, useRef } from 'react';
import * as api from '../../lib/api.js';
import { useKept } from '../../lib/keep.js';
import { n, VERDICT, STAGE_LABEL } from '../../lib/format.js';
import { Icon, Sev, Spinner } from '../ui.jsx';
import { EXAMPLES } from './examples.js';

/**
 * TESTE AQUI — o produto na primeira tela, sem cadastro.
 *
 * As linhas coladas vao para o MESMO motor da ferramenta e do laboratorio (upload
 * comum, analise comum) e voltam com o veredito, o caso e a linha que prova cada
 * alerta. A citacao aponta a linha do texto da propria pessoa: ela confere ali
 * mesmo, sem confiar em ninguem.
 */
const LH = 20; // altura da linha do editor (px): o destaque e a numeracao dependem dela
const MAX_CHARS = 200_000;
const uniq = (xs) => [...new Set(xs)];

export default function Playground({ onOpen, notify }) {
  // tudo guardado na memoria da aba: abrir a analise completa e voltar encontra o
  // texto, o resultado e a linha destacada onde estavam (sem analisar de novo)
  const [exId, setExId] = useKept('teste:exemplo', EXAMPLES[0].id);
  const [text, setText] = useKept('teste:texto', EXAMPLES[0].text);
  const [state, setState] = useKept('teste:estado', 'idle'); // idle | running | done | error
  const [res, setRes] = useKept('teste:resultado', null);
  const [error, setError] = useKept('teste:erro', null);
  const [hl, setHl] = useKept('teste:linha', null);
  const [scroll, setScroll] = useKept('teste:rolagem', 0);
  const area = useRef(null);
  const gutter = useRef(null);
  const out = useRef(null);
  const editor = useRef(null);
  // voltou para a pagina: o editor rola ate onde estava (o destaque depende disso).
  // So ao montar: depois, quem manda e a rolagem do proprio editor
  useLayoutEffect(() => {
    if (area.current) area.current.scrollTop = scroll;
    if (gutter.current) gutter.current.scrollTop = scroll;
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  // no celular o resultado fica abaixo do editor: ele sobe para a vista quando chega
  // (so quando acabou de chegar; voltando de outra pagina, a pessoa fica onde estava)
  const prevState = useRef(state);
  useEffect(() => {
    const was = prevState.current;
    prevState.current = state;
    if (state !== 'done' || was !== 'running' || !out.current) return;
    const r = out.current.getBoundingClientRect();
    if (r.top > window.innerHeight * 0.75 || r.top < 0) out.current.scrollIntoView({ behavior: window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });
  }, [state]);
  const lines = useMemo(() => text.split('\n'), [text]);
  const example = EXAMPLES.find((e) => e.id === exId);
  // editou o exemplo (ou colou outro log): o botao dele deixa de aparecer marcado
  // e volta a servir para restaurar o texto original
  const edited = !example || text !== example.text;
  const stale = res && res.text !== text;

  const pick = (ex) => {
    setExId(ex.id);
    setText(ex.text);
    setRes(null);
    setHl(null);
    setState('idle');
    setError(null);
    setScroll(0);
    if (area.current) area.current.scrollTop = 0;
    if (gutter.current) gutter.current.scrollTop = 0;
  };

  const run = async () => {
    const body = text.trim();
    if (!body) return;
    if (body.length > MAX_CHARS) return notify?.('Texto grande demais para colar aqui: use "Analisar arquivos", no topo, para enviar o arquivo.');
    setState('running');
    setError(null);
    setHl(null);
    const t0 = performance.now();
    try {
      const file = new File([text], 'colado.log', { type: 'text/plain' });
      let a = await api.uploadFiles([file], { name: 'Teste rápido (texto colado)' });
      // a analise roda na fila do servidor: chega em fracao de segundo
      for (let i = 0; i < 120 && !['ready', 'error'].includes(a.status); i++) {
        await new Promise((r) => setTimeout(r, 250));
        a = await api.getAnalysis(a.id);
      }
      if (a.status !== 'ready') throw new Error(a.error ?? 'A análise demorou demais. Tente de novo.');
      const o = await api.getOverview(a.id);
      setRes({ id: a.id, o, text, ms: a.progress?.elapsed_ms ?? null, total: Math.round(performance.now() - t0) });
      setState('done');
    } catch (err) {
      setError(err.message);
      setState('error');
    }
  };

  // a citacao leva o editor ate a linha e a destaca
  const focusLine = (ln) => {
    setHl(ln);
    const el = area.current;
    if (!el) return;
    // editor fora da tela (celular, resultado embaixo): volta ate ele
    const box = editor.current?.getBoundingClientRect();
    if (box && (box.top < 70 || box.bottom > window.innerHeight)) editor.current.scrollIntoView({ block: 'center' });
    el.scrollTop = Math.max(0, (ln - 1) * LH - el.clientHeight / 2 + LH);
    setScroll(el.scrollTop);
    if (gutter.current) gutter.current.scrollTop = el.scrollTop;
  };

  const o = res?.o;
  const verdict = o ? (o.assessment.unrecognized ? { label: 'Formato não reconhecido' } : VERDICT[o.assessment.verdict]) : null;
  const fileLines = (ids) => uniq((ids ?? []).map((id) => o.events[id]?.raw_ref).filter((r) => r?.file === 'colado.log').map((r) => r.line_no)).sort((x, y) => x - y);
  const attackers = o ? (o.actors ?? []).filter((x) => ['invasor', 'suspeito', 'atacante', 'ruido'].includes(x.role)).slice(0, 3) : [];

  return (
    <div className="pg">
      <div className="pg-in">
        <div className="pg-examples" role="group" aria-label="Exemplos prontos">
          {EXAMPLES.map((ex) => {
            const on = ex.id === exId && !edited;
            return (
              <button key={ex.id} type="button" className={`pg-ex${on ? ' on' : ''}`} aria-pressed={on} onClick={() => !on && pick(ex)} title={ex.id === exId && edited ? 'Voltar ao texto original deste exemplo' : undefined}>
                {ex.label}
              </button>
            );
          })}
        </div>
        <div className="pg-editor" ref={editor} style={{ '--lh': `${LH}px` }}>
          <div className="pg-gutter" ref={gutter} aria-hidden="true">
            {lines.map((_, i) => (
              <span key={i} className={hl === i + 1 && !stale ? 'on' : ''}>
                {i + 1}
              </span>
            ))}
          </div>
          <div className="pg-area">
            {hl && !stale && <span className="pg-hl" style={{ top: (hl - 1) * LH - scroll + 10 }} aria-hidden="true" />}
            <textarea
              ref={area}
              value={text}
              onChange={(e) => setText(e.target.value)}
              onScroll={(e) => {
                setScroll(e.target.scrollTop);
                if (gutter.current) gutter.current.scrollTop = e.target.scrollTop;
              }}
              wrap="off"
              spellCheck={false}
              autoCapitalize="off"
              autoCorrect="off"
              aria-label="Linhas de log para analisar (edite à vontade ou cole as suas)"
            />
          </div>
        </div>
        <div className="pg-actions">
          <button type="button" className="btn btn-primary" onClick={run} disabled={state === 'running' || !text.trim()}>
            {state === 'running' ? <Spinner label="Analisando" /> : <Icon name="play" />} {state === 'running' ? 'Analisando…' : 'Analisar estas linhas'}
          </button>
          <span className="muted small">
            {n(lines.filter((l) => l.trim()).length)} linhas · auth.log, syslog, journald ou access.log · apagado em até 30 min sem uso
          </span>
        </div>
        {/* a dica fala do exemplo: some quando o texto ja e outro */}
        {example?.tip && !edited && <p className="pg-tip">{example.tip}</p>}
      </div>

      <div className="pg-out" ref={out} aria-live="polite" aria-busy={state === 'running'}>
        {state === 'idle' && (
          <div className="pg-empty">
            <Icon name="target" size={28} />
            <p>O resultado aparece aqui: o veredito, o caso, os alertas e a linha de log de cada um.</p>
            <p className="muted small">O mesmo motor da instalação e do laboratório. Sem IA, sem chave, sem cadastro.</p>
          </div>
        )}
        {state === 'running' && (
          <div className="pg-empty">
            <Spinner label="Analisando" />
            <p>Lendo as linhas, aplicando 45 regras, ligando as evidências…</p>
          </div>
        )}
        {state === 'error' && (
          <div className="notice sev-alta" role="alert" style={{ '--c': 'var(--high)', '--cs': 'var(--high-soft)' }}>
            <Icon name="alert" />
            <span>{error}</span>
          </div>
        )}
        {state === 'done' && o && (
          <div className="pg-res">
            <div className={`pg-verdict v-${o.assessment.unrecognized ? 'nao_reconhecido' : o.assessment.verdict}`}>
              <div className="pg-verdict-top">
                <span className="muted small">veredito</span>
                <Sev value={o.assessment.severity} />
              </div>
              <b>{verdict?.label ?? o.assessment.verdict}</b>
              <p>{o.assessment.why?.[0]}</p>
              <span className="pg-meta">
                {n(o.funnel.lines)} linhas · {res.ms !== null ? `${n(res.ms)} ms no servidor` : ''} · {o.alerts.length} alerta{o.alerts.length === 1 ? '' : 's'} · {o.cases.length} caso{o.cases.length === 1 ? '' : 's'}
              </span>
              {stale && <span className="pg-stale">Você editou o texto depois da análise: as linhas citadas são da versão analisada.</span>}
            </div>

            {o.cases.map((c) => (
              <div key={c.id} className="pg-case">
                <b>{c.title}</b>
                <span className="pg-stages">
                  {c.stages.map((st) => (
                    <span key={st} className="tag">
                      {STAGE_LABEL[st] ?? st}
                    </span>
                  ))}
                </span>
              </div>
            ))}

            {o.alerts.length > 0 ? (
              <ol className="pg-alerts">
                {o.alerts.slice(0, 6).map((al) => {
                  const lns = fileLines(al.evidence);
                  return (
                    <li key={al.id} className={`sev-${al.severity}`}>
                      <span className="pg-dot" aria-hidden="true" />
                      <div>
                        <b>{al.title}</b>
                        <p>{al.reason}</p>
                        {lns.length > 0 && (
                          <span className="pg-cites">
                            evidência:
                            {lns.slice(0, 6).map((ln) => (
                              <button key={ln} type="button" className={`ev${hl === ln ? ' on' : ''}`} onClick={() => focusLine(ln)} aria-label={`Mostrar a linha ${ln}`}>
                                linha {ln}
                              </button>
                            ))}
                          </span>
                        )}
                      </div>
                    </li>
                  );
                })}
              </ol>
            ) : (
              attackers.length > 0 && (
                <ul className="pg-actors">
                  {attackers.map((x) => (
                    <li key={x.ip}>
                      <span className="mono">{x.ip}</span> {n(x.ssh?.failed ?? 0)} senha{x.ssh?.failed === 1 ? '' : 's'} errada{x.ssh?.failed === 1 ? '' : 's'}
                      {x.ssh?.users_tried ? `, ${n(x.ssh.users_tried)} conta${x.ssh.users_tried === 1 ? '' : 's'} tentada${x.ssh.users_tried === 1 ? '' : 's'}` : ''}
                      {['invasor', 'suspeito'].includes(x.role) ? ', e depois entrou' : ', nenhum acesso'}
                    </li>
                  ))}
                </ul>
              )
            )}

            {hl && (
              <div className="pg-raw">
                <span>linha {hl} do texto analisado</span>
                <code>{res.text.split('\n')[hl - 1]}</code>
              </div>
            )}

            <div className="pg-next">
              <button type="button" className="btn" onClick={() => onOpen(res.id)}>
                <Icon name="file" /> Abrir a análise completa
              </button>
              <span className="muted small">relatório auditado, linha do tempo e comandos de contenção</span>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
