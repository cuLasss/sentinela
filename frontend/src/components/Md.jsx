/**
 * Markdown minimo para o relatorio e o chat: cabecalhos "## ", listas, negrito,
 * `codigo`, blocos ``` — e o que importa: todo `ev_00013` vira um botao que abre
 * a linha crua do arquivo (SDD M7). Sem dependencia: o relatorio e texto
 * controlado pelo nosso prompt, nao HTML arbitrario.
 */

const EV_RE = /(ev_\d{5})/g;

function Inline({ text, onEvidence }) {
  // divide por evidencia primeiro; dentro de cada pedaco, negrito e codigo
  const parts = text.split(EV_RE);
  return parts.map((p, i) => {
    if (/^ev_\d{5}$/.test(p)) {
      if (!onEvidence) return <code key={i}>{p}</code>;
      return (
        <button key={i} type="button" className="evlink" onClick={() => onEvidence?.(p)} title="abrir a linha crua no arquivo">
          {p}
        </button>
      );
    }
    const segs = p.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
    return segs.map((s, j) => {
      if (s.startsWith('**') && s.endsWith('**')) return <b key={`${i}-${j}`}>{s.slice(2, -2)}</b>;
      if (s.startsWith('`') && s.endsWith('`')) return <code key={`${i}-${j}`}>{s.slice(1, -1)}</code>;
      return <span key={`${i}-${j}`}>{s}</span>;
    });
  });
}

export default function Md({ text, onEvidence }) {
  if (!text) return null;
  const lines = text.split('\n');
  const out = [];
  let list = null; // { tag: 'ul'|'ol', items: [] }
  let code = null;

  const flushList = () => {
    if (!list) return;
    const Tag = list.tag;
    out.push(
      <Tag key={`l${out.length}`}>
        {list.items.map((it, i) => (
          <li key={i}>
            <Inline text={it} onEvidence={onEvidence} />
          </li>
        ))}
      </Tag>,
    );
    list = null;
  };

  for (const raw of lines) {
    const line = raw.replace(/\s+$/, '');
    if (code !== null) {
      if (line.startsWith('```')) {
        out.push(<pre key={`c${out.length}`}>{code.join('\n')}</pre>);
        code = null;
      } else code.push(raw);
      continue;
    }
    if (line.startsWith('```')) {
      flushList();
      code = [];
      continue;
    }
    const h = /^(#{1,4})\s+(.*)$/.exec(line);
    if (h) {
      flushList();
      const lvl = h[1].length;
      const Tag = lvl <= 2 ? 'h3' : 'h4';
      out.push(
        <Tag key={`h${out.length}`} className={lvl <= 2 ? 'md-h2' : 'md-h3'}>
          <Inline text={h[2]} onEvidence={onEvidence} />
        </Tag>,
      );
      continue;
    }
    const ul = /^\s*[-*•]\s+(.*)$/.exec(line);
    const ol = /^\s*\d+[.)]\s+(.*)$/.exec(line);
    if (ul || ol) {
      const tag = ul ? 'ul' : 'ol';
      if (!list || list.tag !== tag) {
        flushList();
        list = { tag, items: [] };
      }
      list.items.push((ul ?? ol)[1]);
      continue;
    }
    flushList();
    if (!line.trim()) continue;
    out.push(
      <p key={`p${out.length}`}>
        <Inline text={line} onEvidence={onEvidence} />
      </p>,
    );
  }
  flushList();
  if (code !== null) out.push(<pre key="ctail">{code.join('\n')}</pre>);
  return <div className="md">{out}</div>;
}
