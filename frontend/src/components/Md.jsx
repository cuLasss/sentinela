/**
 * Markdown do relatorio e do chat — so o que o nosso contrato produz:
 * cabecalhos "## ", listas, **negrito**, _italico_, `codigo`, blocos ```.
 * O que importa: todo ev_00000 vira um botao que abre a linha crua do log, e
 * todo [fonte:bloco] vira uma etiqueta discreta dizendo de onde veio o numero.
 * Sem HTML cru: o texto vem de um modelo e nunca e injetado como HTML.
 */

import { Ev } from './ui.jsx';
import { slug } from '../lib/format.js';

const TOKEN = /(ev_\d{5,}|\[fonte:[a-z_]+\]|\*\*[^*]+\*\*|`[^`]+`|(?<![\w*])_[^_\n]+_(?![\w*]))/g;
const FONTE = {
  funil: 'funil',
  triagem: 'triagem',
  casos: 'casos',
  alertas: 'alertas',
  atores: 'atores',
  sessoes_de_login: 'sessões de login',
  linha_do_tempo: 'linha do tempo',
  ruido_de_fundo: 'ruído de fundo',
  tentativas_de_injecao: 'injeção',
  rajadas_operacionais: 'rajadas',
  assinaturas: 'assinaturas',
  lacunas: 'lacunas',
  ambiente: 'ambiente',
  fontes: 'fontes',
};

function Inline({ text, onEvidence }) {
  return text.split(TOKEN).map((p, i) => {
    if (!p) return null;
    if (/^ev_\d{5,}$/.test(p)) return <Ev key={i} id={p} onOpen={onEvidence} />;
    const f = /^\[fonte:([a-z_]+)\]$/.exec(p);
    if (f) return (
      <span key={i} className="src" title={`Número contado em código: bloco ${f[1]}`}>
        {FONTE[f[1]] ?? f[1]}
      </span>
    );
    if (p.startsWith('**') && p.endsWith('**')) return <strong key={i}>{p.slice(2, -2)}</strong>;
    if (p.startsWith('`') && p.endsWith('`')) return <code key={i}>{p.slice(1, -1)}</code>;
    if (p.startsWith('_') && p.endsWith('_') && p.length > 2) return <em key={i}>{p.slice(1, -1)}</em>;
    return <span key={i}>{p}</span>;
  });
}

export function sectionsOf(text) {
  return [...String(text ?? '').matchAll(/^##\s+(.+?)\s*$/gm)].map((m) => ({ title: m[1].replace(/[*_`]/g, ''), id: `sec-${slug(m[1])}` }));
}

export default function Md({ text, onEvidence, streaming = false }) {
  if (!text) return null;
  const out = [];
  let list = null;
  let para = [];
  let code = null;

  const flushPara = () => {
    if (!para.length) return;
    out.push(
      <p key={`p${out.length}`}>
        <Inline text={para.join(' ')} onEvidence={onEvidence} />
      </p>,
    );
    para = [];
  };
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

  for (const raw of String(text).split('\n')) {
    const line = raw.replace(/\s+$/, '');
    if (code !== null) {
      if (line.startsWith('```')) {
        out.push(<pre key={`c${out.length}`}>{code.join('\n')}</pre>);
        code = null;
      } else code.push(raw);
      continue;
    }
    if (line.startsWith('```')) {
      flushPara();
      flushList();
      code = [];
      continue;
    }
    const h = /^(#{2,4})\s+(.+)$/.exec(line);
    if (h) {
      flushPara();
      flushList();
      const title = h[2].replace(/[*_`]/g, '');
      const Tag = h[1].length === 2 ? 'h2' : 'h3';
      out.push(
        <Tag key={`h${out.length}`} id={h[1].length === 2 ? `sec-${slug(title)}` : undefined}>
          {title}
        </Tag>,
      );
      continue;
    }
    const li = /^\s*(?:[-*]|(\d+)[.)])\s+(.*)$/.exec(line);
    if (li) {
      flushPara();
      const tag = li[1] ? 'ol' : 'ul';
      if (!list || list.tag !== tag) {
        flushList();
        list = { tag, items: [] };
      }
      list.items.push(li[2]);
      continue;
    }
    if (!line.trim()) {
      flushPara();
      flushList();
      continue;
    }
    // "Severidade do incidente: alta" e "Veredito: ..." sao linhas proprias,
    // nao frases de paragrafo
    const kv = /^\**(Severidade do incidente|Veredito|Confiança)\**\s*:\s*(.+)$/i.exec(line.trim());
    if (kv && !list) {
      flushPara();
      out.push(
        <p key={`k${out.length}`} className="keyline">
          <strong>{kv[1]}:</strong> <Inline text={kv[2].replace(/\*\*/g, '')} onEvidence={onEvidence} />
        </p>,
      );
      continue;
    }
    if (list) list.items[list.items.length - 1] += ` ${line.trim()}`;
    else para.push(line.trim());
  }
  if (code !== null) out.push(<pre key={`c${out.length}`}>{code.join('\n')}</pre>);
  flushPara();
  flushList();
  return <div className={`prose${streaming ? ' caret' : ''}`}>{out}</div>;
}
