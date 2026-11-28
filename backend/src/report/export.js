/**
 * Export do relatorio para .docx (OOXML de verdade) e .html imprimivel.
 *
 * POR QUE ESCREVER O ZIP NA MAO. Um .docx e um zip com meia duzia de XMLs. As
 * bibliotecas do ecossistema (docx, jszip, archiver) resolveriam, mas entrariam
 * como dependencia nova no dia do freeze, e o que precisamos e pequeno e
 * estavel: entradas STORED (sem compressao) evitam zlib e deixam o formato do
 * arquivo obvio de auditar. Word e LibreOffice abrem stored sem reclamar.
 *
 * O PDF NAO SAI DAQUI, de proposito: a VPS nao tem Chromium, e embutir um motor
 * de PDF para gerar um documento de texto seria caro e fragil. O caminho e o
 * `.html` imprimivel — o navegador do operador ja tem o melhor renderizador de
 * PDF disponivel, e "Salvar como PDF" e um clique com fidelidade total.
 */

import { deflateRawSync } from 'node:zlib';

// ───────────────────────────── zip minimo ────────────────────────────────────

const CRC = (() => {
  const t = new Int32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[i] = c;
  }
  return t;
})();

function crc32(buf) {
  let c = -1;
  for (let i = 0; i < buf.length; i++) c = CRC[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ -1) >>> 0;
}

/**
 * Monta um zip com as entradas dadas. DEFLATE quando compensa, STORED quando
 * nao — um XML de 200 bytes fica maior comprimido.
 */
function zip(entries) {
  const locais = [];
  const centrais = [];
  let offset = 0;

  for (const [nome, conteudo] of entries) {
    const dados = Buffer.from(conteudo, 'utf8');
    const comprimido = deflateRawSync(dados);
    const usaDeflate = comprimido.length < dados.length;
    const corpo = usaDeflate ? comprimido : dados;
    const metodo = usaDeflate ? 8 : 0;
    const nomeBuf = Buffer.from(nome, 'utf8');
    const crc = crc32(dados);

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4); // versao necessaria
    local.writeUInt16LE(0, 6); // flags
    local.writeUInt16LE(metodo, 8);
    local.writeUInt16LE(0, 10); // hora
    local.writeUInt16LE(0x21, 12); // data (1980-01-01: reprodutivel)
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(corpo.length, 18);
    local.writeUInt32LE(dados.length, 22);
    local.writeUInt16LE(nomeBuf.length, 26);
    local.writeUInt16LE(0, 28);
    locais.push(local, nomeBuf, corpo);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0, 8);
    central.writeUInt16LE(metodo, 10);
    central.writeUInt16LE(0, 12);
    central.writeUInt16LE(0x21, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(corpo.length, 20);
    central.writeUInt32LE(dados.length, 24);
    central.writeUInt16LE(nomeBuf.length, 28);
    central.writeUInt32LE(0, 38); // atributos externos
    central.writeUInt32LE(offset, 42);
    centrais.push(central, nomeBuf);

    offset += local.length + nomeBuf.length + corpo.length;
  }

  const corpoCentral = Buffer.concat(centrais);
  const fim = Buffer.alloc(22);
  fim.writeUInt32LE(0x06054b50, 0);
  fim.writeUInt16LE(entries.length, 8);
  fim.writeUInt16LE(entries.length, 10);
  fim.writeUInt32LE(corpoCentral.length, 12);
  fim.writeUInt32LE(offset, 16);
  return Buffer.concat([...locais, corpoCentral, fim]);
}

// ─────────────────────────── markdown → blocos ───────────────────────────────

const esc = (s) =>
  String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

/**
 * Reconhece o subconjunto que os agentes de fato produzem: `## titulo`,
 * `- item`, `1. item`, **negrito**, `codigo` e paragrafo. Nada alem disso —
 * markdown completo aqui seria escopo sem demanda.
 */
export function parseBlocos(markdown) {
  const blocos = [];
  for (const bruta of String(markdown ?? '').split('\n')) {
    const linha = bruta.replace(/\s+$/, '');
    if (!linha.trim()) continue;
    const h = /^(#{1,4})\s+(.*)$/.exec(linha);
    if (h) {
      blocos.push({ tipo: 'titulo', nivel: h[1].length, texto: h[2] });
      continue;
    }
    const li = /^\s*(?:[-*•]|\d+[.)])\s+(.*)$/.exec(linha);
    if (li) {
      blocos.push({ tipo: 'item', texto: li[1] });
      continue;
    }
    blocos.push({ tipo: 'paragrafo', texto: linha.trim() });
  }
  return blocos;
}

/** Divide em pedacos com negrito/codigo marcados — vira <w:r> no docx, <b>/<code> no html. */
function pedacos(texto) {
  return String(texto)
    .split(/(\*\*[^*]+\*\*|`[^`]+`)/g)
    .filter(Boolean)
    .map((p) => {
      if (p.startsWith('**') && p.endsWith('**')) return { t: p.slice(2, -2), negrito: true };
      if (p.startsWith('`') && p.endsWith('`')) return { t: p.slice(1, -1), mono: true };
      return { t: p };
    });
}

// ──────────────────────────────── docx ───────────────────────────────────────

const runXml = (p) =>
  `<w:r><w:rPr>${p.negrito ? '<w:b/>' : ''}${p.mono ? '<w:rFonts w:ascii="Consolas" w:hAnsi="Consolas"/>' : ''}</w:rPr>` +
  `<w:t xml:space="preserve">${esc(p.t)}</w:t></w:r>`;

function paragrafoXml(bloco) {
  const runs = pedacos(bloco.texto).map(runXml).join('');
  if (bloco.tipo === 'titulo') {
    const estilo = bloco.nivel <= 2 ? 'Heading1' : 'Heading2';
    return `<w:p><w:pPr><w:pStyle w:val="${estilo}"/></w:pPr>${runs}</w:p>`;
  }
  if (bloco.tipo === 'item') {
    return `<w:p><w:pPr><w:ind w:left="360" w:hanging="180"/></w:pPr><w:r><w:t xml:space="preserve">• </w:t></w:r>${runs}</w:p>`;
  }
  return `<w:p>${runs}</w:p>`;
}

/** Documento Word (OOXML) a partir do markdown do relatorio. */
export function docx({ titulo, subtitulo, markdown }) {
  const corpo = [
    `<w:p><w:pPr><w:pStyle w:val="Title"/></w:pPr><w:r><w:t xml:space="preserve">${esc(titulo)}</w:t></w:r></w:p>`,
    subtitulo
      ? `<w:p><w:pPr><w:pStyle w:val="Subtitle"/></w:pPr><w:r><w:t xml:space="preserve">${esc(subtitulo)}</w:t></w:r></w:p>`
      : '',
    ...parseBlocos(markdown).map(paragrafoXml),
  ].join('');

  const document = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>${corpo}<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1134"/></w:sectPr></w:body></w:document>`;

  const styles = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
<w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:pPr><w:spacing w:after="120"/></w:pPr><w:rPr><w:b/><w:sz w:val="44"/><w:color w:val="0B6B44"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Subtitle"><w:name w:val="Subtitle"/><w:pPr><w:spacing w:after="240"/></w:pPr><w:rPr><w:sz w:val="20"/><w:color w:val="666666"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:pPr><w:spacing w:before="280" w:after="120"/><w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:b/><w:sz w:val="28"/><w:color w:val="0B6B44"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:pPr><w:spacing w:before="200" w:after="80"/><w:outlineLvl w:val="1"/></w:pPr><w:rPr><w:b/><w:sz w:val="24"/></w:rPr></w:style>
</w:styles>`;

  return zip([
    ['[Content_Types].xml', `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/></Types>`],
    ['_rels/.rels', `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>`],
    ['word/_rels/document.xml.rels', `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>`],
    ['word/styles.xml', styles],
    ['word/document.xml', document],
  ]);
}

// ─────────────────────── html imprimivel (→ PDF no navegador) ────────────────

const htmlBloco = (b) => {
  const dentro = pedacos(b.texto)
    .map((p) => (p.negrito ? `<b>${esc(p.t)}</b>` : p.mono ? `<code>${esc(p.t)}</code>` : esc(p.t)))
    .join('');
  if (b.tipo === 'titulo') return `<h${b.nivel <= 2 ? 2 : 3}>${dentro}</h${b.nivel <= 2 ? 2 : 3}>`;
  if (b.tipo === 'item') return `<li>${dentro}</li>`;
  return `<p>${dentro}</p>`;
};

/** Agrupa <li> soltos em <ul> — o parser nao guarda nivel de lista. */
function juntarListas(htmls) {
  const out = [];
  let lista = null;
  for (const h of htmls) {
    if (h.startsWith('<li>')) {
      lista ??= [];
      lista.push(h);
      continue;
    }
    if (lista) {
      out.push(`<ul>${lista.join('')}</ul>`);
      lista = null;
    }
    out.push(h);
  }
  if (lista) out.push(`<ul>${lista.join('')}</ul>`);
  return out.join('\n');
}

/**
 * Pagina pronta para imprimir. Abre com o dialogo de impressao chamado pelo
 * proprio documento: "Salvar como PDF" e o proximo clique do operador.
 */
export function printableHtml({ titulo, subtitulo, markdown, autoPrint = true }) {
  const corpo = juntarListas(parseBlocos(markdown).map(htmlBloco));
  return `<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"/><title>${esc(titulo)}</title>
<style>
  @page { size: A4; margin: 18mm 16mm; }
  body { font: 11pt/1.55 'Segoe UI', system-ui, Arial, sans-serif; color: #13201b; margin: 0; }
  h1 { font-size: 22pt; color: #0b6b44; margin: 0 0 4pt; }
  .sub { color: #6b7f76; font-size: 9.5pt; margin: 0 0 18pt; padding-bottom: 10pt; border-bottom: 2px solid #0f9d63; }
  h2 { font-size: 13.5pt; color: #0b6b44; margin: 18pt 0 6pt; border-bottom: 1px solid #d9e4de; padding-bottom: 3pt; break-after: avoid; }
  h3 { font-size: 11.5pt; margin: 12pt 0 4pt; break-after: avoid; }
  p { margin: 0 0 7pt; }
  ul { margin: 0 0 8pt 18pt; padding: 0; }
  li { margin-bottom: 3pt; }
  code { font-family: Consolas, 'Courier New', monospace; font-size: 9.5pt; background: #f1f6f3; padding: 0 3px; border-radius: 3px; }
  b { color: #0b3d28; }
  .rodape { margin-top: 20pt; padding-top: 8pt; border-top: 1px solid #d9e4de; color: #6b7f76; font-size: 8.5pt; }
  @media print { .aviso { display: none; } }
  .aviso { background: #f1f6f3; border: 1px solid #d9e4de; border-radius: 6px; padding: 10px 14px; margin-bottom: 16px; font-size: 10pt; color: #3a4d45; }
</style></head><body>
<div class="aviso">Use <b>Imprimir → Salvar como PDF</b>. O diálogo abre sozinho.</div>
<h1>${esc(titulo)}</h1>
<p class="sub">${esc(subtitulo ?? '')}</p>
${corpo}
<p class="rodape">Gerado pelo Sentinela — análise de causa raiz em logs. Confira o status da auditoria e as ressalvas do relatório antes de qualquer mudança operacional.</p>
${autoPrint ? '<script>window.addEventListener("load", () => setTimeout(() => window.print(), 350));</script>' : ''}
</body></html>`;
}
