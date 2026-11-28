/**
 * Preferencias por navegador (localStorage).
 *
 * O `api.js` diz — e continua valendo — que credencial nao fica no navegador
 * POR PADRAO. Aqui e a excecao pedida explicitamente: quem opera sempre a mesma
 * VPS nao quer redigitar a chave de IA a cada visita. Entao:
 *
 *   - guardar a chave e OPT-IN, com aviso na tela;
 *   - a chave fica presa a (provedor + modelo) e some com um clique em "esquecer";
 *   - o resto (caminho de pasta, ultimo provedor) nao e segredo e fica sempre.
 *
 * localStorage e legivel por qualquer script da MESMA origem. Isso e aceitavel
 * aqui porque a app e servida atras de basic auth e a chave e do proprio
 * usuario (BYOK) — mas nao seria num SaaS multi-inquilino. Se um dia a app
 * carregar script de terceiro, esta decisao precisa ser revista.
 */

const NS = 'sentinela:';

const ler = (k, padrao = null) => {
  try {
    const v = localStorage.getItem(NS + k);
    return v == null ? padrao : JSON.parse(v);
  } catch {
    return padrao; // modo privado, cota estourada, JSON corrompido
  }
};

const gravar = (k, v) => {
  try {
    if (v == null) localStorage.removeItem(NS + k);
    else localStorage.setItem(NS + k, JSON.stringify(v));
  } catch {
    /* sem storage: a app funciona igual, so nao lembra */
  }
};

// ── chave de IA (opt-in) ──
export const lerChaveIA = () => ler('ia', null); // { provider, model, baseURL, apiKey }
export const gravarChaveIA = (cfg) => gravar('ia', cfg);
export const esquecerChaveIA = () => gravar('ia', null);

// ── caminhos de pasta usados (nao sao segredo) ──
const MAX_CAMINHOS = 8;

export const lerCaminhos = (escopo) => ler(`dirs:${escopo}`, []);

/** Guarda no topo e sem repetir — a lista vira o historico do datalist. */
export function guardarCaminho(escopo, caminho) {
  const p = String(caminho ?? '').trim();
  if (!p) return lerCaminhos(escopo);
  const lista = [p, ...lerCaminhos(escopo).filter((x) => x !== p)].slice(0, MAX_CAMINHOS);
  gravar(`dirs:${escopo}`, lista);
  return lista;
}

export function esquecerCaminho(escopo, caminho) {
  const lista = lerCaminhos(escopo).filter((x) => x !== caminho);
  gravar(`dirs:${escopo}`, lista);
  return lista;
}

/** O ultimo caminho usado — e o que o campo mostra preenchido ao abrir. */
export const ultimoCaminho = (escopo) => lerCaminhos(escopo)[0] ?? '';
