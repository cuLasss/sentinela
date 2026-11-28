/**
 * CACHE DE ANALISE EM DISCO.
 *
 * Reanalisar os 193 traces custa ~16 s e 1,5 milhao de linhas. Isso e rapido
 * para um lote desse tamanho, mas nao e rapido o suficiente quando alguem
 * reinicia o backend no meio de uma demonstracao, ou quer abrir o mesmo lote
 * pela quinta vez. O resultado e deterministico: mesmos arquivos, mesmo
 * resultado. Entao guardamos.
 *
 * O QUE E GUARDADO: so o `result` (sessoes, grupos, topologia, handshake,
 * totais, fontes) — 12,3 MB de JSON no lote inteiro. O CONTEXTO e o PROMPT sao
 * reconstruidos ao carregar, de proposito: eles dependem do orcamento de tokens
 * do provedor escolhido, e um contexto de ontem colado num provedor de hoje
 * seria a pior classe de bug — silencioso e plausivel.
 *
 * CHAVE: caminho da pasta + (nome, tamanho) de cada arquivo. E a mesma
 * assinatura que o monitor ao vivo usa para detectar mudanca. Arquivo novo,
 * arquivo que cresceu, arquivo removido → chave nova → cache nao serve.
 *
 * INVALIDACAO POR VERSAO: `VERSAO_PIPELINE` sobe sempre que o analisador muda
 * o formato do resultado. Sem isso, um cache antigo faria a UI mostrar sessoes
 * sem `ghost`, ou grafo sem `topology`, e ninguem entenderia por que.
 */

import { mkdir, readdir, readFile, writeFile, stat, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';

// suba isto ao mudar a forma de `result` (sessao, grupo, topologia, handshake)
export const VERSAO_PIPELINE = 5; // 5: bloco de producao

const DATA = process.env.SENTINELA_DATA ?? fileURLToPath(new URL('../../data/', import.meta.url));
const DIR = join(DATA, 'cache');

/** Assinatura do conteudo: muda se qualquer arquivo entrou, saiu ou cresceu. */
export function chaveDe(dir, arquivos) {
  const corpo = [...arquivos]
    .map((f) => `${f.name}:${f.bytes}`)
    .sort()
    .join('|');
  return createHash('sha1').update(`v${VERSAO_PIPELINE}|${dir}|${corpo}`).digest('hex').slice(0, 16);
}

const caminho = (chave) => join(DIR, `${chave}.json`);

export async function ler(chave) {
  try {
    const bruto = await readFile(caminho(chave), 'utf8');
    const d = JSON.parse(bruto);
    if (d.versao !== VERSAO_PIPELINE) return null; // pipeline mudou: refaz
    return d;
  } catch {
    return null; // sem cache, cache corrompido, disco cheio — analisa do zero
  }
}

export async function gravar(chave, { dir, nome, arquivos, result, progress }) {
  try {
    await mkdir(DIR, { recursive: true });
    const d = {
      versao: VERSAO_PIPELINE,
      chave,
      dir,
      nome,
      criado_em: new Date().toISOString(),
      arquivos: arquivos.map((f) => ({ name: f.name, bytes: f.bytes })),
      linhas: progress?.lines ?? 0,
      elapsed_ms: progress?.elapsed_ms ?? null,
      result,
    };
    await writeFile(caminho(chave), JSON.stringify(d));
    return d;
  } catch (err) {
    // cache e otimizacao: falhar aqui nao pode derrubar a analise
    console.error('cache: nao consegui gravar —', err.message);
    return null;
  }
}

/** O que existe em cache, para a UI oferecer "abrir instantaneamente". */
export async function listar() {
  try {
    await mkdir(DIR, { recursive: true });
    const out = [];
    for (const f of (await readdir(DIR)).filter((x) => x.endsWith('.json'))) {
      try {
        const d = JSON.parse(await readFile(join(DIR, f), 'utf8'));
        if (d.versao !== VERSAO_PIPELINE) continue;
        const st = await stat(join(DIR, f));
        const s = d.result?.sessions ?? [];
        out.push({
          chave: d.chave,
          nome: d.nome,
          dir: d.dir,
          criado_em: d.criado_em,
          arquivos: d.arquivos?.length ?? 0,
          linhas: d.linhas,
          elapsed_ms: d.elapsed_ms,
          sessoes: s.length,
          com_falha: s.filter((x) => x.verdict === 'falha').length,
          bytes: st.size,
        });
      } catch {
        /* entrada corrompida: ignora em vez de derrubar a listagem */
      }
    }
    return out.sort((a, b) => b.criado_em.localeCompare(a.criado_em));
  } catch {
    return [];
  }
}

export async function apagar(chave) {
  try {
    await rm(caminho(chave), { force: true });
    return true;
  } catch {
    return false;
  }
}

/**
 * Confere se o cache ainda corresponde a pasta no disco. Um cache que descreve
 * um lote que mudou e pior que nenhum cache: mostraria numeros de ontem com
 * cara de hoje.
 */
export async function aindaVale(d) {
  if (!d?.dir || !Array.isArray(d.arquivos)) return false;
  try {
    const atuais = [];
    for (const nome of await readdir(d.dir)) {
      if (!/\.(txt|log|csv|zip)$/i.test(nome)) continue;
      const st = await stat(join(d.dir, nome));
      if (st.isFile()) atuais.push({ name: nome, bytes: st.size });
    }
    return chaveDe(d.dir, atuais) === d.chave;
  } catch {
    return false; // pasta sumiu ou ficou ilegivel
  }
}
