/**
 * Cliente da API do Sentinela. Mesma origem por padrao (em dev, o proxy do
 * Vite); VITE_API_BASE so quando o front e servido de outro lugar.
 */

const BASE = import.meta.env.VITE_API_BASE ?? '';

async function req(path, { method = 'GET', body } = {}) {
  let res;
  try {
    res = await fetch(BASE + path, {
      method,
      headers: body ? { 'Content-Type': 'application/json' } : undefined,
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new Error('Sem conexão com o servidor do Sentinela.');
  }
  let data = null;
  try {
    data = await res.json();
  } catch {
    throw Object.assign(new Error(`Resposta inesperada do servidor (HTTP ${res.status}).`), { status: res.status });
  }
  // instalado com chave de acesso: a sessao acabou (ou nunca comecou) — a tela pede a chave
  if (res.status === 401 && data?.entrar) window.dispatchEvent(new CustomEvent('sentinela:entrar'));
  // o status acompanha o erro: 404 e "nao existe mais", 5xx e rede sao passageiros
  if (!data?.ok) throw Object.assign(new Error(data?.error ?? `Erro HTTP ${res.status}`), { status: res.status });
  return data;
}

export const getConfig = () => req('/api/config');
export const enter = (chave) => req('/api/entrar', { method: 'POST', body: { chave } });
export const listScenarios = () => req('/api/scenarios').then((d) => d.scenarios);
export const listProviders = () => req('/api/providers');
export const listRules = () => req('/api/rules').then((d) => d.rules);
export const startDemo = (scenario) => req('/api/analysis/demo', { method: 'POST', body: { scenario } }).then((d) => d.analysis);
export const getAnalysis = (id) => req(`/api/analysis/${id}`).then((d) => d.analysis);
export const getOverview = (id) => req(`/api/analysis/${id}/overview`).then((d) => d.overview);
export const getPrompt = (id) => req(`/api/analysis/${id}/prompt`).then((d) => d.prompt);
export const getRaw = (id, eventId, around = 6) => req(`/api/analysis/${id}/raw?event=${encodeURIComponent(eventId)}&around=${around}`);
export const setKey = (id, body) => req(`/api/analysis/${id}/key`, { method: 'POST', body });
export const clearKey = (id) => req(`/api/analysis/${id}/key`, { method: 'DELETE' });
export const getReport = (id) => req(`/api/analysis/${id}/report`).then((d) => d.report);
/** A mesma auditoria contra uma copia do relatorio com uma citacao inventada. */
export const auditTest = (id) => req(`/api/analysis/${id}/report/teste-auditoria`, { method: 'POST' }).then((d) => d.teste);
export const reportUrl = (id, ext) => `${BASE}/api/analysis/${id}/report.${ext}`;

// laboratorio ao vivo
export const startLab = (scenario) => req('/api/lab', { method: 'POST', body: { scenario } }).then((d) => d.lab);
export const labControl = (id, body) => req(`/api/lab/${id}/controle`, { method: 'POST', body }).then((d) => d.lab);
/** Libera a maquina ao sair da tela; `keepalive` deixa o pedido sair mesmo com a aba fechando. */
export const endLab = (id) =>
  fetch(`${BASE}/api/lab/${id}/controle`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ acao: 'encerrar' }), keepalive: true }).catch(() => {});
export const labStreamUrl = (id) => `${BASE}/api/lab/${id}/stream`;
export const labPhone = (id) => req(`/api/lab/${id}/celular`, { method: 'POST' }).then((d) => d.celular);
/** Link do resultado: o servidor assina o resumo da rodada e devolve o token (nada fica guardado). */
export const shareLab = (id) => req(`/api/lab/${id}/compartilhar`, { method: 'POST' }).then((d) => d.token);
export const openResult = (token) => req('/api/resultado', { method: 'POST', body: { token } }).then((d) => d.resultado);

// transparencia: consumo do processo, medido no servidor
export const getStatus = () => req('/api/status').then((d) => d.status);

// modo vigia (instalacao privada)
export const getVigia = () => req('/api/vigia').then((d) => d.vigia);
export const testVigia = () => req('/api/vigia/teste', { method: 'POST' }).then((d) => d.resultados);
export const sendVigiaDigest = () => req('/api/vigia/resumo', { method: 'POST' }).then((d) => d.resumo);

/** Upload com progresso real (XHR: fetch ainda nao expoe progresso de envio). */
export function uploadFiles(files, { name, onProgress } = {}) {
  return new Promise((resolve, reject) => {
    const form = new FormData();
    if (name) form.append('name', name);
    for (const f of files) form.append('file', f, f.name);
    const xhr = new XMLHttpRequest();
    xhr.open('POST', `${BASE}/api/analysis`);
    xhr.upload.onprogress = (e) => e.lengthComputable && onProgress?.(e.loaded / e.total);
    xhr.onerror = () => reject(new Error('Falha de rede no envio dos arquivos.'));
    xhr.onload = () => {
      let data = null;
      try {
        data = JSON.parse(xhr.responseText);
      } catch {
        return reject(new Error(`Resposta inesperada do servidor (HTTP ${xhr.status}).`));
      }
      if (!data.ok) return reject(new Error(data.error ?? `Erro HTTP ${xhr.status}`));
      resolve(data.analysis);
    };
    xhr.send(form);
  });
}

/**
 * POST que responde em Server-Sent Events (relatorio e chat). Cada evento
 * "data: {...}" vira uma chamada a onEvent. Resolve quando o servidor fecha.
 */
export async function streamPost(path, body, onEvent, { signal } = {}) {
  let res;
  try {
    res = await fetch(BASE + path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body ?? {}), signal });
  } catch (err) {
    if (signal?.aborted) return;
    throw new Error('Sem conexão com o servidor do Sentinela.');
  }
  const type = res.headers.get('content-type') ?? '';
  if (!type.includes('text/event-stream')) {
    let msg = `Erro HTTP ${res.status}`;
    try {
      msg = (await res.json()).error ?? msg;
    } catch {
      /* corpo nao-JSON */
    }
    throw new Error(msg);
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buf = '';
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += decoder.decode(value, { stream: true });
    let cut;
    while ((cut = buf.indexOf('\n\n')) !== -1) {
      const block = buf.slice(0, cut);
      buf = buf.slice(cut + 2);
      for (const line of block.split('\n')) {
        if (!line.startsWith('data: ')) continue; // ": ping" e comentario de batimento
        try {
          onEvent(JSON.parse(line.slice(6)));
        } catch {
          /* evento malformado: ignora */
        }
      }
    }
  }
}
