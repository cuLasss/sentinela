/**
 * Cliente do backend coletor.
 *
 * Nada de credencial (senha SSH, chave privada, chave de API) e guardado aqui nem
 * em localStorage. Elas vao pro backend na requisicao e ficam so na memoria da
 * sessao dele. Se a aba recarregar, o usuario digita de novo — que e o
 * comportamento correto pra um segredo, nao um bug de UX.
 */

/**
 * Prefixo da API.
 *
 * Em dev o Vite faz proxy de /api e /ws para o backend local, entao o prefixo e
 * vazio. Publicado sob /reply/, o nginx expoe o backend em /reply-api/ — o mesmo
 * padrao que o Observe usa com /observe-api/. Vem do build, nao de deteccao em
 * runtime: adivinhar a base pela URL quebra quando alguem abre /reply sem barra.
 */
const BASE = import.meta.env.VITE_API_BASE ?? '';

async function json(path, options = {}) {
  const res = await fetch(BASE + path, {
    headers: { 'Content-Type': 'application/json' },
    ...options,
  });
  const body = await res.json().catch(() => ({ ok: false, error: `HTTP ${res.status}` }));
  if (!body.ok) throw new Error(body.error ?? `HTTP ${res.status}`);
  return body;
}

export const connect = (creds) =>
  json('/api/connect', { method: 'POST', body: JSON.stringify(creds) });

export const disconnect = (id) => json(`/api/session/${id}`, { method: 'DELETE' });

export const getProviders = () => json('/api/providers');

export const setApiKey = (id, config) =>
  json(`/api/session/${id}/key`, { method: 'POST', body: JSON.stringify(config) });

export const clearApiKey = (id) => json(`/api/session/${id}/key`, { method: 'DELETE' });

export const buildBundle = (id, window) =>
  json(`/api/session/${id}/bundle`, { method: 'POST', body: JSON.stringify(window) });

export const previewPrompt = (id, window) =>
  json(`/api/session/${id}/preview`, { method: 'POST', body: JSON.stringify(window) });

/** WebSocket de metricas. Devolve um close(). */
export function watchMetrics(sessionId, { onMetrics, onError }) {
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  const ws = new WebSocket(`${proto}://${location.host}${BASE}/ws?session=${sessionId}`);

  ws.onmessage = (ev) => {
    try {
      const msg = JSON.parse(ev.data);
      if (msg.type === 'metrics') onMetrics(msg.metrics, msg.at);
      else if (msg.type === 'error') onError?.(msg.message);
    } catch {
      /* frame malformado: ignora em vez de derrubar o dashboard */
    }
  };
  ws.onerror = () => onError?.('Conexao de metricas caiu.');

  return () => {
    try {
      ws.close();
    } catch {
      /* ja fechado */
    }
  };
}

/**
 * Chat por SSE. EventSource so faz GET, e o bundle e grande demais pra querystring —
 * entao lemos o corpo do POST direto como stream.
 */
export async function* streamChat(sessionId, payload, signal) {
  const res = await fetch(`${BASE}/api/session/${sessionId}/chat`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
    signal,
  });

  if (!res.ok) {
    const err = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
    throw new Error(err.error ?? `HTTP ${res.status}`);
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });

    // frames SSE sao separados por linha em branco; o ultimo pedaco pode estar
    // incompleto, entao fica no buffer pra proxima leitura
    const frames = buffer.split('\n\n');
    buffer = frames.pop() ?? '';

    for (const frame of frames) {
      const line = frame.split('\n').find((l) => l.startsWith('data: '));
      if (!line) continue;
      try {
        yield JSON.parse(line.slice(6));
      } catch {
        /* frame parcial */
      }
    }
  }
}

// ─────────────────────── analise por arquivo (Trilha A) ───────────────────────
// Mesmo backend, outra porta de entrada (SDD §3): o contrato a partir da etapa 2
// e identico ao da sessao SSH, entao o chat e o mesmo SSE com outro prefixo.

/** Upload multipart com progresso — fetch nao expoe progresso de upload, XHR sim. */
export function uploadAnalysis(files, { name, onProgress } = {}) {
  return new Promise((resolve, reject) => {
    const fd = new FormData();
    if (name) fd.append('name', name); // antes dos arquivos: o busboy le em ordem
    for (const f of files) fd.append('files', f, f.name);
    const xhr = new XMLHttpRequest();
    xhr.open('POST', `${BASE}/api/analysis`);
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable && onProgress) onProgress(e.loaded, e.total);
    };
    xhr.onload = () => {
      try {
        const b = JSON.parse(xhr.responseText);
        b.ok ? resolve(b) : reject(new Error(b.error ?? `HTTP ${xhr.status}`));
      } catch {
        reject(new Error(`HTTP ${xhr.status}`));
      }
    };
    xhr.onerror = () => reject(new Error('falha de rede no upload'));
    xhr.send(fd);
  });
}

export const createLocalAnalysis = (dir, { name, exclude, limit } = {}) =>
  json('/api/analysis/local', { method: 'POST', body: JSON.stringify({ dir, name, exclude, limit }) });
export const listAnalyses = () => json('/api/analysis');
export const getAnalysis = (id) => json(`/api/analysis/${id}`);
export const getFunnel = (id) => json(`/api/analysis/${id}/funnel`);
export const getSessions = (id, params = {}) =>
  json(`/api/analysis/${id}/sessions?${new URLSearchParams(Object.fromEntries(Object.entries(params).filter(([, v]) => v != null && v !== '')))}`);
export const getSession = (id, sid) => json(`/api/analysis/${id}/sessions/${sid}`);
export const getContext = (id) => json(`/api/analysis/${id}/context`);
export const getPrompt = (id) => json(`/api/analysis/${id}/prompt`);
export const getRaw = (id, { event, file, line, around = 6 }) =>
  json(`/api/analysis/${id}/raw?${new URLSearchParams(event ? { event, around } : { file, line, around })}`);
export const setAnalysisKey = (id, config) => json(`/api/analysis/${id}/key`, { method: 'POST', body: JSON.stringify(config) });
export const clearAnalysisKey = (id) => json(`/api/analysis/${id}/key`, { method: 'DELETE' });
export const getReport = (id) => json(`/api/analysis/${id}/report`);
export const reportMdUrl = (id) => `${BASE}/api/analysis/${id}/report.md`;
export const deleteAnalysis = (id) => json(`/api/analysis/${id}`, { method: 'DELETE' });

/** SSE generico por POST (mesma mecanica do streamChat). */
export async function* streamSse(path, payload, signal) {
  const res = await fetch(`${BASE}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload ?? {}),
    signal,
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
    throw new Error(err.error ?? `HTTP ${res.status}`);
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const frames = buffer.split('\n\n');
    buffer = frames.pop() ?? '';
    for (const frame of frames) {
      const line = frame.split('\n').find((l) => l.startsWith('data: '));
      if (!line) continue;
      try {
        yield JSON.parse(line.slice(6));
      } catch {
        /* frame parcial */
      }
    }
  }
}

export const streamAnalysisChat = (id, payload, signal) => streamSse(`/api/analysis/${id}/chat`, payload, signal);
export const streamReport = (id, payload, signal) => streamSse(`/api/analysis/${id}/report`, payload, signal);

// ── porta B ao vivo + perfis de servidor ──
export const startWatch = (id, intervalMs = 5000) => json(`/api/analysis/${id}/watch`, { method: 'POST', body: JSON.stringify({ intervalMs }) });
export const stopWatch = (id) => json(`/api/analysis/${id}/watch`, { method: 'DELETE' });
export const listProfiles = () => json('/api/profiles');
export const deleteProfile = (id) => json(`/api/profiles/${id}`, { method: 'DELETE' });

// ── relatorios salvos em disco (rede de seguranca do pitch) ──
export const listReports = () => json('/api/reports');
export const importReport = (id, file) => json(`/api/analysis/${id}/report/import`, { method: 'POST', body: JSON.stringify({ file }) });

// ── memoria de casos (MongoDB): incidente analisado vira contexto do proximo ──
export const getMemory = () => json('/api/memory');
export const listCases = (status) => json(`/api/memory/cases${status ? `?status=${status}` : ''}`);
export const getCase = (cid, full = false) => json(`/api/memory/cases/${cid}${full ? '?full=1' : ''}`);
export const validateCase = (cid, patch) => json(`/api/memory/cases/${cid}`, { method: 'PATCH', body: JSON.stringify(patch) });
export const deleteCase = (cid) => json(`/api/memory/cases/${cid}`, { method: 'DELETE' });
export const saveCase = (id, body) => json(`/api/analysis/${id}/memory`, { method: 'POST', body: JSON.stringify(body ?? {}) });
export const getPrecedents = (id, refresh = false) => json(`/api/analysis/${id}/precedents${refresh ? '?refresh=1' : ''}`);

/** Registra uma pasta ou arquivo de log que a descoberta automatica nao achou. */
export const addSource = (sessionId, path) =>
  json(`/api/session/${sessionId}/sources`, { method: 'POST', body: JSON.stringify({ path }) });

/** Sonda barata de mudanca: assinatura do estado das fontes (ao vivo). */
export const probeSources = (sessionId, sourceIds) =>
  json(`/api/session/${sessionId}/probe`, { method: 'POST', body: JSON.stringify({ sourceIds }) });

// ── relatorio no modo servidor ao vivo (mesmo contrato de 7 secoes) ──
export const streamServerReport = (sessionId, payload, signal) => streamSse(`/api/session/${sessionId}/report`, payload, signal);
export const getServerReport = (sessionId) => json(`/api/session/${sessionId}/report`);

/** URLs de export. `print` abre em aba nova e chama a impressao do navegador. */
export const exportUrl = (escopo, id, formato) =>
  `${BASE}/api/${escopo === 'servidor' ? 'session' : 'analysis'}/${id}/report.${formato}`;

// ── lotes ja analisados e guardados em disco ──
export const listCache = () => json('/api/cache');
export const openCache = (chave) => json(`/api/cache/${chave}/abrir`, { method: 'POST' });
export const deleteCache = (chave) => json(`/api/cache/${chave}`, { method: 'DELETE' });
