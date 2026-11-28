// primeiro de tudo: .env.local no ambiente (sem sobrescrever o que veio de fora).
import './env.js';

import express from 'express';
import cors from 'cors';
import { createServer } from 'node:http';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { WebSocketServer } from 'ws';

import * as pool from './ssh/pool.js';
import { collectFingerprint } from './collect/fingerprint.js';
import { discoverSources } from './collect/logs.js';
import { runProbes } from './ssh/exec.js';
import { createHash } from 'node:crypto';
import { collectMetrics, forgetSession } from './collect/metrics.js';
import { buildBundle, renderForPrompt } from './reduce/bundle.js';
import { streamAnalysis, catalog, DEFAULT_PROVIDER } from './ai/analyst.js';
import { mountAnalysisRoutes, PUBLIC_DEMO } from './routes/analysis.js';
import { mountLiveRoutes } from './routes/live.js';
import { mountVigiaRoutes } from './routes/vigia.js';
import { startVigia } from './live/vigia.js';
import { startJanitor } from './pipeline/analysis.js';
import { mountSessionReportRoutes } from './routes/session-report.js';
import { mountProfileRoutes } from './routes/profiles.js';
import * as profiles from './ssh/profiles.js';
import { PROVIDERS } from './ai/providers.js';
import { startSampler, snapshot as statsSnapshot } from './stats.js';
import { accessGuard } from './routes/acesso.js';
import { labCount } from './live/lab.js';
import { count as analysesOpen } from './pipeline/analysis.js';

const PORT = Number(process.env.PORT ?? 4000);
const app = express();

// rede de seguranca: uma promessa rejeitada sem tratamento vira linha no log, nao
// queda do servico (no Node 24 ela derrubaria o processo e todas as analises abertas)
process.on('unhandledRejection', (err) => console.error('rejeicao sem tratamento:', err?.stack ?? err));

// O front e servido pela MESMA origem (express.static abaixo; em dev, o proxy do
// Vite). CORS so existe se alguem configurar origens explicitamente — nunca
// "qualquer origem", que deixaria outro site usar a API com o navegador da vitima.
const CORS_ORIGINS = (process.env.SENTINELA_CORS_ORIGINS ?? '').split(',').map((s) => s.trim()).filter(Boolean);
if (CORS_ORIGINS.length) app.use(cors({ origin: CORS_ORIGINS }));
app.disable('x-powered-by');
app.set('trust proxy', 'loopback');
// CSP estrita: so recursos da propria origem. O front nao usa script inline,
// fonte externa nem CDN; estilo inline so nos atributos style do React.
const CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'";
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), browsing-topics=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  // a demonstracao publica so existe em HTTPS (o tunel da Cloudflare): o navegador nunca tenta HTTP
  if (PUBLIC_DEMO) res.setHeader('Strict-Transport-Security', 'max-age=31536000');
  if (!req.path.startsWith('/api/')) res.setHeader('Content-Security-Policy', CSP);
  next();
});

/**
 * Limite por cliente nas rotas que custam CPU (analise) ou dinheiro do
 * usuario (IA). Atras do tunel, o IP real vem no CF-Connecting-IP — e so e
 * aceito quando a conexao chega do proprio loopback (o cloudflared); de fora,
 * o cabecalho seria forjavel.
 */
const buckets = new Map();
const clientOf = (req) => {
  const fromLoopback = ['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(req.socket.remoteAddress);
  return (fromLoopback && req.headers['cf-connecting-ip']) || req.socket.remoteAddress || '?';
};
function limit(name, max, windowMs, { anyMethod = false } = {}) {
  return (req, res, next) => {
    if (!anyMethod && req.method !== 'POST') return next();
    const key = `${name}|${clientOf(req)}`;
    const now = Date.now();
    const b = buckets.get(key);
    if (!b || now - b.start > windowMs) {
      buckets.set(key, { start: now, n: 1 });
      return next();
    }
    if (++b.n > max) {
      res.setHeader('Retry-After', String(Math.ceil((b.start + windowMs - now) / 1000)));
      return res.status(429).json({ ok: false, error: 'Muitas solicitações seguidas. Aguarde alguns minutos e tente de novo.' });
    }
    next();
  };
}
setInterval(() => {
  const now = Date.now();
  for (const [k, b] of buckets) if (now - b.start > 3_600_000) buckets.delete(k);
}, 600_000).unref();
// por rota (e nao app.use com lista: o Express casaria o primeiro prefixo e
// pularia o segundo — medido: 23 demos seguidas passavam)
// quem pede: o mesmo criterio do limite, para a cota de analises por visitante
app.use((req, _res, next) => {
  req.clientId = clientOf(req);
  next();
});
const limitAnalise = limit('analise', 20, 600_000);
app.post('/api/analysis', limitAnalise);
app.post('/api/analysis/demo', limitAnalise);
app.post('/api/analysis/:id/report', limit('relatorio', 30, 600_000));
app.post('/api/analysis/:id/chat', limit('chat', 60, 600_000));
app.post('/api/analysis/:id/report/teste-auditoria', limit('auditoria', 60, 600_000));
// laboratorio ao vivo: cada um ocupa a maquina por um minuto; controles sao leves
app.post('/api/lab', limit('laboratorio', 12, 600_000));
app.post('/api/lab/:id/controle', limit('controle', 300, 600_000));
app.post('/api/vigia/teste', limit('aviso-teste', 10, 600_000));
app.post('/api/vigia/resumo', limit('aviso-teste', 10, 600_000));
// link de resultado: assinar custa um HMAC; abrir, um HMAC e um inflate limitado
app.post('/api/lab/:id/compartilhar', limit('compartilhar', 30, 600_000));
app.post('/api/resultado', limit('resultado', 120, 600_000));
// a pagina de transparencia pergunta a cada 5 s
app.get('/api/status', limit('status', 60, 60_000, { anyMethod: true }));
app.post('/api/lab/:id/celular', limit('celular', 6, 600_000));
// evidencia clicavel le arquivo do disco: generoso para quem clica, curto para quem martela
app.get('/api/analysis/:id/raw', limit('evidencia', 240, 60_000, { anyMethod: true }));
app.use(express.json({ limit: '2mb' }));
// instalado: a API inteira pede a chave de acesso (quem ja esta na maquina tambem e "local")
const access = accessGuard({ chave: PUBLIC_DEMO ? null : process.env.SENTINELA_CHAVE || null });
app.post('/api/entrar', limit('entrar', 10, 600_000));
app.use(access.middleware);
access.mount(app);

// Demonstracao publica: a coleta via SSH conectaria ESTE servidor a maquinas de
// terceiros. Fica desligada — ferramenta de seguranca so roda em sistema proprio.
if (PUBLIC_DEMO) {
  app.use(['/api/connect', '/api/session', '/api/profiles'], (_req, res) =>
    res.status(403).json({ ok: false, error: 'A coleta via SSH está disponível na versão instalada do Sentinela, não na demonstração pública.' }),
  );
}

// NAO logamos corpo de requisicao em lugar nenhum: /api/connect carrega senha SSH
// e chave privada, e /api/session/:id/key carrega a chave de API do usuario.
app.use((req, _res, next) => {
  console.log(`${req.method} ${req.path}`);
  next();
});

const ok = (res, data) => res.json({ ok: true, ...data });
const fail = (res, code, message) => res.status(code).json({ ok: false, error: message });

app.get('/api/health', (_req, res) => ok(res, { sessions: pool.list().length }));

/**
 * Transparencia: quanto o Sentinela gasta desta maquina agora, o teto do servico
 * e o que ja passou por aqui. So numeros agregados (nada de IP, host ou caminho).
 */
app.get('/api/status', (_req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  ok(res, { status: statsSnapshot({ analysesOpen: analysesOpen(), labsRunning: labCount() }) });
});

/** Como reportar uma falha de seguranca (RFC 9116). */
app.get('/.well-known/security.txt', (_req, res) => {
  res.type('text/plain; charset=utf-8').send(
    [
      '# Achou uma falha no Sentinela? Obrigado. Conte em particular:',
      'Contact: https://github.com/cuLasss/sentinela/security/advisories/new',
      'Policy: https://github.com/cuLasss/sentinela/blob/main/SECURITY.md',
      'Preferred-Languages: pt, en',
      'Expires: 2027-11-30T23:59:59.000Z',
      '',
    ].join('\n'),
  );
});

/** Catalogo de provedores BYOK — o front monta o seletor a partir daqui. */
app.get('/api/providers', (_req, res) => ok(res, { providers: catalog({ publicDemo: PUBLIC_DEMO }), default: DEFAULT_PROVIDER }));

/** Conecta, faz o fingerprint e descobre as fontes de log — tudo de uma vez. */
app.post('/api/connect', async (req, res) => {
  try {
    // perfil salvo ({ profileId }) ou credenciais soltas; `remember` guarda o segredo
    // cifrado, `saveProfile` guarda so o perfil (SDD §4.2, sessoes salvas)
    const creds = await profiles.resolve(req.body ?? {});
    const session = await pool.connect(creds);
    profiles.afterConnect(req.body ?? {}, creds).catch((e) => console.error('perfil:', e.message));

    try {
      await collectFingerprint(session);
      await discoverSources(session);
    } catch (err) {
      // conectou mas nao conseguiu inspecionar: devolve a sessao mesmo assim,
      // o usuario ainda pode escolher fontes na mao
      return ok(res, {
        session: session.describe(),
        warning: `Conectado, mas a inspecao falhou: ${err.message}`,
      });
    }

    ok(res, { session: session.describe() });
  } catch (err) {
    fail(res, 400, err.message);
  }
});

app.get('/api/session/:id', (req, res) => {
  try {
    ok(res, { session: pool.get(req.params.id).describe() });
  } catch (err) {
    fail(res, 404, err.message);
  }
});

/**
 * Chave BYOK + escolha do provedor. A chave entra na memoria da sessao e nao volta
 * nunca mais; a config do provedor volta, porque nao tem segredo nenhum nela.
 */
app.post('/api/session/:id/key', (req, res) => {
  try {
    const session = pool.get(req.params.id);
    const key = String(req.body?.apiKey ?? '').trim();
    if (!key) return fail(res, 400, 'apiKey vazia');

    const provider = req.body?.provider ?? DEFAULT_PROVIDER;
    if (!PROVIDERS[provider]) return fail(res, 400, `Provedor desconhecido: ${provider}`);

    session.apiKey = key;
    session.providerConfig = {
      provider,
      model: req.body?.model || PROVIDERS[provider].defaultModel,
      baseURL: req.body?.baseURL || PROVIDERS[provider].baseURL,
    };

    ok(res, { hasApiKey: true, provider: session.providerConfig });
  } catch (err) {
    fail(res, 404, err.message);
  }
});

app.delete('/api/session/:id/key', (req, res) => {
  try {
    pool.get(req.params.id).apiKey = null;
    ok(res, { hasApiKey: false });
  } catch (err) {
    fail(res, 404, err.message);
  }
});

app.get('/api/session/:id/metrics', async (req, res) => {
  try {
    ok(res, { metrics: await collectMetrics(pool.get(req.params.id)) });
  } catch (err) {
    fail(res, 500, err.message);
  }
});

/**
 * Adiciona uma fonte de log que a descoberta automatica nao acha.
 *
 * `discoverSources` varre /var/log ate 4 niveis; um gerador de log que escreve
 * em /opt/... ou /srv/... fica invisivel. Aqui o operador aponta o caminho:
 * se for ARQUIVO, vira uma fonte; se for PASTA, vira uma fonte por arquivo
 * legivel dentro dela (um nivel — subpasta se aponta de novo).
 *
 * Fonte que ja existe nao duplica: a lista e por `id`.
 */
app.post('/api/session/:id/sources', async (req, res) => {
  try {
    const session = pool.get(req.params.id);
    const alvo = String(req.body?.path ?? '').trim();
    if (!alvo) return fail(res, 400, 'informe o caminho');
    // sem aspas simples no caminho: e o que fecha a string do shell remoto
    if (alvo.includes("'")) return fail(res, 400, 'caminho invalido');

    const r = await runProbes(
      session,
      {
        tipo: `test -d '${alvo}' && echo dir || { test -f '${alvo}' && echo file || echo nada; }`,
        itens: `test -d '${alvo}' && find '${alvo}' -maxdepth 1 -type f -readable -size +0 -printf '%s %p\\n' 2>/dev/null | sort -rn | head -n 40 || { test -f '${alvo}' && stat -c '%s %n' '${alvo}'; }`,
      },
      { timeoutMs: 60000 },
    );

    const tipo = (r.tipo ?? '').trim();
    if (tipo === 'nada') return fail(res, 404, `Nao existe ou nao e legivel: ${alvo}`);

    const sources = session.sources ?? (await discoverSources(session));
    const porId = new Map(sources.map((s) => [s.id, s]));
    const novas = [];
    const ids = []; // tudo que esta sob o caminho — novo OU ja conhecido
    for (const linha of (r.itens ?? '').split(String.fromCharCode(10))) {
      const m = /^(\d+)\s+(.+)$/.exec(linha.trim());
      if (!m) continue;
      const [, bytes, path] = m;
      const id = `file:${path}`;
      ids.push(id);
      if (porId.has(id)) continue;
      const nome = path.split('/').pop();
      const src = {
        id,
        kind: 'file',
        unit: null,
        path,
        label: path,
        bytes: Number(bytes),
        jsonl: /\.jsonl$/.test(nome),
        access_log: /access/.test(nome),
        manual: true,
      };
      porId.set(id, src);
      novas.push(src);
    }
    if (!ids.length) return fail(res, 404, `Nenhum arquivo legivel em ${alvo}`);

    session.sources = [...sources, ...novas];
    // `ids` e o que a UI seleciona: apontar a pasta = monitorar exatamente ela,
    // mesmo que a descoberta automatica ja conhecesse os arquivos
    ok(res, { added: novas.length, matched: ids.length, ids, sources: session.sources });
  } catch (err) {
    fail(res, 400, err.message);
  }
});

/**
 * SONDA DE MUDANCA — o coracao do "ao vivo".
 *
 * Coletar a janela inteira custa segundos (varre arquivo grande no host).
 * Repetir isso em laco seria caro e impreciso: ou o intervalo e curto e afoga o
 * host, ou e longo e o operador ve dado velho. A sonda inverte: uma consulta
 * BARATA (tamanho + mtime dos arquivos, uso de disco do journal) devolve uma
 * assinatura do estado. O front compara com a anterior e so manda coletar
 * quando MUDOU — entao o ao vivo pode ser rapido sem desperdicio.
 *
 * `stat` de N arquivos e uma syscall cada; o journal responde do proprio indice.
 * Medido: ~150 ms contra o servidor real, contra ~1 min de uma janela de 6 h.
 */
app.post('/api/session/:id/probe', async (req, res) => {
  try {
    const session = pool.get(req.params.id);
    const todas = session.sources ?? (await discoverSources(session));
    const ids = Array.isArray(req.body?.sourceIds) && req.body.sourceIds.length ? new Set(req.body.sourceIds) : null;
    const alvo = ids ? todas.filter((s) => ids.has(s.id)) : todas;

    const arquivos = alvo.filter((s) => s.kind === 'file' && s.path).map((s) => s.path);
    const temJournal = alvo.some((s) => s.kind === 'journald');

    const probes = {};
    if (arquivos.length) {
      // um unico stat com todos os caminhos: N syscalls, uma ida e volta
      probes.arquivos = `stat -c '%n %s %Y' ${arquivos.map((p) => `'${p.replace(/'/g, "")}'`).join(' ')} 2>/dev/null`;
    }
    if (temJournal) probes.journal = 'journalctl --disk-usage 2>/dev/null';

    if (!Object.keys(probes).length) return ok(res, { signature: 'vazio', at: new Date().toISOString() });

    const r = await runProbes(session, probes, { timeoutMs: 30000 });
    const bruto = `${(r.arquivos ?? '').trim()}|${(r.journal ?? '').trim()}`;
    // hash em vez do texto: a assinatura viaja a cada 2 s e nao precisa carregar
    // o caminho de 40 arquivos junto
    const signature = createHash('sha1').update(bruto).digest('hex').slice(0, 16);
    ok(res, { signature, sources: alvo.length, at: new Date().toISOString() });
  } catch (err) {
    fail(res, 400, err.message);
  }
});

app.get('/api/session/:id/sources', async (req, res) => {
  try {
    const session = pool.get(req.params.id);
    ok(res, { sources: session.sources ?? (await discoverSources(session)) });
  } catch (err) {
    fail(res, 500, err.message);
  }
});

/**
 * Monta o bundle de uma janela. E o endpoint que a galera do agente consome —
 * dá pra chamar sem tocar no chat e ver exatamente o JSON do contrato.
 */
app.post('/api/session/:id/bundle', async (req, res) => {
  try {
    const session = pool.get(req.params.id);
    const bundle = await buildBundle(session, parseWindow({ ...req.body, __provider: session.providerConfig?.provider }));
    session.lastBundle = bundle;
    session.report = null;
    ok(res, { bundle });
  } catch (err) {
    fail(res, 400, err.message);
  }
});

/** Preview do que exatamente vai pro modelo. Util pra debugar prompt no demo. */
app.post('/api/session/:id/preview', async (req, res) => {
  try {
    const session = pool.get(req.params.id);
    const bundle = await buildBundle(session, parseWindow({ ...req.body, __provider: session.providerConfig?.provider }));
    const { stable, volatile } = renderForPrompt(bundle);
    ok(res, { stable, volatile, chars: stable.length + volatile.length });
  } catch (err) {
    fail(res, 400, err.message);
  }
});

/** Chat com streaming via SSE. */
app.post('/api/session/:id/chat', async (req, res) => {
  let session;
  try {
    session = pool.get(req.params.id);
  } catch (err) {
    return fail(res, 404, err.message);
  }

  const question = String(req.body?.question ?? '').trim();
  if (!question) return fail(res, 400, 'question vazia');
  if (!session.apiKey) return fail(res, 400, 'Configure sua chave de API antes de conversar.');

  res.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache, no-transform',
    Connection: 'keep-alive',
    'X-Accel-Buffering': 'no',
  });
  const send = (obj) => res.write(`data: ${JSON.stringify(obj)}\n\n`);

  const controller = new AbortController();
  // res.on('close'), NAO req.on('close'). No Node 16+ o 'close' do request dispara
  // assim que o corpo termina de ser lido — o que acontece dentro do express.json(),
  // antes de a analise comecar. Com req, todo stream era abortado no ato.
  res.on('close', () => controller.abort());

  try {
    // reusa o bundle que o front ja tem, ou coleta agora se so veio a janela
    const bundle = req.body?.bundle ?? (await buildBundle(session, parseWindow({ ...req.body, __provider: session.providerConfig?.provider })));
    send({ type: 'bundle_ready', reduction: bundle.reduction, window: bundle.window });

    for await (const ev of streamAnalysis({
      apiKey: session.apiKey,
      providerConfig: session.providerConfig ?? { provider: DEFAULT_PROVIDER },
      bundle,
      history: Array.isArray(req.body?.history) ? req.body.history : [],
      question,
      // filtro de tipo escolhido na UI reduz o que vai pro modelo: pergunta sobre
      // SSH nao precisa carregar 200 eventos de HTTP
      focus: Array.isArray(req.body?.focus) && req.body.focus.length ? req.body.focus : null,
      signal: controller.signal,
    })) {
      send(ev);
    }
  } catch (err) {
    send({ type: 'error', message: String(err?.message ?? err) });
  } finally {
    res.end();
  }
});

app.delete('/api/session/:id', (req, res) => {
  try {
    const session = pool.get(req.params.id);
    forgetSession(session.id);
    session.close();
    ok(res, { closed: true });
  } catch (err) {
    fail(res, 404, err.message);
  }
});

/**
 * Aceita janela em ISO, ou em epoch, ou por duracao relativa ("ultimas 2h").
 * O frontend manda ISO em UTC; o atalho relativo existe pro caso do usuario so
 * querer "o que aconteceu agora".
 */
/** Modelo pequeno em tier gratuito estoura com o bundle inteiro; corta na origem. */
function providerEventLimit(provider) {
  return PROVIDERS[provider]?.eventLimit ?? 300;
}

function parseWindow(body = {}) {
  const now = new Date();
  let from;
  let to;

  if (body.from && body.to) {
    from = new Date(body.from);
    to = new Date(body.to);
  } else if (body.lastMinutes) {
    to = now;
    from = new Date(now.getTime() - Number(body.lastMinutes) * 60_000);
  } else {
    to = now;
    from = new Date(now.getTime() - 60 * 60_000); // default: ultima hora
  }

  if (Number.isNaN(from.getTime()) || Number.isNaN(to.getTime()))
    throw new Error('Janela invalida: use ISO 8601 em from/to, ou lastMinutes.');

  return {
    from,
    to,
    priority: body.priority ?? 6,
    sourceIds: Array.isArray(body.sourceIds) && body.sourceIds.length ? body.sourceIds : null,
    eventLimit: body.eventLimit ?? providerEventLimit(body.__provider),
    requestedByUser: body.requestedByUser ?? null,
    withBaseline: body.withBaseline !== false,
  };
}

// analise de incidente por arquivo, pasta ou cenario de demonstracao
mountAnalysisRoutes(app);
mountLiveRoutes(app);
mountVigiaRoutes(app);
// coleta ao vivo via SSH (sem agente) e relatorio da janela coletada
mountSessionReportRoutes(app);
mountProfileRoutes(app);
// demonstracao publica: analise parada sai em 30 min (a cota por visitante libera antes)
startJanitor({ ttlMs: (PUBLIC_DEMO ? 30 : 60) * 60_000 });

app.use('/api', (_req, res) => res.status(404).json({ ok: false, error: 'rota não encontrada' }));

// Producao: o backend serve o front compilado (uma origem so, sem CORS).
const DIST = process.env.SENTINELA_FRONTEND_DIST ?? fileURLToPath(new URL('../../frontend/dist/', import.meta.url));
if (existsSync(join(DIST, 'index.html'))) {
  app.use(express.static(DIST, { index: false, maxAge: '1h', setHeaders: (res, file) => file.endsWith('.html') && res.setHeader('Cache-Control', 'no-cache') }));
  // pedaco do front que nao existe mais (a pagina aberta e de um deploy anterior):
  // 404 de verdade, para o front perceber e recarregar — nunca o index.html com 200
  app.use('/assets', (_req, res) => res.status(404).type('text/plain').send('arquivo nao encontrado'));
  app.get('*', (_req, res) => {
    res.setHeader('Cache-Control', 'no-cache');
    res.sendFile(join(DIST, 'index.html'));
  });
}

const server = createServer(app);
startSampler();

/**
 * WebSocket so pras metricas do poll. O chat vai por SSE porque e unidirecional
 * e reconecta sozinho; metrica e continua e cabe melhor no WS.
 */
const wss = new WebSocketServer({ server, path: '/ws' });

wss.on('connection', (ws, req) => {
  if (PUBLIC_DEMO) return ws.close(1008, 'coleta SSH desativada na demonstracao publica');
  if (access.required && !access.loggedIn(req)) return ws.close(1008, 'entre com a chave de acesso');
  const sessionId = new URL(req.url, 'http://x').searchParams.get('session');
  let session;
  try {
    session = pool.get(sessionId);
  } catch (err) {
    ws.send(JSON.stringify({ type: 'error', message: err.message }));
    return ws.close();
  }

  let busy = false;
  const tick = async () => {
    // pula o tick se o anterior ainda nao voltou: a VPS tem 1 vCPU e enfileirar
    // exec SSH em cima de exec SSH derruba a conexao
    if (busy || ws.readyState !== ws.OPEN) return;
    busy = true;
    try {
      const metrics = await collectMetrics(session);
      ws.send(JSON.stringify({ type: 'metrics', metrics, at: new Date().toISOString() }));
    } catch (err) {
      ws.send(JSON.stringify({ type: 'error', message: String(err?.message ?? err) }));
    } finally {
      busy = false;
    }
  };

  tick();
  const timer = setInterval(tick, 4000);
  ws.on('close', () => clearInterval(timer));
  ws.on('error', () => clearInterval(timer));
});

/**
 * Escuta só no loopback por padrão.
 *
 * `listen(PORT)` sem host associa a TODAS as interfaces. Publicado atrás do nginx
 * com senha, isso deixou a porta 3005 respondendo direto da internet — verificado:
 * `curl http://IP:3005/api/health` devolvia 200 sem autenticação nenhuma, e
 * `/api/connect` aceita credencial SSH. A senha do proxy vira decoração se o
 * processo atende por fora dele.
 *
 * Para expor de propósito (container, rede interna): HOST=0.0.0.0.
 */
const HOST = process.env.HOST ?? '127.0.0.1';

server.listen(PORT, HOST, () => {
  const gratis = Object.entries(PROVIDERS).filter(([, p]) => p.free).map(([id]) => id);
  console.log(`backend em http://localhost:${PORT}`);
  console.log(`provedor padrao: ${DEFAULT_PROVIDER} | com tier gratuito: ${gratis.join(', ')}`);
  if (PUBLIC_DEMO) console.log('modo demonstracao publica: coleta SSH e pasta do servidor desativadas');
  // modo vigia: o Sentinela de olho nos logs deste servidor (nunca na demo publica)
  if (process.env.SENTINELA_VIGIA === '1' && !PUBLIC_DEMO) {
    try {
      const v = startVigia();
      v.ready.then(() => console.log(`modo vigia: seguindo ${[...v.found.files, ...(v.found.journal ? ['journald'] : [])].join(', ')} · avisos: ${v.channels.map((c) => c.name).join(', ') || 'só na tela'}`));
    } catch (err) {
      console.error(`modo vigia: ${err.message}`);
    }
  }
});
