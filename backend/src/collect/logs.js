import { runProbes, execRaw } from '../ssh/exec.js';
import { signature } from '../reduce/signature.js';
import { classify } from '../reduce/classify.js';
import {
  comandoAgregacao,
  comandoOffset,
  offsetParaMinutos,
  paraHoraLocal,
  parseAgregacao,
} from './remote-agg.js';

/**
 * Descoberta e coleta de fontes de log.
 *
 * A licao do recon no servidor de teste: em Debian 13 NAO existe /var/log/auth.log
 * nem /var/log/secure — os eventos de SSH vivem so no journald. Uma lista fixa de
 * caminhos teria voltado vazia e o agente concluiria "nao houve atividade de
 * autenticacao", que e falso e pior que nao responder. Por isso tudo aqui e
 * descoberto em runtime, e toda fonte que falha entra no bundle com o erro
 * explicito em vez de sumir.
 */

const PRIORITY_NAMES = ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug'];

const DEFAULT_PRIORITY = 6; // info e acima; debug e ruido de desenvolvimento
// ajustavel por env so para teste: forcar o caminho de truncamento sem precisar
// de um journal gigante
const MAX_LINES_PER_SOURCE = Number(process.env.MAX_LINHAS_FONTE ?? 20000);

/**
 * Diretorios e arquivos que existem em /var/log mas nunca sao log de runtime.
 * /var/log/installer/* sao artefatos da instalacao do SO (fevereiro, neste
 * servidor): 4187 linhas lidas e zero eventos uteis a cada coleta.
 */
const EXCLUDE_PATHS = /\/var\/log\/(installer|private|runit|apt|dist-upgrade)\//;
const EXCLUDE_NAMES = /\.(gz|xz|bz2|zst|db|journal|[0-9]+)$|^(wtmp|btmp|lastlog|faillog|tallylog)$/;

export async function discoverSources(session) {
  const caps = session.fingerprint?.capabilities ?? {};
  const probes = {};

  if (caps.journald) {
    // -F lista os valores distintos de um campo direto do indice do journal.
    // Muito mais barato que despejar json e filtrar: a primeira versao fazia
    // `-o json | sed` sobre 1.1 GB de journal e levava 18s so nesta etapa.
    probes.journal_units = 'journalctl --since "-2d" -F _SYSTEMD_UNIT --no-pager 2>/dev/null | sort -u | head -n 60';
    probes.journal_size = 'journalctl --disk-usage';
  }

  // maxdepth 4 alcanca /var/log/observability/data/events.jsonl, onde o Observe
  // grava o stream de eventos da aplicacao — a ponte entre telemetria de app e de host
  probes.log_files = [
    'find /var/log -maxdepth 4 -type f -readable -size +0',
    "-printf '%s %p\\n' 2>/dev/null | sort -rn | head -n 40",
  ].join(' ');

  if (caps.docker) probes.docker = "docker ps --format '{{.Names}}' 2>/dev/null | head -n 20";

  const r = await runProbes(session, probes, { timeoutMs: 60000 });
  const sources = [];

  if (caps.journald) {
    sources.push({
      id: 'journald:*',
      kind: 'journald',
      unit: null,
      path: null,
      label: 'journald (todas as units)',
      journal_disk: (r.journal_size ?? '').trim() || null,
      units: lines(r.journal_units).map((u) => u.replace(/\.service$/, '')),
    });
  }

  for (const line of lines(r.log_files)) {
    const sp = line.indexOf(' ');
    if (sp === -1) continue;
    const bytes = Number(line.slice(0, sp));
    const path = line.slice(sp + 1);
    const name = path.slice(path.lastIndexOf('/') + 1);

    if (EXCLUDE_PATHS.test(path) || EXCLUDE_NAMES.test(name)) continue;

    sources.push({
      id: `file:${path}`,
      kind: 'file',
      unit: null,
      path,
      label: path,
      bytes,
      jsonl: /\.jsonl$/.test(name),
      access_log: /access(?:[._-]log)?(?:\.log)?$/.test(name) || /access/.test(name),
    });
  }

  for (const name of lines(r.docker)) {
    sources.push({ id: `docker:${name}`, kind: 'docker', unit: null, path: null, label: `container ${name}` });
  }

  session.sources = sources;
  return sources;
}

/**
 * Coleta uma janela temporal de todas as fontes selecionadas.
 * Devolve eventos normalizados (ainda NAO agrupados) + relatorio por fonte.
 *
 * `from`/`to` sao Date em UTC. Passamos pro journalctl como @epoch justamente pra
 * nao depender da timezone do servidor na consulta — o recon mostrou a VPS em
 * America/Sao_Paulo, e converter data em string na mao e onde esse tipo de
 * ferramenta erra silenciosamente por 3 horas.
 */
export async function collectWindow(session, { from, to, priority = DEFAULT_PRIORITY, sourceIds = null }) {
  const all = session.sources ?? (await discoverSources(session));
  const selected = sourceIds ? all.filter((s) => sourceIds.includes(s.id)) : all;

  const events = [];
  const report = [];

  for (const src of selected) {
    try {
      const res =
        src.kind === 'journald' ? await collectJournald(session, src, from, to, priority)
          : src.kind === 'file'
            ? src.access_log && (src.bytes ?? 0) > LIMIAR_REMOTO
              ? await collectFileRemoto(session, src, from, to)
              : await collectFile(session, src, from, to)
            : src.kind === 'docker' ? await collectDocker(session, src, from, to)
              : { events: [], scanned: 0, truncated: false };

      events.push(...res.events);
      report.push({
        id: src.id,
        kind: src.kind,
        unit: src.unit ?? null,
        path: src.path ?? null,
        lines_scanned: res.scanned,
        lines_kept: res.events.length,
        // total real da fonte na janela; sem denominador nao da pra dizer se o
        // numero lido e o censo ou uma amostra
        lines_total: res.linesTotal ?? res.aggregate?.totais?.dentro ?? res.scanned,
        truncated: res.truncated,
        error: res.note ?? null,
        // agregado remoto viaja junto pro indexador; a UI nao precisa dele
        aggregate: res.aggregate ?? null,
        offsetMin: res.offsetMin ?? null,
        metodo: res.aggregate ? 'remoto' : 'local',
      });
    } catch (err) {
      // fonte quebrada e informacao, nao motivo pra abortar a coleta inteira
      report.push({
        id: src.id,
        kind: src.kind,
        unit: src.unit ?? null,
        path: src.path ?? null,
        lines_scanned: 0,
        lines_kept: 0,
        truncated: false,
        error: String(err?.message ?? err).slice(0, 200),
      });
    }
  }

  return { events, report };
}

/**
 * Coleta do journald preservando as DUAS pontas da janela.
 *
 * `journalctl -n N` entrega as N entradas MAIS RECENTES do intervalo: ele busca o
 * fim da faixa e caminha para tras. Verificado no servidor — numa janela de 6h com
 * 2.217 entradas, sem `-n` a primeira linha e 00:58:55; com `-n 5` a primeira e
 * 03:21:15. Duas horas e meia de janela sumiam sem aviso.
 *
 * Isso ataca exatamente o trabalho pedido: o primeiro evento causal (o OOM, o
 * bind() que falhou, o disco que encheu) vive no COMECO da janela. Cortando o
 * comeco, o modelo monta a timeline a partir de um sintoma tardio e aponta esse
 * sintoma como causa — resposta errada com formato de resposta certa.
 *
 * Solucao: contar quanto existe; se couber, ler tudo. Se nao couber, ler as duas
 * bordas (inicio e fim) e DECLARAR o buraco do meio, para o modelo saber que a
 * janela nao foi coberta por inteiro.
 */
async function collectJournald(session, src, from, to, priority) {
  const since = `@${Math.floor(from.getTime() / 1000)}`;
  const until = `@${Math.floor(to.getTime() / 1000)}`;

  const base =
    `journalctl --since "${since}" --until "${until}" -p ${priority} -o json ` +
    '--output-fields=MESSAGE,PRIORITY,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER,_PID --no-pager';

  // contagem primeiro: sem o denominador nao da pra dizer se truncou nem quanto
  const totalTxt = await execRaw(
    session,
    `journalctl --since "${since}" --until "${until}" -p ${priority} -o cat --no-pager 2>/dev/null | wc -l`,
    { timeoutMs: 120000 }
  );
  const total = Number(totalTxt.trim()) || 0;

  let raw;
  let buraco = null;

  if (total <= MAX_LINES_PER_SOURCE) {
    raw = await execRaw(session, `${base} 2>/dev/null`, { timeoutMs: 180000 });
  } else {
    // head = comeco cronologico (onde mora a causa); -n = fim (onde mora o efeito)
    const metade = Math.floor(MAX_LINES_PER_SOURCE / 2);
    const [inicio, fim] = await Promise.all([
      execRaw(session, `${base} 2>/dev/null | head -n ${metade}`, { timeoutMs: 180000 }),
      execRaw(session, `${base} -n ${metade} 2>/dev/null`, { timeoutMs: 180000 }),
    ]);
    raw = `${inicio}\n${fim}`;
    buraco = total - MAX_LINES_PER_SOURCE;
  }

  const truncatedByBytes = raw.endsWith('__TRUNCATED__');
  const body = truncatedByBytes ? raw.slice(0, -'\n__TRUNCATED__'.length) : raw;

  const events = [];
  let scanned = 0;

  for (const line of body.split('\n')) {
    if (!line.startsWith('{')) continue;
    scanned++;
    let j;
    try {
      j = JSON.parse(line);
    } catch {
      continue; // linha cortada no limite de bytes
    }

    const message = normalizeMessage(j.MESSAGE);
    if (!message) continue;

    const us = Number(j.__REALTIME_TIMESTAMP);
    const ts = Number.isFinite(us) ? new Date(us / 1000).toISOString() : from.toISOString();
    const unit = j._SYSTEMD_UNIT ?? j.SYSLOG_IDENTIFIER ?? null;

    // o journald registra falha de auth do sshd como info; classify() eleva ao piso
    // do tipo de evento pra que um spray em andamento nao seja cortado pelo limite
    const { event_type, severity } = classify(message, PRIORITY_NAMES[Number(j.PRIORITY)] ?? 'info');

    events.push({
      ts,
      source: src.id,
      unit: unit ? String(unit).replace(/\.service$/, '') : null,
      severity,
      event_type,
      message,
      signature: signature(message),
      pid: j._PID ? Number(j._PID) : null,
    });
  }

  // dedup: as duas bordas podem se sobrepor se a janela encolher entre as chamadas
  const vistos = new Set();
  const unicos = events.filter((e) => {
    const k = `${e.ts}|${e.pid}|${e.message}`;
    if (vistos.has(k)) return false;
    vistos.add(k);
    return true;
  });

  return {
    events: unicos,
    scanned,
    // `lines_total` da o denominador: "5.000 de 2.000.000" e uma informacao
    // completamente diferente de "5.000 lidas"
    linesTotal: total,
    truncated: truncatedByBytes || buraco != null,
    note:
      buraco != null
        ? `janela tem ${total.toLocaleString('pt-BR')} entradas; lidas as ${MAX_LINES_PER_SOURCE.toLocaleString('pt-BR')} das duas bordas (início e fim), ${buraco.toLocaleString('pt-BR')} do meio não lidas`
        : null,
  };
}

/**
 * O journald devolve MESSAGE como array de bytes quando a linha nao e UTF-8
 * limpa. Ignorar esse caso faz aparecer "[object Object]" no meio do contexto.
 */
function normalizeMessage(m) {
  if (typeof m === 'string') return m.trim();
  if (Array.isArray(m)) return Buffer.from(m).toString('utf8').trim();
  return '';
}

/**
 * Acima deste tamanho, ler o arquivo pela rede deixa de fazer sentido.
 *
 * O número não é chute: com o limite antigo de 4 MB de cauda, um access log de
 * 180 MB era coberto em 2,2% e um incidente de 2.575 erros passava batido. Daqui
 * pra cima a conta é feita no host e só o agregado viaja.
 */
const LIMIAR_REMOTO = 8 * 1024 * 1024;

/**
 * Caminho de escala: o host varre o arquivo inteiro com awk e devolve agregados
 * mais um punhado de linhas representativas.
 *
 * Medido no servidor de teste: 10.000.000 de linhas (1,7 GB) em 53s, com 17,7 KB
 * trafegados — e todos os números batendo com contagem independente. O tráfego
 * depende da cardinalidade (rotas, IPs), não do tamanho do arquivo.
 */
async function collectFileRemoto(session, src, from, to) {
  // o offset vem do próprio arquivo, não do fuso do host: log rotacionado ou
  // copiado de outra máquina carrega o offset de origem
  if (src._offsetMin == null) {
    const txt = await execRaw(session, comandoOffset({ path: src.path }), { timeoutMs: 30000 });
    src._offsetMin = offsetParaMinutos(txt) ?? 0;
  }

  const bruto = await execRaw(
    session,
    comandoAgregacao({
      path: src.path,
      deLocal: paraHoraLocal(from, src._offsetMin),
      ateLocal: paraHoraLocal(to, src._offsetMin),
    }),
    { timeoutMs: 600000 }
  );

  const agg = parseAgregacao(bruto);

  // as amostras viram eventos normais, para a evidência ter linhas de verdade
  const events = [];
  for (const a of agg.amostras ?? []) {
    const ts = parseFileTimestamp(a.linha, from);
    if (!ts) continue;
    const ev = accessEvent(a.linha, ts, src.id);
    // Marca de amostra: estas linhas servem de EVIDENCIA, nunca de contagem. O
    // total ja veio do agregado que varreu o arquivo inteiro; contar a amostra
    // por cima somava 60 eventos fantasmas e estragava o numero exato.
    if (ev) events.push({ ...ev, _amostra: true, _classe: a.classe });
  }

  return {
    events,
    scanned: agg.totais?.dentro ?? 0,
    truncated: false,
    aggregate: agg,
    offsetMin: src._offsetMin,
  };
}

async function collectFile(session, src, from, to) {
  /*
   * Antes lia sempre `tail -c 4MB` e SO DEPOIS filtrava a janela em JS. O tail
   * devolve o FIM do arquivo, nao a janela pedida — entao a coleta da janela de
   * BASELINE (que e mais antiga) lia bytes do presente e descartava tudo.
   *
   * Medido no servidor: no baseline, events.jsonl leu 3.849 linhas e manteve 0;
   * app-access.log leu 119 e manteve 0. Baseline vazio faz scoreNovelty marcar
   * TODO evento como "ausente no baseline", e o prompt manda o modelo tratar
   * isso como o sinal mais forte. Ou seja: ruido de fundo virava achado.
   *
   * Arquivo abaixo do limiar remoto cabe inteiro (<= 8 MB), entao lemos tudo e o
   * filtro de janela passa a ver o arquivo de verdade. Acima do limiar, quem
   * atende e collectFileRemoto, que janela no proprio host.
   */
  const raw = await execRaw(session, `cat ${shellQuote(src.path)} 2>/dev/null`, {
    timeoutMs: 60000,
    maxBytes: LIMIAR_REMOTO + 1_000_000,
  });

  const events = [];
  let scanned = 0;
  let anyTimestamp = false;

  for (const line of raw.split('\n')) {
    const text = line.trim();
    if (!text) continue;
    scanned++;

    if (src.jsonl || text.startsWith('{')) {
      const ev = jsonlEvent(text, src.id, from, to);
      if (ev === undefined) continue; // linha invalida
      anyTimestamp = true;
      if (ev) events.push(ev);
      continue;
    }

    const ts = parseFileTimestamp(text, from);
    if (!ts) continue;
    anyTimestamp = true;
    if (ts < from || ts > to) continue;

    const ev = src.access_log ? accessEvent(text, ts, src.id) : plainEvent(text, ts, src.id);
    if (ev) events.push(ev);
  }

  // arquivo sem timestamp nenhum nao e log de runtime; reportamos como nota, nao
  // como excecao, pra nao poluir o bundle com "erro" no que e so um arquivo de estado
  const note = !anyTimestamp && scanned > 0 ? 'sem timestamps reconheciveis — nao correlacionavel, ignorado' : null;

  return { events, scanned, truncated: raw.endsWith('__TRUNCATED__'), note };
}

/**
 * Eventos JSON-por-linha — o formato que o Observe grava em
 * /var/log/observability/data/events.jsonl.
 *
 * Este e o ponto onde os dois lados se encontram. O Observe instrumenta a
 * APLICACAO (clique, requisicao HTTP, erro de rota) e liga tudo por
 * correlationId; este coletor le o HOST (journald, systemd, nginx, recursos).
 * Nenhum dos dois sozinho fecha a cadeia de um incidente: o Observe ve a
 * latencia e o 500, mas nao ve o OOM killer nem o disco cheio que causaram; o
 * host ve a causa, mas nao ve o impacto no usuario.
 *
 * Lendo o events.jsonl como mais uma fonte, os dois entram na MESMA timeline,
 * ja agrupados e comparados com o mesmo baseline.
 *
 * Devolve `undefined` quando a linha nao e JSON valido (para nao contar como
 * "arquivo sem timestamp") e `null` quando e valida mas esta fora da janela.
 */
function jsonlEvent(text, sourceId, from, to) {
  let j;
  try {
    j = JSON.parse(text);
  } catch {
    return undefined;
  }

  // `createdAt` cobre o incidents.jsonl do Observe, que usa esse nome em vez de
  // `timestamp` — sem isso a fonte inteira era descartada como "sem timestamp",
  // e justamente ela carrega os incidentes ja detectados no servidor
  const ts = new Date(j.timestamp ?? j.time ?? j.ts ?? j['@timestamp'] ?? j.createdAt ?? j.occurredAt);
  if (Number.isNaN(ts.getTime())) return undefined;
  if (ts < from || ts > to) return null;

  const status = j.metadata?.status ?? j.metadata?.statusCode;
  const message =
    j.message ||
    [j.type, j.route, status != null ? `→ ${status}` : null].filter(Boolean).join(' ') ||
    j.type ||
    '(sem mensagem)';

  // severidade do Observe usa 'error'/'critical'; a nossa segue o vocabulario do syslog
  const SEV = { critical: 'crit', error: 'err', warning: 'warning', notice: 'notice', info: 'info', debug: 'debug' };

  return {
    ts: ts.toISOString(),
    source: sourceId,
    // a origem declarada pelo app (frontend/backend/database/ai) vira a unidade:
    // separa "quebrou no front" de "quebrou no banco" no agrupamento
    unit: j.service || j.source || null,
    severity: SEV[j.severity] ?? 'info',
    event_type: j.type ? `app.${j.type}` : null,
    // dimensoes do indice: contadas em codigo, nunca estimadas pelo modelo
    ip: j.clientIp ?? j.metadata?.clientIp ?? null,
    session_id: j.sessionId ?? null,
    correlation_id: j.correlationId ?? null,
    user: j.userId ?? null,
    route: j.route ?? null,
    status: status != null ? Number(status) : null,
    duration_ms: Number.isFinite(j.metadata?.durationMs) ? j.metadata.durationMs : null,
    message: String(message).slice(0, 2000),
    // agrupa por tipo + rota mascarada; o id e o correlationId sao unicos por
    // evento e destruiriam qualquer agrupamento se entrassem na assinatura
    signature: `${j.source ?? 'app'}.${j.type ?? 'evento'} ${maskPathSegments(String(j.route ?? ''))}${status != null ? ` → ${status}` : ''}`.trim(),
    pid: null,
  };
}

const ACCESS_RE = /^(\S+)\s+\S+\s+(\S+)\s+\[[^\]]+\]\s+"([A-Z]{3,7})\s+(\S+)[^"]*"\s+(\d{3})\s+(\d+|-)/;

/**
 * Access log tratado de forma estruturada, nao como texto solto.
 *
 * Duas decisoes que mudam completamente a qualidade da reducao:
 *
 * - Severidade vem do STATUS HTTP, nao de palavra-chave. A versao anterior usava
 *   uma regex com `\b5\d{2}\b` pra achar "5xx" e ela casava com o `537` de
 *   `AppleWebKit/537.36`. Toda requisicao feita por Chrome virava severidade ERR,
 *   e o ranking inteiro do bundle ficou dominado por 404 de scanner.
 *
 * - Agrupamento depende da classe do status. Num 4xx a URL e ruido: 220 varreduras
 *   de bot pedindo /wp-config.php, /.git/config, /stripe.json sao UM evento
 *   ("alguem esta varrendo o servidor"), nao 220. Num 5xx a URL e exatamente o
 *   sinal: e o endpoint que quebrou, e precisa sobreviver no agrupamento.
 */
export function accessEvent(text, ts, sourceId) {
  const m = ACCESS_RE.exec(text);
  if (!m) return null;

  const [, ip, , method, url, statusStr] = m;
  const status = Number(statusStr);

  if (status < 400) return null; // 2xx/3xx nao entram na analise de incidente

  const path = url.split('?')[0];

  if (status >= 500) {
    return {
      ts: ts.toISOString(),
      source: sourceId,
      unit: null,
      severity: 'err',
      event_type: 'web.server_error',
      message: `HTTP ${status} ${method} ${path} (cliente ${ip})`,
      signature: `HTTP ${status} ${method} ${maskPathSegments(path)}`,
      ip,
      route: path,
      status,
      pid: null,
    };
  }

  const severity = status === 429 || status === 401 || status === 403 ? 'warning' : 'notice';
  return {
    ts: ts.toISOString(),
    source: sourceId,
    unit: null,
    severity,
    event_type: status === 404 ? 'web.not_found_sweep' : 'web.client_error',
    message: `HTTP ${status} ${method} ${path} (cliente ${ip})`,
    signature: `HTTP ${status} ${method} <url variada>`,
    ip,
    route: path,
    status,
    pid: null,
  };
}

/** nginx anota o vhost em `host: "..."`; e a unidade logica, igual a unit do systemd */
const VHOST_RE = /\bhost:\s*"([^"]+)"/i;

function plainEvent(text, ts, sourceId) {
  const { event_type, severity } = classify(text, severityOf(text));
  return {
    ts: ts.toISOString(),
    source: sourceId,
    unit: VHOST_RE.exec(text)?.[1] ?? null,
    severity,
    event_type,
    message: text.slice(0, 2000),
    signature: signature(text),
    pid: null,
  };
}

/** /api/pedidos/48213/itens -> /api/pedidos/<id>/itens */
function maskPathSegments(path) {
  return path
    .split('/')
    .map((seg) =>
      /^\d+$/.test(seg) || /^[0-9a-f]{8,}$/i.test(seg) || /^[0-9a-f-]{36}$/i.test(seg) ? '<id>' : seg
    )
    .join('/');
}

async function collectDocker(session, src, from, to) {
  const name = src.id.slice('docker:'.length);
  const cmd =
    `docker logs --timestamps --since ${from.toISOString()} --until ${to.toISOString()} ` +
    `${shellQuote(name)} 2>&1 | head -n ${MAX_LINES_PER_SOURCE}`;
  const raw = await execRaw(session, cmd, { timeoutMs: 60000 });

  const events = [];
  let scanned = 0;

  for (const line of raw.split('\n')) {
    const text = line.trim();
    if (!text) continue;
    scanned++;
    const m = /^(\S+)\s+(.*)$/.exec(text);
    if (!m) continue;
    const ts = new Date(m[1]);
    if (Number.isNaN(ts.getTime())) continue;
    const { event_type, severity } = classify(m[2], severityOf(m[2]));
    events.push({
      ts: ts.toISOString(),
      source: src.id,
      unit: name,
      severity,
      event_type,
      message: m[2].slice(0, 2000),
      signature: signature(m[2]),
      pid: null,
    });
  }

  return { events, scanned, truncated: scanned >= MAX_LINES_PER_SOURCE };
}

/** Formatos que aparecem de fato em /var/log. Devolve null se nenhum casar. */
function parseFileTimestamp(line, reference) {
  // nginx error: 2026/08/21 23:31:00
  let m = /^(\d{4})\/(\d{2})\/(\d{2})[ T](\d{2}):(\d{2}):(\d{2})/.exec(line);
  if (m) return new Date(`${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}`);

  // ISO 8601
  m = /^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)/.exec(line);
  if (m) {
    const d = new Date(m[1].replace(' ', 'T'));
    if (!Number.isNaN(d.getTime())) return d;
  }

  // access log combined: [21/Aug/2026:23:31:00 -0300]
  m = /\[(\d{2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s+([+-]\d{4})\]/.exec(line);
  if (m) {
    const off = `${m[7].slice(0, 3)}:${m[7].slice(3)}`;
    const d = new Date(`${m[3]}-${MONTHS[m[2]]}-${m[1]}T${m[4]}:${m[5]}:${m[6]}${off}`);
    if (!Number.isNaN(d.getTime())) return d;
  }

  // syslog classico sem ano: Aug 21 23:31:00 — herda o ano da janela consultada
  m = /^(\w{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})/.exec(line);
  if (m && MONTHS[m[1]]) {
    const day = String(m[2]).padStart(2, '0');
    const d = new Date(`${reference.getUTCFullYear()}-${MONTHS[m[1]]}-${day}T${m[3]}:${m[4]}:${m[5]}Z`);
    if (!Number.isNaN(d.getTime())) return d;
  }

  return null;
}

const MONTHS = {
  Jan: '01', Feb: '02', Mar: '03', Apr: '04', May: '05', Jun: '06',
  Jul: '07', Aug: '08', Sep: '09', Oct: '10', Nov: '11', Dec: '12',
};

const BRACKET_LEVEL = /\[(emerg|panic|alert|crit(?:ical)?|error|err|warn(?:ing)?|notice|info|debug)\]/i;
const LEVEL_ALIAS = { panic: 'emerg', critical: 'crit', error: 'err', warn: 'warning' };

/**
 * Severidade a partir do texto.
 *
 * Prefere SEMPRE o nivel declarado entre colchetes — nginx, php-fpm e a maioria
 * dos daemons ja escrevem `[crit]`, `[error]`, `[emerg]`. Adivinhar por palavra
 * classificava `[crit] SSL_read() failed (... SSL alert number 121)` como ALERT,
 * porque a palavra "alert" aparecia no meio da mensagem de erro do OpenSSL.
 */
export function severityOf(text) {
  const b = BRACKET_LEVEL.exec(text);
  if (b) {
    const lvl = b[1].toLowerCase();
    return LEVEL_ALIAS[lvl] ?? lvl;
  }
  if (/\b(emerg|panic)\b/i.test(text)) return 'emerg';
  if (/\bfatal\b/i.test(text)) return 'crit';
  if (/\b(error|err|failed|failure|exception|refused|denied|timed?\s?out|traceback)\b/i.test(text)) return 'err';
  if (/\bwarn(ing)?\b/i.test(text)) return 'warning';
  if (/\bnotice\b/i.test(text)) return 'notice';
  return 'info';
}

const shellQuote = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;

const lines = (s) =>
  String(s ?? '')
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);
