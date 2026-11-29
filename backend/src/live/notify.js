/**
 * AVISO NO CELULAR — um aviso por HISTORIA, nao por linha.
 *
 * O dono do servidor nao quer seiscentas mensagens de robo errando senha. Quer
 * saber, na hora, quando a Guarda abre um caso, quando o ataque avanca de fase e
 * quando dado sai. Cada aviso diz em portugues o que aconteceu, o que fazer
 * agora e qual linha prova — e nada do log cru sai do servidor alem disso.
 *
 * O mesmo construtor de mensagem serve o laboratorio ao vivo (o celular da
 * tela mostra exatamente o que o dono receberia) e o modo vigia (Telegram,
 * ntfy, Discord, Slack ou webhook de verdade).
 */

import { STAGE_LABEL } from '../security/normalize.js';

const SEV = { info: 0, baixa: 1, media: 2, alta: 3, critica: 4 };
export const SEV_PT = { critica: 'crítica', alta: 'alta', media: 'média', baixa: 'baixa', info: 'info' };
const SERVICE_ACCOUNT = /^(?:www-data|nginx|apache|httpd|nobody|daemon|php-fpm|tomcat\d*|node|caddy)$/;
const route = (p) => String(p ?? '').split('?')[0];
// frase com maiuscula, menos quando comeca por IP, usuario ou caminho (www-data, 203.0.113.9)
const sentence = (s) => (/[\d._/-]/.test(String(s).split(' ')[0]) ? s : `${s.charAt(0).toUpperCase()}${s.slice(1)}`);
const list = (arr) => (arr.length <= 1 ? arr.join('') : `${arr.slice(0, -1).join(', ')} e ${arr.at(-1)}`);

/** O que aconteceu, em uma frase de gente — pela regra que abriu ou puxou o caso. */
function story(c, alerts, ctx) {
  const ev = (id) => ctx.events[id];
  const by = (rid) => alerts.find((a) => a.rule_id === rid);
  const up = by('web-upload-executado');
  if (up) {
    const post = ev(up.evidence[0]);
    return `Alguém enviou um arquivo pelo formulário ${route(post?.http?.path)} e o servidor o executou como programa: é um web shell, controle do servidor pelo navegador.`;
  }
  const shell = by('web-shell');
  if (shell) return `Alguém está rodando comandos no servidor pelo navegador (web shell), via ${route(ev(shell.evidence[0])?.http?.path)}.`;
  const fb = by('ssh-forca-bruta-com-acesso');
  if (fb) return `Alguém acertou a senha do SSH depois de várias tentativas e entrou: ${fb.reason}.`;
  const back = by('conta-criada-usada');
  if (back) return `Uma conta criada há pouco foi usada para entrar: ${back.reason}.`;
  const lead = alerts.find((a) => a.id === c.lead_alert) ?? alerts[0];
  return `${sentence(lead.reason)}.`;
}

// dado saindo: o pacote baixado do site ou os MB tirados da API pela conta invadida
const DATA_OUT = new Set(['web-exfiltracao', 'web-coleta-depois-do-login']);

/** As 3 ou 4 coisas a fazer AGORA, na ordem em que importam. */
export function actionsFor(c, alerts, ctx) {
  const ev = (id) => ctx.events[id];
  const out = [];
  const shell = alerts.find((a) => a.rule_id === 'web-upload-executado' || a.rule_id === 'web-shell');
  if (shell) {
    const path = route(shell.evidence.map(ev).find((e) => e?.http && /\.(php\d?|phtml|phar|jspx?|aspx?|cgi)$/i.test(route(e.http.path)))?.http.path);
    if (path) out.push(`Tire do ar ${path} (guarde uma cópia para perícia)`);
  }
  if (c.entities.ips.length) out.push(`Bloqueie ${list(c.entities.ips.slice(0, 3))} no firewall`);
  if (c.entities.iocs?.length) out.push(`Corte a saída para ${list(c.entities.iocs.slice(0, 2))} (de onde vem a ferramenta)`);
  const cron = alerts.flatMap((a) => a.evidence.map(ev)).find((e) => e?.via === 'cron');
  if (cron) out.push(`Apague a linha maliciosa do cron de ${cron.user} (crontab -e -u ${cron.user})`);
  const humans = c.entities.users.filter((u) => !SERVICE_ACCOUNT.test(u));
  if (humans.length) out.push(`Trave a conta ${list(humans.slice(0, 2))} e troque a senha`);
  if (alerts.some((a) => DATA_OUT.has(a.rule_id))) out.push('Veja o que saiu: com dados pessoais, avalie a comunicação à ANPD (LGPD, art. 48)');
  out.push('Copie /var/log para fora do servidor antes de limpar');
  return out.slice(0, 4);
}

// "avancou" no maximo um por minuto (de log) por caso: as fases se acumulam e
// vao juntas. Invasao comprovada e dado saindo nunca esperam.
const THROTTLE_MS = 60_000;
const MAX_SENT = 200;
const MAX_KEYS = 20_000;
const newest = (alerts) => [...alerts].sort((x, y) => y.last_ts.localeCompare(x.last_ts));
const proven = (c) => (c.entities.access_ips?.length ?? 0) > 0;

/** Dois casos que viraram um (uniao de alertas): o que ja foi avisado de cada um vale para o todo. */
function mergeRecords(into, other) {
  for (const s of other.stages) into.stages.add(s);
  for (const k of other.alerts) into.alerts.add(k);
  for (const ip of other.ips) into.ips.add(ip);
  if (SEV[other.severity] > SEV[into.severity]) into.severity = other.severity;
  into.proven = into.proven || other.proven;
  if (other.lastTs > into.lastTs) into.lastTs = other.lastTs;
}

/**
 * Notificador com memoria: compara cada foto do contexto com o que ja foi
 * avisado e devolve SO o que e novo. Caso que cresce por uniao de alertas
 * continua sendo o mesmo caso (a chave e qualquer alerta ja avisado).
 */
export function createNotifier({ minSeverity = 'alta', channels = [], link = null, onError = () => {}, onSent = () => {} } = {}) {
  // chave ESTAVEL do alerta (regra + entidade + inicio): sobrevive a reconstrucao do
  // motor no modo vigia, entao um caso antigo nunca e avisado de novo
  const keyOf = (a) => `${a.rule_id}|${a.entity ?? ''}|${a.first_ts}`;
  const byAlert = new Map(); // chave do alerta → registro do caso avisado
  const sent = [];
  let seq = 0;

  function build(kind, c, alerts, ctx, extra = {}) {
    const host = c.entities.hosts[0] ?? null;
    const newStages = extra.newStages ?? [];
    // quem trouxe a novidade: os alertas da fase nova (ou os novos), mais recentes primeiro
    const movers = newest(extra.movers?.length ? extra.movers : alerts).slice(0, 3);
    const head =
      kind === 'invasao' || (kind === 'caso' && (proven(c) || c.severity === 'critica'))
        ? `🚨 ${c.title}`
        : kind === 'caso'
          ? `👀 Atividade suspeita: ${c.title}`
          : kind === 'dados'
            ? '📦 Dados saindo do servidor'
            : newStages.length
              ? `⚠️ O ataque avançou: ${newStages.map((s) => STAGE_LABEL[s] ?? s).join(', ')}`
              : extra.newIps?.length
                ? `⚠️ Novo IP no ataque: ${list(extra.newIps)}`
                : `⚠️ ${movers[0]?.title ?? 'O ataque avançou'}`;
    const body = kind === 'caso' || kind === 'invasao' ? story(c, alerts, ctx) : movers.slice(0, 2).map((a) => `${sentence(a.reason)}.`).join(' ');
    const evidence = [...new Set(movers.map((a) => a.evidence.at(-1)).filter(Boolean))];
    // a prova em arquivo:linha — da para conferir no servidor mesmo sem abrir o painel
    const proof = evidence.map((id) => ({ id, ref: ctx.events[id]?.raw_ref ? `${ctx.events[id].raw_ref.file}:${ctx.events[id].raw_ref.line_no}` : null })).filter((p) => p.ref);
    const last = alerts.reduce((m, a) => (a.last_ts > m ? a.last_ts : m), '');
    return {
      id: `av_${String(++seq).padStart(3, '0')}`,
      kind,
      case_id: c.id,
      severity: c.severity,
      host,
      title: `${head}${host ? ` · ${host}` : ''}`,
      body,
      stages: c.stages.map((s) => STAGE_LABEL[s] ?? s),
      actions: actionsFor(c, alerts, ctx),
      evidence,
      proof,
      ts_log: last || null,
      link: link ? `${link.replace(/\/$/, '')}/#/analise/${extra.analysisId ?? ''}` : null,
    };
  }

  /** Entrega a todos os canais (e lembra o que saiu). */
  function dispatch(msg) {
    sent.push(msg);
    if (sent.length > MAX_SENT) sent.splice(0, sent.length - MAX_SENT);
    onSent(msg);
    for (const ch of channels) ch.send(msg).catch((err) => onError(ch.name, err));
  }

  return {
    sent,
    dispatch,
    /** Canal que entra no meio do caminho (o celular de quem assiste ao laboratorio). */
    addChannel(ch) {
      channels.push(ch);
    },
    /**
     * Avisos novos desde a ultima foto (e ja despachados para os canais).
     * `silent`: so aprende o estado (historico lido ao ligar nao vira aviso).
     * `silentBefore` (ms do log): aprende sem avisar o que terminou antes disso.
     */
    update(ctx, { analysisId = null, silent = false, silentBefore = null } = {}) {
      const out = [];
      // o relogio do LOG (a ultima linha lida), nao o da parede: no laboratorio uma
      // hora de log passa em meio segundo, e o aviso adiado sai quando a hora chega
      const nowLog = ctx.window?.to ? Date.parse(ctx.window.to) : null;
      for (const c of ctx.cases ?? []) {
        if (SEV[c.severity] < SEV[minSeverity]) continue;
        const alerts = c.alerts.map((id) => ctx.alerts.find((a) => a.id === id)).filter(Boolean);
        const logTs = alerts.reduce((m, a) => (a.last_ts > m ? a.last_ts : m), '');
        const recs = [...new Set(alerts.map((a) => byAlert.get(keyOf(a))).filter(Boolean))];
        let rec = recs[0] ?? null;
        for (const other of recs.slice(1)) mergeRecords(rec, other);
        if (!rec) {
          out.push(build('caso', c, alerts, ctx, { analysisId }));
          rec = { severity: c.severity, stages: new Set(c.stages), alerts: new Set(), ips: new Set(c.entities.ips), proven: proven(c), lastTs: logTs };
        } else {
          const newStages = c.stages.filter((s) => !rec.stages.has(s));
          const newAlerts = alerts.filter((a) => !rec.alerts.has(keyOf(a)) && SEV[a.severity] >= SEV.alta);
          const newIps = c.entities.ips.filter((ip) => !rec.ips.has(ip));
          const exfil = newAlerts.filter((a) => DATA_OUT.has(a.rule_id));
          const sevUp = SEV[c.severity] > SEV[rec.severity];
          const stageMovers = alerts.filter((a) => (a.stages ?? [a.stage]).some((s) => newStages.includes(s)));
          const ipMovers = alerts.filter((a) => a.evidence.some((id) => newIps.includes(ctx.events[id]?.src_ip)));
          const due = !rec.lastTs || (nowLog ?? Date.parse(logTs)) - Date.parse(rec.lastTs) >= THROTTLE_MS;
          let kind = null;
          if (exfil.length) kind = 'dados';
          // a suspeita virou invasao comprovada (acesso provado): aviso proprio, na hora
          else if (proven(c) && !rec.proven) kind = 'invasao';
          // outro IP entrou na historia (porta dos fundos usada de outro lugar): na hora
          else if (newIps.length && newAlerts.length) kind = 'avancou';
          else if ((newStages.length || newAlerts.length || sevUp) && (sevUp || due)) kind = 'avancou';
          if (kind) {
            // o corpo cita quem trouxe a novidade: alertas da fase nova E alertas altos novos
            const movers = kind === 'dados' ? exfil : newIps.length && !newStages.length ? ipMovers : [...new Set([...newAlerts, ...stageMovers])];
            out.push(build(kind, c, alerts, ctx, { newStages: kind === 'avancou' ? newStages : [], newIps: kind === 'avancou' ? newIps : [], movers, analysisId }));
            for (const s of c.stages) rec.stages.add(s);
            for (const ip of c.entities.ips) rec.ips.add(ip);
            rec.lastTs = logTs;
            // alerta so conta como "ja avisado" quando um aviso sai
            for (const a of alerts) rec.alerts.add(keyOf(a));
          }
          // a maior ja vista: severidade que cai e sobe de novo nao vira aviso repetido
          if (SEV[c.severity] > SEV[rec.severity]) rec.severity = c.severity;
          rec.proven = rec.proven || proven(c);
        }
        // todo alerta do caso aponta para o mesmo registro (caso que cresce continua o mesmo)
        for (const a of alerts) byAlert.set(keyOf(a), rec);
        if (!rec.alerts.size) for (const a of alerts) rec.alerts.add(keyOf(a));
      }
      while (byAlert.size > MAX_KEYS) byAlert.delete(byAlert.keys().next().value);
      if (silent) return [];
      const fresh = silentBefore === null ? out : out.filter((m) => m.ts_log && Date.parse(m.ts_log) >= silentBefore);
      for (const msg of fresh) dispatch(msg);
      return fresh;
    },
  };
}

// ──────────────────────────────── canais ──────────────────────────────────────

/** Texto corrido para quem so aceita texto (Telegram, Discord, Slack). */
export function plainText(msg) {
  const blocks = [[msg.title], [msg.body]];
  if (msg.stages?.length) blocks.push([`Severidade: ${SEV_PT[msg.severity] ?? msg.severity} · Fases: ${msg.stages.join(' → ')}`]);
  if (msg.actions?.length) blocks.push(['Faça agora:', ...msg.actions.map((a, i) => `${i + 1}. ${a}`)]);
  const refs = msg.proof?.length ? msg.proof.map((p) => `${p.ref} (${p.id})`) : msg.evidence ?? [];
  const proof = [refs.length ? `Prova: ${refs.join(', ')}` : null, msg.link].filter(Boolean).join(' — ');
  if (proof) blocks.push([proof]);
  return blocks.map((b) => b.join('\n')).join('\n\n');
}

const post = (url, body, headers = {}) =>
  fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body), signal: AbortSignal.timeout(8_000) }).then((r) => {
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return r;
  });

export function telegram(token, chatId) {
  return { name: 'telegram', send: (msg) => post(`https://api.telegram.org/bot${token}/sendMessage`, { chat_id: chatId, text: plainText(msg).slice(0, 4000), disable_web_page_preview: true }) };
}

/** ntfy: app gratuito de push; publica em JSON (titulo com acento e emoji sem drama de cabecalho). */
export function ntfy(url, token = null) {
  const u = new URL(url);
  const topic = u.pathname.replace(/^\/+|\/+$/g, '');
  const priority = { critica: 5, alta: 4, media: 3 };
  // o icone do app: sirene para ataque, grafico para o resumo, ok para o teste
  const tags = { resumo: ['bar_chart'], teste: ['white_check_mark'] };
  const text = (msg) => {
    const out = [msg.body];
    if (msg.actions?.length) out.push('', 'Faça agora:', ...msg.actions.map((a, i) => `${i + 1}. ${a}`));
    if (msg.proof?.length) out.push('', `Prova: ${msg.proof.map((p) => p.ref).join(', ')}`);
    return out.join('\n');
  };
  return {
    name: 'ntfy',
    send: (msg) =>
      post(`${u.origin}/`, { topic, title: msg.title, message: text(msg), priority: msg.kind === 'resumo' ? 2 : priority[msg.severity] ?? 3, tags: tags[msg.kind] ?? ['rotating_light'], ...(msg.link ? { click: msg.link } : {}) }, token ? { Authorization: `Bearer ${token}` } : {}),
  };
}

/** Webhook generico (JSON estruturado), Discord ({content}) ou Slack ({text}). */
export function webhook(url, format = 'json') {
  const body = (msg) => (format === 'discord' ? { content: plainText(msg).slice(0, 1900) } : format === 'slack' ? { text: plainText(msg) } : { fonte: 'sentinela', ...msg });
  return { name: `webhook:${format}`, send: (msg) => post(url, body(msg)) };
}

/** Canais configurados por variavel de ambiente (modo vigia). Nada configurado = so a tela. */
export function channelsFromEnv(env = process.env) {
  const out = [];
  if (env.SENTINELA_TELEGRAM_TOKEN && env.SENTINELA_TELEGRAM_CHAT) out.push(telegram(env.SENTINELA_TELEGRAM_TOKEN, env.SENTINELA_TELEGRAM_CHAT));
  if (env.SENTINELA_NTFY_URL) out.push(ntfy(env.SENTINELA_NTFY_URL, env.SENTINELA_NTFY_TOKEN || null));
  if (env.SENTINELA_WEBHOOK_URL) out.push(webhook(env.SENTINELA_WEBHOOK_URL, env.SENTINELA_WEBHOOK_FORMATO || 'json'));
  return out;
}
