/**
 * LABORATORIO AO VIVO — o ataque acontecendo na frente de quem olha.
 *
 * Um cenario sintetico e "tocado" num relogio acelerado: cada linha chega no
 * horario dela e o motor (o MESMO do upload) a processa na hora. Quando a Guarda
 * levanta um alerta alto, o relogio entra sozinho em camera lenta; quando a
 * historia acalma, acelera de novo. Pausar, mudar a velocidade ou pular para o
 * fim so muda o ritmo em que as linhas chegam — nada e pre-calculado.
 *
 * Quem assiste recebe, por SSE: as linhas chegando (todo sinal de ataque e uma
 * amostra do ruido), os contadores, o caso se montando e os avisos que o dono
 * do servidor receberia no celular, com o tempo entre a linha chegar e o aviso.
 */

import { openSource } from '../pipeline/generic.js';
import { createEngine } from '../pipeline/engine.js';
import * as an from '../pipeline/analysis.js';
import { scenarioPaths } from '../demo/scenarios.js';
import { randomBytes } from 'node:crypto';
import { createNotifier, ntfy } from './notify.js';
import { createDigest } from './digest.js';
import { recordLab, recordNotice } from '../stats.js';

const TICK_MS = 100;
// segundos de log por segundo de relogio
export const SPEEDS = { rapido: 7200, lento: 45 };
const FIXED = new Set([45, 600, 7200, 36000]);
const SLOW_HOLD_MS = 4 * 60_000; // camera lenta dura 4 min de log depois do ultimo alerta alto
const ATTACK_HOLD_MS = 2 * 60_000; // ...e 2 min depois da ultima acao de ataque na linha
const MAX_FEED_PER_TICK = 40_000; // o laco de eventos nunca trava, nem pulando para o fim
const SHOW_ATTACK = 20; // linhas de ataque por tick (todas, na pratica)
const SHOW_SIGNAL = 4; // amostra de tentativas/varreduras por tick
const SHOW_NORMAL = 6; // amostra do trafego comum por tick
const RECENT = 120; // linhas guardadas para quem conecta no meio
const IDLE_ABORT_MS = 90_000; // ninguem olhando: encerra e libera a maquina
// teto de vida: laboratorio pausado em quatro abas nao pode prender a demo de todos
const MAX_LAB_MS = 10 * 60_000;
// ~130 MB por laboratorio rodando (medido): 4 cabem com folga ao lado de uma analise grande
export const MAX_LABS = Number(process.env.SENTINELA_MAX_LABS ?? 4);
// um visitante, no maximo dois ao mesmo tempo (duas abas comparando cenarios)
const MAX_LABS_PER_CLIENT = Number(process.env.SENTINELA_MAX_LABS_POR_CLIENTE ?? 2);
// telas assistindo o MESMO laboratorio
const MAX_SUBS = 20;
// cliente que nao le (aba em segundo plano, rede ruim): a fila dele nao cresce sem fim
const MAX_BACKLOG = 1 << 20;
const SEV = { info: 0, baixa: 1, media: 2, alta: 3, critica: 4 };

// o que e acao de ataque na linha (a cor vermelha do terminal) — vem do
// normalizador, nao de saber o roteiro
const ATTACK = new Set(['web.exfil', 'exec.download', 'exec.tmp_binary', 'exec.reverse_shell', 'privesc.uid0_account', 'privesc.uid0_session', 'privesc.sudo_group', 'persistence.account', 'persistence.ssh_key', 'persistence.cron', 'defense.log_tamper', 'defense.firewall_off', 'cred.file_read', 'collection.archive', 'auth.ssh.root_accepted', 'llm.prompt_injection']);
const PRIVATE = /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/;

function kindOf(ev) {
  const t = ev.event_type;
  // web shell que respondeu erro e robo tentando, nao acao que deu certo
  if (t === 'web.webshell') return ev.http?.status < 400 ? 'ataque' : 'sinal';
  if (ATTACK.has(t) || (t === 'web.attack' && ev.http?.status < 300)) return 'ataque';
  if (t === 'auth.ssh.accepted') return ev.auth_method === 'password' && ev.src_ip && !PRIVATE.test(ev.src_ip) ? 'ataque' : 'normal';
  if (ev.stage || ev.injection || ev.level === 'warning' || ev.level === 'err') return 'sinal';
  return 'normal';
}

const labs = new Map();
let seq = 0;
// lugares reservados por quem esta comecando (o inicio le arquivos: e assincrono)
let starting = 0;
const startingBy = new Map();

/** Amostragem justa de um fluxo sem guardar o fluxo (reservatorio). */
function reservoir(size) {
  const items = [];
  let seen = 0;
  return {
    items,
    offer(x) {
      seen += 1;
      if (items.length < size) items.push(x);
      else {
        const j = Math.floor(Math.random() * seen);
        if (j < size) items[j] = x;
      }
    },
  };
}

const lineView = (ev, raw, kind) => ({ n: ++seq, t: ev.ts, f: ev.raw_ref.file, k: kind, x: String(raw ?? '').slice(0, 240) });

export function describeLab(lab) {
  const read = (lab.opened ?? []).reduce((s, o) => s + o.stats.bytes_read, 0);
  const total = lab.a.files.reduce((s, f) => s + f.bytes, 0) || 1;
  return {
    id: lab.id,
    scenario: { id: lab.scenarioId, title: lab.scenario.title },
    state: lab.state,
    clock: lab.clock === null ? null : new Date(lab.clock).toISOString(),
    speed: currentSpeed(lab),
    speed_mode: lab.speedMode,
    // pulou para o fim: os avisos dessa corrida podem chegar agrupados
    skipped: lab.skip,
    slow: lab.speedMode === 'auto' && currentSpeed(lab) === SPEEDS.lento,
    progress: lab.state === 'fim' ? 1 : Math.min(0.99, read / total),
    lines: lab.lines,
    // terminado, o cronometro para no fim (nao segue contando na tela de quem chega depois)
    elapsed_ms: (lab.endedAt ?? Date.now()) - lab.started,
    reason: lab.reason,
    first_alert_ms: lab.firstNoticeLatency,
  };
}

function currentSpeed(lab) {
  if (lab.skip) return Infinity;
  if (lab.speedMode !== 'auto') return lab.speedFixed;
  return lab.clock !== null && lab.clock < lab.slowUntil ? SPEEDS.lento : SPEEDS.rapido;
}

const writable = (res) => !res.writableEnded && !res.destroyed;

function emit(lab, type, data) {
  const chunk = `data: ${JSON.stringify({ type, ...data })}\n\n`;
  for (const res of lab.subs) {
    if (!writable(res)) {
      lab.subs.delete(res);
      continue;
    }
    if (res.writableLength > MAX_BACKLOG) {
      // atrasou demais: derruba; o EventSource reconecta e recebe a foto inteira
      lab.subs.delete(res);
      res.destroy();
      continue;
    }
    try {
      res.write(chunk);
    } catch {
      lab.subs.delete(res);
    }
  }
}

/** O que a tela do laboratorio precisa do caso: pequeno, so o que esta em caso. */
function labView(lab) {
  const c = lab.a.context;
  const caseAlertIds = new Set(c.cases.flatMap((x) => x.alerts));
  const alerts = c.alerts.filter((al) => caseAlertIds.has(al.id));
  const loginIds = new Set(c.cases.flatMap((x) => x.entities.logins));
  const logins = c.logins.filter((s) => loginIds.has(s.id));
  const ids = new Set([...c.cases.flatMap((x) => x.evidence), ...alerts.flatMap((al) => al.evidence), ...logins.flatMap((s) => [s.start_event, ...s.commands, s.end_event])]);
  const events = {};
  for (const id of ids) if (id && c.events[id]) events[id] = c.events[id];
  const ips = new Set(c.cases.flatMap((x) => x.entities.ips));
  return {
    assessment: c.assessment,
    funnel: c.funnel,
    window: c.window,
    cases: c.cases,
    alerts,
    logins,
    events,
    actors: c.actors.filter((a) => ips.has(a.ip)),
    alerts_total: c.alerts.length,
  };
}

const viewSignature = (v) => JSON.stringify([v.assessment.verdict, v.assessment.severity, v.cases.map((c) => [c.title, c.alerts.length, c.stages.length, c.severity, c.evidence.length])]);

function snapshot(lab, final = false) {
  const st = lab.engine.stats();
  lab.a.result = lab.engine.result({ lines: { lines: lab.lines, records: st.events, bytes: lab.a.files.reduce((s, f) => s + f.bytes, 0) }, sources: lab.sources(), final });
  an.rebuildContext(lab.a);
  lab.lastSnapWall = Date.now();
  lab.lastAlerts = st.alerts;
  const ctx = lab.a.context;
  for (const msg of lab.notifier.update(ctx, { analysisId: lab.id })) {
    // do instante em que a linha que fechou o aviso chegou ate o aviso sair
    const ev = msg.evidence.map((id) => ctx.events[id]).filter(Boolean).sort((x, y) => y.ts.localeCompare(x.ts))[0];
    const arrived = ev ? lab.arrivals.get(`${ev.raw_ref.file}:${ev.raw_ref.line_no}`) : null;
    msg.latency_ms = arrived ? Date.now() - arrived : null;
    if (lab.firstNoticeLatency === null && msg.latency_ms !== null) lab.firstNoticeLatency = msg.latency_ms;
    lab.notices.push(msg);
    emit(lab, 'aviso', { aviso: msg });
  }
  // a latencia so mede a linha que chegou desde a ultima foto
  lab.arrivals.clear();
  // diario da Guarda: o que ela decidiu NAO avisar, e por que. Duzentos alertas,
  // meia duzia de avisos — essa diferenca e a disciplina contra ruido
  for (const al of ctx.alerts) {
    // o que parecia ruido e depois foi ligado a historia: a correlacao acontecendo
    const noted = lab.noteByAlert.get(al.id);
    if (noted && al.case_id && noted.tipo === 'ruido') {
      noted.tipo = 'ligado';
      noted.texto = `${al.reason}: parecia isolado, mas outro alerta o ligou à mesma história, e ele entrou no caso.`;
      emit(lab, 'nota', { nota: noted });
    }
    if (lab.seenAlerts.has(al.id)) continue;
    lab.seenAlerts.add(al.id);
    if (al.case_id) continue; // o que esta em caso aparece no caso
    let nota = null;
    if (al.category === 'operacional') nota = { tipo: 'operacional', titulo: al.title, texto: `${al.reason}: operacional, não é ataque. Sem aviso.` };
    else if (!lab.ruleNoted.has(al.rule_id)) {
      lab.ruleNoted.add(al.rule_id);
      nota = { tipo: 'ruido', titulo: al.title, texto: `${al.reason}: sem acesso e sem ligação com outro alerta. Fica na triagem, sem aviso.` };
    }
    if (nota) {
      Object.assign(nota, { id: al.id, ts: al.first_ts, severity: al.severity, rule_id: al.rule_id });
      lab.noteByAlert.set(al.id, nota);
      lab.notes.push(nota);
      if (lab.notes.length > 40) lab.notes.shift();
      emit(lab, 'nota', { nota });
    }
  }
  // o painel do caso so viaja quando a HISTORIA muda (alerta entrou, fase nova,
  // severidade, veredito) — e no maximo a cada 400 ms; o resto vai nos contadores
  const view = labView(lab);
  const sig = viewSignature(view);
  if (final || (sig !== lab.viewSig && Date.now() - lab.lastViewWall >= 400)) {
    lab.viewSig = sig;
    lab.view = view;
    lab.lastViewWall = Date.now();
    emit(lab, 'caso', { view });
  }
}

async function peek(lab) {
  while (lab.bi >= lab.buf.length) {
    if (lab.exhausted) return null;
    const r = await lab.it.next();
    if (r.done) {
      lab.exhausted = true;
      return null;
    }
    lab.buf = r.value;
    lab.bi = 0;
  }
  return lab.buf[lab.bi];
}

async function tick(lab) {
  if (lab.busy || lab.state === 'fim') return;
  lab.a.touched_at = Date.now(); // pausado tambem conta como vivo para o faxineiro
  if (Date.now() - lab.started > MAX_LAB_MS) return finish(lab, 'tempo');
  // ninguem olhando ha um tempo: encerra e libera a maquina
  if (lab.subs.size === 0) {
    lab.idleSince ??= Date.now();
    if (Date.now() - lab.idleSince > IDLE_ABORT_MS) return finish(lab, 'abandonado');
  } else lab.idleSince = null;
  if (lab.state !== 'tocando') return;
  lab.busy = true;
  try {
    lab.a.touched_at = Date.now();
    const head = await peek(lab);
    if (lab.state === 'fim') return; // encerrado enquanto lia
    if (lab.clock === null) lab.clock = head ? head.ts_ms : Date.now();
    const target = lab.clock + currentSpeed(lab) * TICK_MS;
    const wall = Date.now();
    const shown = [];
    const signals = reservoir(SHOW_SIGNAL);
    const normal = reservoir(SHOW_NORMAL);
    let fed = 0;
    let lastTs = lab.clock;
    let braked = false;
    let cut = false;
    const auto = lab.speedMode === 'auto' && !lab.skip;
    let high = lab.engine.highAlerts();
    for (;;) {
      const ev = await peek(lab);
      if (lab.state === 'fim') return;
      if (!ev || ev.ts_ms > target || fed >= MAX_FEED_PER_TICK) break;
      lab.bi += 1;
      // na tela, a linha sem o carimbo de data (a hora ja tem coluna propria)
      const raw = ev.message ?? ev.line;
      lab.engine.feed(ev);
      // o resumo do periodo comeca na primeira linha do log (o relogio da simulacao)
      (lab.digest ??= createDigest({ now: () => lab.clock ?? ev.ts_ms })).feed(ev);
      fed += 1;
      lastTs = ev.ts_ms;
      const kind = kindOf(ev);
      if (kind !== 'normal') lab.arrivals.set(`${ev.raw_ref.file}:${ev.raw_ref.line_no}`, wall);
      if (kind === 'ataque') {
        if (shown.length < SHOW_ATTACK) shown.push(lineView(ev, raw, kind));
      } else if (!lab.skip) (kind === 'sinal' ? signals : normal).offer([ev, raw, kind]);
      // a Guarda levantou alerta alto, ou a linha e uma acao de ataque NOVA: o
      // relogio freia NESTA linha (o resto do passo vem em camera lenta). A mesma
      // acao repetida (o cron do invasor a cada 5 min) passa na tela, sem frear
      if (auto) {
        const nowHigh = lab.engine.highAlerts();
        let fresh = false;
        if (kind === 'ataque') {
          const sig = `${ev.event_type}|${ev.cmd ?? String(ev.http?.path ?? '').split('?')[0]}`;
          fresh = !lab.seenAttack.has(sig);
          if (fresh && lab.seenAttack.size < 5_000) lab.seenAttack.add(sig);
        }
        const hot = nowHigh > high || fresh;
        if (hot) {
          const wasFast = !(lab.clock < lab.slowUntil) && !(ev.ts_ms < lab.slowUntil);
          lab.slowUntil = Math.max(lab.slowUntil, ev.ts_ms + (nowHigh > high ? SLOW_HOLD_MS : ATTACK_HOLD_MS));
          high = nowHigh;
          if (wasFast) {
            braked = true;
            break;
          }
        }
      } else {
        // velocidade fixa ou "pular para o fim": o relogio nao freia, mas o passo
        // termina no alerta alto novo e a foto sai ali. Sem isso, horas de log
        // cabiam num passo so e varias mudancas da historia viravam um aviso
        const nowHigh = lab.engine.highAlerts();
        if (nowHigh > high) {
          high = nowHigh;
          cut = true;
          break;
        }
      }
    }
    for (const [ev, raw, kind] of [...signals.items, ...normal.items]) shown.push(lineView(ev, raw, kind));
    shown.sort((x, y) => x.t.localeCompare(y.t) || x.n - y.n);
    lab.lines += fed;
    // relogio: segue o alvo, mas nunca passa da ultima linha lida quando o
    // tick foi cortado pelo limite (pular para o fim)
    lab.clock = braked || cut || fed >= MAX_FEED_PER_TICK ? lastTs : Number.isFinite(target) ? target : lastTs;
    const done = lab.exhausted && lab.bi >= lab.buf.length;
    if (lab.arrivals.size > 50_000) lab.arrivals.clear(); // memoria limitada
    if (shown.length) {
      lab.recent.push(...shown);
      if (lab.recent.length > RECENT) lab.recent.splice(0, lab.recent.length - RECENT);
    }
    const st = lab.engine.stats();
    if (done) return finish(lab, 'concluido', shown);
    if (st.alerts !== lab.lastAlerts || Date.now() - lab.lastSnapWall > 1_000) snapshot(lab);
    emit(lab, 'tick', { lab: describeLab(lab), linhas: shown, contadores: counters(lab) });
  } finally {
    lab.busy = false;
  }
}

function counters(lab) {
  // terminado, o motor ja saiu da memoria: valem os contadores congelados no fim
  if (!lab.engine) return lab.finalCounters ?? { linhas: lab.lines, eventos_seguranca: 0, alertas: 0, casos: 0, atores: 0, ruido: 0 };
  const st = lab.engine.stats();
  const f = lab.a.context?.funnel;
  return {
    linhas: lab.lines,
    eventos_seguranca: st.security_events,
    alertas: st.alerts,
    casos: f?.cases ?? 0,
    atores: f?.actors_total ?? 0,
    ruido: f ? (f.actors_by_role?.ruido ?? 0) + (f.actors_by_role?.atacante ?? 0) : 0,
  };
}

async function finish(lab, reason, shown = []) {
  if (lab.state === 'fim') return;
  clearInterval(lab.timer);
  lab.state = 'fim';
  lab.reason = reason;
  lab.endedAt = Date.now();
  // abandonado no meio: fecha os arquivos que ficaram abertos
  if (!lab.exhausted) {
    for (const o of lab.opened) await o.batches.return?.().catch(() => {});
    await lab.it.return?.().catch(() => {});
  }
  try {
    // encerrado por quem saiu da tela: a analise vai embora, a foto final seria trabalho jogado fora
    if (reason !== 'encerrado') snapshot(lab, true);
    lab.a.status = 'ready';
    lab.a.updated_at = new Date().toISOString();
    lab.a.progress = { ...lab.a.progress, stage: 'pronto', lines: lab.lines, elapsed_ms: Date.now() - lab.started };
  } catch (err) {
    lab.a.status = 'error';
    lab.a.error = err.message;
  }
  if (reason === 'concluido' && lab.a.status === 'ready') {
    recordLab({ lines: lab.lines });
    // o resumo que o modo vigia manda toda segunda, aqui sobre o periodo simulado
    try {
      const ctx = lab.a.context;
      const host = ctx.cases?.[0]?.entities.hosts[0] ?? ctx.environment?.hosts?.[0]?.host ?? null;
      const to = Date.parse(ctx.window?.to ?? '') || lab.clock || Date.now();
      if (lab.digest) {
        const msg = lab.digest.build({ host, label: 'do período', to, tz: 'UTC', footer: 'No modo vigia, este resumo chega toda segunda às 9h, com o quanto o Sentinela gastou da máquina.' });
        msg.id = `av_resumo_${lab.id}`;
        msg.latency_ms = null;
        lab.notifier.dispatch(msg);
        lab.notices.push(msg);
        emit(lab, 'aviso', { aviso: msg });
      }
    } catch (err) {
      console.error(`laboratorio ${lab.id}: resumo: ${err.message}`);
    }
  }
  emit(lab, 'fim', { lab: describeLab(lab), linhas: shown, contadores: counters(lab), motivo: reason });
  for (const res of lab.subs) if (writable(res)) res.end();
  lab.subs.clear();
  // o laboratorio sai da memoria; a analise fica (relatorio, evidencias) ate expirar
  // o motor e os leitores saem da memoria ja (~130 MB); a analise final fica leve
  lab.finalCounters = counters(lab);
  lab.engine = null;
  lab.it = null;
  lab.buf = [];
  lab.opened = [];
  lab.arrivals.clear();
  lab.seenAlerts.clear();
  lab.seenAttack.clear();
  lab.noteByAlert.clear();
  lab.digest = null;
  setTimeout(() => labs.delete(lab.id), 10 * 60_000).unref();
}

export async function startLab(scenarioId = 'invasao-pelo-site', { owner = null } = {}) {
  // a vaga e reservada ANTES de qualquer espera: dez cliques ao mesmo tempo nao
  // passam todos pela conta de "ainda cabe"
  if (labCount() + starting >= MAX_LABS) throw Object.assign(new Error('O laboratório está cheio agora. Tente de novo em um minuto.'), { status: 503 });
  if (owner) {
    const mine = [...labs.values()].filter((l) => l.owner === owner && l.state !== 'fim').length + (startingBy.get(owner) ?? 0);
    if (mine >= MAX_LABS_PER_CLIENT) throw Object.assign(new Error('Você já tem dois laboratórios rodando. Feche uma aba (ou espere um terminar) e tente de novo.'), { status: 429 });
  }
  const { scenario, paths } = scenarioPaths(scenarioId);
  starting += 1;
  if (owner) startingBy.set(owner, (startingBy.get(owner) ?? 0) + 1);
  let a = null;
  const opened = [];
  try {
    a = an.create({ name: `Ao vivo: ${scenario.title}`, origin: 'laboratorio', owner });
    for (const p of paths) await an.addServerFile(a, p);
    a.parse_files = a.files; // cenarios nao tem .zip
    a.status = 'live';
    a.progress = { ...a.progress, stage: 'ao vivo', started_at: Date.now() };
    for (const f of a.files) opened.push(await openSource(f.path));
    return launch(a, { scenarioId, scenario, opened, owner });
  } catch (err) {
    for (const o of opened) await o.batches.return?.().catch(() => {});
    if (a) await an.remove(a.id);
    throw err;
  } finally {
    starting -= 1;
    if (owner) {
      const n = (startingBy.get(owner) ?? 1) - 1;
      if (n > 0) startingBy.set(owner, n);
      else startingBy.delete(owner);
    }
  }
}

function launch(a, { scenarioId, scenario, opened, owner }) {
  const stream = opened.length === 1 ? opened[0].batches : an.mergeBatches(opened.map((o) => o.batches), 1024);
  const engine = createEngine(an.guardRules());
  const lab = {
    id: a.id,
    a,
    owner,
    endedAt: null,
    scenarioId,
    scenario,
    opened,
    it: stream[Symbol.asyncIterator](),
    buf: [],
    bi: 0,
    exhausted: false,
    engine,
    clock: null,
    speedMode: 'auto',
    speedFixed: SPEEDS.rapido,
    slowUntil: -Infinity,
    skip: false,
    state: 'tocando',
    subs: new Set(),
    timer: null,
    busy: false,
    lines: 0,
    lastAlerts: 0,
    lastSnapWall: 0,
    view: null,
    viewSig: null,
    lastViewWall: 0,
    notifier: null,
    digest: null,
    notices: [],
    recent: [],
    arrivals: new Map(),
    seenAttack: new Set(),
    seenAlerts: new Set(),
    ruleNoted: new Set(),
    notes: [],
    noteByAlert: new Map(),
    firstNoticeLatency: null,
    started: Date.now(),
    idleSince: null,
    reason: null,
    sources: () => opened.map((o) => ({ file: o.stats.file, format: o.format, lines: o.stats.lines, records: o.stats.records, orphans: o.stats.orphans, synthetic_timestamps: 0 })),
  };
  lab.notifier = createNotifier({
    minSeverity: 'alta',
    onSent: (m) => {
      lab.digest?.noteNotice(m);
      if (m.kind !== 'resumo') recordNotice();
    },
  });
  labs.set(lab.id, lab);
  lab.timer = setInterval(() => {
    tick(lab).catch((err) => {
      lab.a.error = err.message;
      finish(lab, 'erro');
    });
  }, TICK_MS);
  return lab;
}

export function getLab(id) {
  const lab = labs.get(id);
  if (!lab) throw Object.assign(new Error('Laboratório não encontrado (pode ter terminado há mais de 10 minutos)'), { status: 404 });
  return lab;
}

export const canSubscribe = (lab) => lab.state === 'fim' || lab.subs.size < MAX_SUBS;

/** Quem conecta (ou reconecta) recebe a foto inteira e depois os incrementos. */
export function subscribe(lab, res) {
  res.on('error', () => {});
  const send = (obj) => writable(res) && res.write(`data: ${JSON.stringify(obj)}\n\n`);
  send({ type: 'estado', lab: describeLab(lab), linhas: lab.recent, view: lab.view, avisos: lab.notices, notas: lab.notes, contadores: counters(lab) });
  if (lab.state === 'fim') {
    // chegou depois do fim (recarregou a pagina): a tela fecha como fechou para os outros
    send({ type: 'fim', lab: describeLab(lab), linhas: [], contadores: counters(lab), motivo: lab.reason });
    return res.end();
  }
  lab.subs.add(res);
  lab.idleSince = null;
  res.on('close', () => lab.subs.delete(res));
}

export async function control(lab, { acao, valor } = {}, { client = null } = {}) {
  // quem fecha a tela (ou troca de cenario) libera a maquina na hora, sem esperar o
  // faxineiro. Terminado, fica: o relatorio daquele laboratorio continua abrindo
  if (acao === 'encerrar') {
    if (lab.owner && client && lab.owner !== client) throw Object.assign(new Error('Só quem abriu o laboratório pode encerrá-lo.'), { status: 403 });
    if (lab.state !== 'fim') {
      await finish(lab, 'encerrado');
      labs.delete(lab.id);
      await an.remove(lab.id);
    }
    return describeLab(lab);
  }
  if (lab.state === 'fim') return describeLab(lab);
  if (acao === 'pausar' && lab.state === 'tocando') lab.state = 'pausado';
  else if (acao === 'tocar' && lab.state === 'pausado') lab.state = 'tocando';
  else if (acao === 'velocidade') {
    if (valor === 'auto') lab.speedMode = 'auto';
    else if (FIXED.has(Number(valor))) {
      lab.speedMode = 'fixa';
      lab.speedFixed = Number(valor);
    } else throw Object.assign(new Error('velocidade inválida'), { status: 400 });
  } else if (acao === 'fim') {
    lab.skip = true;
    lab.state = 'tocando';
  } else if (!['pausar', 'tocar'].includes(acao)) throw Object.assign(new Error('ação inválida'), { status: 400 });
  const d = describeLab(lab);
  emit(lab, 'controle', { lab: d });
  return d;
}

/**
 * O celular DE QUEM ASSISTE: um topico aleatorio do ntfy (app gratuito, abre ate
 * no navegador) passa a receber os avisos deste laboratorio, de verdade. Dados
 * 100% sinteticos; o topico e nosso (nunca uma URL do visitante: sem SSRF).
 */
export function attachPhone(lab) {
  if (process.env.SENTINELA_LAB_NTFY === '0') throw Object.assign(new Error('Envio para o celular desligado neste servidor.'), { status: 404 });
  if (lab.phone) return lab.phone;
  const base = (process.env.SENTINELA_LAB_NTFY_BASE || 'https://ntfy.sh').replace(/\/$/, '');
  const topic = `sentinela-${randomBytes(6).toString('hex')}`;
  const ch = ntfy(`${base}/${topic}`);
  lab.phone = { topic, url: `${base}/${topic}`, errors: 0 };
  const send = (msg) => ch.send(msg).catch(() => (lab.phone.errors += 1));
  lab.notifier.addChannel({ name: 'ntfy-visitante', send });
  send({ title: '✅ Sentinela: laboratório ao vivo', body: 'Conectado. Os próximos avisos da simulação chegam aqui, como chegariam no celular do dono do servidor.', actions: [], evidence: [], stages: [], severity: 'media' });
  // ja terminou (ou ja avisou): manda o ultimo aviso de exemplo
  if (lab.notices.length) send(lab.notices.at(-1));
  return lab.phone;
}

export const labCount = () => [...labs.values()].filter((l) => l.state !== 'fim').length;
