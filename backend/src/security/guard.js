/**
 * GUARDA — regras de deteccao que abrem o caso sozinhas.
 *
 * Sem a Guarda, o Sentinela so reage ao log que alguem resolveu olhar. Com ela,
 * cada evento normalizado passa por regras declarativas em YAML (no estilo
 * Sigma, com os tipos de correlacao do Sigma 2: event_count, value_count,
 * value_sum e temporal_ordered) e o que casar vira ALERTA com as linhas que o dispararam.
 * Alertas que compartilham um IP, uma sessao de login ou uma conta sao a MESMA
 * historia: viram um CASO, com as fases do ataque em ordem.
 *
 * Tudo deterministico e auditavel: a regra esta em texto, o alerta diz quantas
 * linhas e quais. A IA, quando existe, narra o caso — nao o inventa.
 *
 * Formato de uma regra (ver backend/rules/):
 *
 *   id, title, description, level (informational|low|medium|high|critical),
 *   category (ataque|operacional), stage, tags (attack.tNNNN → tecnica ATT&CK)
 *   detection:   selecoes nomeadas  { campo|modificador: valor | [valores] }
 *                condition: "a and not b" (regra de evento unico)
 *   correlation: type, rules, group-by, timespan, condition/min-count, field,
 *                aliases (mesmo ator com campos diferentes em cada etapa)
 *                temporal_ordered: max-count (teto da etapa A), min-span (as
 *                falhas espalhadas por pelo menos esse tempo), acesso-inedito
 *                (a etapa B so vale se o grupo nao teve outra etapa B nesse
 *                tempo antes: login que ja respondia 2xx a esse IP nao prova nada)
 *                value_sum: soma do campo `field` no grupo dentro do timespan
 *                distributed_then_access: min-distinct, min-distinct-user,
 *                min-fails-one-ip e acesso (errou: quem entrou tambem errou;
 *                novo: quem entrou nao tinha errado nenhuma)
 *   summary:     frase do alerta com {placeholders}
 *   prova_acesso: sempre | com_outro (o login do alerta prova a invasao) |
 *                suspeita (o IP do login vira "suspeito", sem confirmar nada)
 *   teto_sessao_por_chave: nivel maximo quando tudo aconteceu numa sessao por
 *                chave, de um IP sem nenhum sinal de ataque (rotina de admin);
 *                nao vale se a sessao fez o que admin nao faz (ver hostileOf no motor)
 *   titulo_rotina: titulo do alerta quando o teto_sessao_por_chave vale
 *   teto_dono_do_painel: nivel maximo quando todo IP do alerta entrou no painel
 *                do site sem errar senha e nao fez nada hostil (plugin do dono)
 *   teto_dono_da_conta: nivel maximo quando quem entrou ja tinha entrado nessa
 *                conta antes, do mesmo IP, e quase nao errou (o dono no meio do ataque)
 *   nivel_robo_no_root: nivel quando as falhas antes do login foram todas no
 *                root, em ritmo de maquina, e o login aceito foi como root
 *   teto_sem_ataque_sistematico: nivel maximo quando nenhum IP do alerta atacou
 *                de forma sistematica (o recado para a IA sozinho e tentativa)
 *   exige_acesso_provado: a regra so olha eventos de IP cujo acesso outra regra
 *                (prova_acesso: sempre) ja provou, e depois desse acesso
 *   falsepositives, response
 *
 * Nivel critical e PROVA: so regra que confirma o incidente sozinha (acesso do
 * invasor comprovado, conta com UID 0, shell reverso). O que precisa de outro
 * sinal para virar incidente fica em high.
 *
 * Modificadores: contains, startswith, endswith, re, exists, private, gte, gt,
 * lte, lt. Lista de valores = OU. Varios campos na selecao = E.
 */

import { readFileSync, readdirSync } from 'node:fs';
import { join, basename } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse as parseYaml } from 'yaml';
import { STAGES, isPrivateIp, webLoginOk } from './normalize.js';

export const RULES_DIR = process.env.SENTINELA_RULES ?? fileURLToPath(new URL('../../rules/', import.meta.url));

const LEVELS = { informational: 'info', low: 'baixa', medium: 'media', high: 'alta', critical: 'critica' };
export const SEVERITY_RANK = { info: 0, baixa: 1, media: 2, alta: 3, critica: 4 };
const CORRELATIONS = new Set(['event_count', 'value_count', 'value_sum', 'temporal_ordered', 'distributed_then_access']);
// rsyslog junta falhas identicas: "message repeated 5 times: [ Failed password ... ]"
// sao cinco tentativas, nao uma
const weight = (e) => (e.repeat > 1 ? e.repeat : 1);
const MAX_KEYS_PER_RULE = 50_000;
const MAX_ALERTS = 2_000;
const EVIDENCE_HEAD = 4;
const EVIDENCE_TAIL = 2;
// alem do comeco e do fim: cada evento que traz um tipo de acao NOVO para o
// alerta (o download no meio de dez comandos de web shell, por exemplo)
const EVIDENCE_MARKS = 6;
const markOf = (ev) => ev.cmd_type ?? ev.event_type;

export function parseDuration(v, where = 'timespan') {
  const m = /^(\d+)\s*(s|m|h|d)$/.exec(String(v ?? '').trim());
  if (!m) throw new Error(`${where} invalido: "${v}" (use 30s, 10m, 2h ou 7d)`);
  return Number(m[1]) * { s: 1_000, m: 60_000, h: 3_600_000, d: 86_400_000 }[m[2]];
}

const fmtSpan = (ms) => (ms < 60_000 ? `${Math.max(1, Math.round(ms / 1000))} s` : ms < 3_600_000 ? `${Math.round(ms / 60_000)} min` : ms < 86_400_000 ? `${(ms / 3_600_000).toFixed(1).replace('.0', '')} h` : `${(ms / 86_400_000).toFixed(1).replace('.0', '')} dias`);

function fieldOf(ev, path) {
  if (!path.includes('.')) return ev[path];
  let cur = ev;
  for (const k of path.split('.')) {
    if (cur === null || cur === undefined) return undefined;
    cur = cur[k];
  }
  return cur;
}

// ─────────────────────────────── selecoes ─────────────────────────────────────

const lower = (v) => (typeof v === 'string' ? v.toLowerCase() : v);

function valueTest(modifier, expected, where) {
  const list = Array.isArray(expected) ? expected : [expected];
  switch (modifier) {
    case null:
    case 'eq': {
      const set = new Set(list.map(lower));
      return (actual) => (Array.isArray(actual) ? actual.some((a) => set.has(lower(a))) : set.has(lower(actual)));
    }
    case 'contains':
      return (actual) => typeof actual === 'string' && list.some((x) => actual.toLowerCase().includes(String(x).toLowerCase()));
    case 'startswith':
      return (actual) => typeof actual === 'string' && list.some((x) => actual.toLowerCase().startsWith(String(x).toLowerCase()));
    case 'endswith':
      return (actual) => typeof actual === 'string' && list.some((x) => actual.toLowerCase().endsWith(String(x).toLowerCase()));
    case 're': {
      const res = list.map((x) => {
        try {
          return new RegExp(String(x), 'i');
        } catch (err) {
          throw new Error(`${where}: regex invalida (${err.message})`);
        }
      });
      return (actual) => typeof actual === 'string' && res.some((re) => re.test(actual));
    }
    case 'exists':
      return (actual) => (actual !== undefined && actual !== null && actual !== false && !(Array.isArray(actual) && !actual.length)) === Boolean(list[0]);
    case 'private':
      return (actual) => typeof actual === 'string' && isPrivateIp(actual) === Boolean(list[0]);
    case 'gte':
      return (actual) => Number(actual) >= Number(list[0]);
    case 'gt':
      return (actual) => Number(actual) > Number(list[0]);
    case 'lte':
      return (actual) => Number(actual) <= Number(list[0]);
    case 'lt':
      return (actual) => Number(actual) < Number(list[0]);
    default:
      throw new Error(`${where}: modificador desconhecido "${modifier}"`);
  }
}

function compileSelection(spec, where) {
  const alternatives = Array.isArray(spec) ? spec : [spec];
  const compiled = alternatives.map((alt, i) => {
    if (!alt || typeof alt !== 'object') throw new Error(`${where}: selecao precisa ser um mapa campo → valor`);
    const tests = Object.entries(alt).map(([key, expected]) => {
      const [field, modifier = null] = key.split('|');
      return { field, test: valueTest(modifier, expected, `${where}.${key}`), eventTypes: field === 'event_type' && (modifier === null || modifier === 'eq') ? (Array.isArray(expected) ? expected : [expected]) : null };
    });
    return { tests, eventTypes: tests.find((t) => t.eventTypes)?.eventTypes ?? null, where: `${where}[${i}]` };
  });
  const match = (ev) => compiled.some((c) => c.tests.every((t) => t.test(fieldOf(ev, t.field))));
  // para despacho rapido: a selecao so pode casar com estes tipos de evento
  const eventTypes = compiled.every((c) => c.eventTypes) ? new Set(compiled.flatMap((c) => c.eventTypes)) : null;
  return { match, eventTypes };
}

/** "a and not (b or c)" → funcao sobre o mapa nome → booleano. */
function compileCondition(expr, names, where) {
  const tokens = String(expr).match(/\(|\)|[A-Za-z_][\w-]*/g) ?? [];
  let i = 0;
  const peek = () => tokens[i];
  const next = () => tokens[i++];
  const parseOr = () => {
    let left = parseAnd();
    while (peek() === 'or') {
      next();
      const right = parseAnd();
      const l = left;
      left = (s) => l(s) || right(s);
    }
    return left;
  };
  const parseAnd = () => {
    let left = parseNot();
    while (peek() === 'and') {
      next();
      const right = parseNot();
      const l = left;
      left = (s) => l(s) && right(s);
    }
    return left;
  };
  const parseNot = () => {
    if (peek() === 'not') {
      next();
      const inner = parseNot();
      return (s) => !inner(s);
    }
    return parseAtom();
  };
  const parseAtom = () => {
    const t = next();
    if (t === '(') {
      const inner = parseOr();
      if (next() !== ')') throw new Error(`${where}: parentese sem fechar em "${expr}"`);
      return inner;
    }
    if (!names.has(t)) throw new Error(`${where}: condicao cita "${t}", que nao e uma selecao`);
    return (s) => s(t);
  };
  const fn = parseOr();
  if (i !== tokens.length) throw new Error(`${where}: condicao invalida "${expr}"`);
  return fn;
}

// ─────────────────────────────── regras ───────────────────────────────────────

const mitreFromTags = (tags = []) =>
  tags
    .map((t) => String(t))
    .map((t) => (/^attack\.t\d{4}(\.\d{3})?$/i.test(t) ? t.slice(7).toUpperCase() : /^atlas\.aml\.t\d{4}$/i.test(t) ? t.slice(6).toUpperCase() : null))
    .filter(Boolean);

function capOf(doc, where, key = 'teto_sessao_por_chave') {
  const v = doc[key];
  if (v === undefined || v === null) return null;
  if (!LEVELS[v]) throw new Error(`${where}: ${key} "${v}" invalido (use ${Object.keys(LEVELS).join(', ')})`);
  return LEVELS[v];
}

// Sinal de ROBO numa rajada de senhas erradas antes do login. Sem nenhum deles e
// o dono errando a propria senha: uma conta so, ritmo de gente, poucas falhas.
// Ritmo: depois de cada senha errada o PAM segura ~2 s e a pessoa digita de
// novo; gente leva 5 s ou mais por tentativa (um admin real: uma a cada 8 s)
export const ROBOT = { users: 2, medianGapMs: 5_000, fails: 20 };

// O dono da conta no meio de um ataque: ja entrou nela antes, do mesmo IP, e
// errou no maximo isto no lote inteiro
export const KNOWN_OWNER = { maxFails: 2 };

const medianOf = (list) => {
  if (!list.length) return null;
  const s = [...list].sort((x, y) => x - y);
  return s[Math.floor(s.length / 2)];
};

// Escritorio atras de um IP so (NAT): cada pessoa erra a PROPRIA senha poucas
// vezes, em ritmo de gente, e entra logo depois com ela. Varias contas no mesmo
// IP, mas toda conta que errou tambem entrou: nao e robo varrendo contas
export const OFFICE = { maxFailsPerUser: 5, maxUsers: 10, withinMs: 30 * 60_000 };

/** Toda conta da rajada errou pouco, sem pressa, e entrou depois da propria ultima falha? */
export function officeLike(perUser, succeeded) {
  if (!perUser || perUser.length < 2 || perUser.length > OFFICE.maxUsers) return false;
  return perUser.every((u) => u.user && !u.invalid && u.fails <= OFFICE.maxFailsPerUser && (u.median_gap_ms === null || u.median_gap_ms >= ROBOT.medianGapMs) && succeeded(u.user, u.last_ms));
}

/** Falhas, ultima falha e ritmo de cada conta (null com contas demais: robo). */
export function perUserFails(list) {
  const by = new Map();
  for (const e of list) {
    if (!by.has(e.user)) {
      if (by.size >= OFFICE.maxUsers) return null;
      by.set(e.user, { user: e.user ?? null, fails: 0, last_ms: -Infinity, invalid: false, ts: [] });
    }
    const u = by.get(e.user);
    u.fails += e.w;
    if (e.ts > u.last_ms) u.last_ms = e.ts;
    if (e.invalid) u.invalid = true;
    u.ts.push(e.ts);
  }
  return [...by.values()].map(({ ts, ...u }) => ({ ...u, median_gap_ms: medianOf(ts.slice(1).map((t, i) => t - ts[i])) }));
}

/** Contas, ritmo e tamanho da rajada (etapa A de um temporal_ordered). */
function burstStats(q, total) {
  const users = new Set();
  const gaps = [];
  for (let i = 0; i < q.length; i++) {
    if (q[i].user) users.add(q[i].user);
    const d = i ? q[i].ts_ms - q[i - 1].ts_ms : NaN;
    if (Number.isFinite(d)) gaps.push(d);
  }
  gaps.sort((x, y) => x - y);
  const median = gaps.length ? gaps[Math.floor(gaps.length / 2)] : null;
  const robot = users.size >= ROBOT.users || (median !== null && median < ROBOT.medianGapMs) || total >= ROBOT.fails;
  // por conta: no fim do lote, decide se e um escritorio atras do mesmo IP
  const per_user = robot && users.size >= 2 ? perUserFails(q.map((e) => ({ user: e.user, ts: e.ts_ms, w: weight(e), invalid: Boolean(e.invalid_user) }))) : null;
  return { users: users.size, user: users.size === 1 ? [...users][0] : null, median_gap_ms: median, fails: total, robot, per_user };
}

export function compileRule(doc, source = 'regra') {
  const where = `${source}`;
  if (!doc || typeof doc !== 'object') throw new Error(`${where}: arquivo vazio ou invalido`);
  for (const k of ['id', 'title', 'level', 'detection']) if (!doc[k]) throw new Error(`${where}: campo obrigatorio "${k}" ausente`);
  if (!LEVELS[doc.level]) throw new Error(`${where}: level "${doc.level}" invalido (use ${Object.keys(LEVELS).join(', ')})`);
  if (doc.stage && !STAGES.includes(doc.stage)) throw new Error(`${where}: stage "${doc.stage}" invalido (use ${STAGES.join(', ')})`);

  const selections = {};
  for (const [name, spec] of Object.entries(doc.detection)) {
    if (name === 'condition') continue;
    selections[name] = compileSelection(spec, `${where}.detection.${name}`);
  }
  const names = new Set(Object.keys(selections));
  if (!names.size) throw new Error(`${where}: detection sem nenhuma selecao`);

  let correlation = null;
  let condition = null;
  if (doc.correlation) {
    const c = doc.correlation;
    if (!CORRELATIONS.has(c.type)) throw new Error(`${where}: correlation.type "${c.type}" invalido (use ${[...CORRELATIONS].join(', ')})`);
    const rules = c.rules ?? [...names];
    for (const r of rules) if (!names.has(r)) throw new Error(`${where}: correlation.rules cita "${r}", que nao e uma selecao`);
    if ((c.type === 'temporal_ordered' || c.type === 'distributed_then_access') && rules.length !== 2) throw new Error(`${where}: ${c.type} precisa de exatamente 2 etapas`);
    const groupBy = c['group-by'] ?? ['src_ip'];
    const threshold = c.condition ?? {};
    correlation = {
      type: c.type,
      rules,
      groupBy: Array.isArray(groupBy) ? groupBy : [groupBy],
      aliases: c.aliases ?? {},
      window: parseDuration(c.timespan ?? '10m', `${where}.correlation.timespan`),
      gte: Number(threshold.gte ?? (threshold.gt !== undefined ? Number(threshold.gt) + 1 : 1)),
      field: c.field ?? null,
      minCount: c['min-count'] ?? {},
      maxCount: c['max-count'] ?? {},
      minSpan: c['min-span'] ? parseDuration(c['min-span'], `${where}.correlation.min-span`) : 0,
      // distributed_then_access: IPs diferentes errando no grupo, e quantos deles
      // miraram a conta que entrou
      minDistinct: Number(c['min-distinct'] ?? 8),
      minDistinctUser: Number(c['min-distinct-user'] ?? 3),
      // um IP so que martelou a conta (forca bruta concentrada, nao spray)
      minFailsOneIp: Number(c['min-fails-one-ip'] ?? 0),
      access: c.acesso ?? 'errou',
      freshAccess: c['acesso-inedito'] ? parseDuration(c['acesso-inedito'], `${where}.correlation.acesso-inedito`) : 0,
    };
    if ((c.type === 'value_count' || c.type === 'value_sum') && !correlation.field) throw new Error(`${where}: ${c.type} precisa de correlation.field`);
    if (!['errou', 'novo'].includes(correlation.access)) throw new Error(`${where}: correlation.acesso "${c.acesso}" invalido (use errou ou novo)`);
  } else {
    const expr = doc.detection.condition ?? (names.size === 1 ? [...names][0] : null);
    if (!expr) throw new Error(`${where}: com mais de uma selecao, detection.condition e obrigatoria`);
    condition = compileCondition(expr, names, `${where}.detection.condition`);
  }

  // despacho: se toda selecao relevante restringe event_type, a regra so roda nesses tipos
  const relevant = correlation ? correlation.rules : [...names];
  const typeSets = relevant.map((n) => selections[n].eventTypes);
  const eventTypes = typeSets.every(Boolean) && !(condition && String(doc.detection.condition ?? '').includes('not')) ? new Set(typeSets.flatMap((s) => [...s])) : null;

  return {
    id: String(doc.id),
    title: String(doc.title),
    description: String(doc.description ?? '').trim(),
    severity: LEVELS[doc.level],
    level: doc.level,
    category: doc.category === 'operacional' ? 'operacional' : 'ataque',
    stage: doc.stage ?? null,
    tags: doc.tags ?? [],
    mitre: mitreFromTags(doc.tags),
    summary: doc.summary ? String(doc.summary) : null,
    caseTitle: doc.case_title ? String(doc.case_title) : null,
    accessProof: ['sempre', 'com_outro', 'suspeita'].includes(doc.prova_acesso) ? doc.prova_acesso : null,
    cap: capOf(doc, where),
    routineTitle: doc.titulo_rotina ? String(doc.titulo_rotina) : null,
    // forca bruta sem sinal de robo e sem pos-invasao: cai para este nivel
    humanCap: capOf(doc, where, 'teto_sem_sinal_de_robo'),
    // robo no root (todas as falhas no root, ritmo de maquina): sobe para este nivel
    robotRootLevel: capOf(doc, where, 'nivel_robo_no_root'),
    // quem entrou ja entrava nessa conta, do mesmo IP, e quase nao errou: cai para este nivel
    accountOwnerCap: capOf(doc, where, 'teto_dono_da_conta'),
    // nenhum IP do alerta atacou de forma sistematica: cai para este nivel
    loneCap: capOf(doc, where, 'teto_sem_ataque_sistematico'),
    // IP que tambem navegou no site como gente: cai para este nivel
    browseCap: capOf(doc, where, 'teto_se_navegou'),
    // o dono do painel (entrou sem errar senha, navegou no admin, nada hostil): cai para este nivel
    ownerCap: capOf(doc, where, 'teto_dono_do_painel'),
    // so IP com acesso ja provado por outra regra (o que ele fez depois de entrar)
    needsAccess: doc.exige_acesso_provado === true,
    falsepositives: doc.falsepositives ?? [],
    response: doc.response ?? [],
    window: correlation?.window ?? parseDuration(doc.dedup ?? '30m', `${where}.dedup`),
    groupBy: correlation?.groupBy ?? (doc['group-by'] ? [].concat(doc['group-by']) : ['src_ip', 'host']),
    selections,
    condition,
    correlation,
    eventTypes,
    source,
  };
}

export function loadRules(dir = RULES_DIR) {
  const files = readdirSync(dir).filter((f) => /\.ya?ml$/i.test(f)).sort();
  const rules = [];
  const ids = new Set();
  for (const f of files) {
    const text = readFileSync(join(dir, f), 'utf8');
    const rule = compileRule(parseYaml(text), basename(f));
    if (ids.has(rule.id)) throw new Error(`${f}: id "${rule.id}" repetido`);
    ids.add(rule.id);
    rule.yaml = text;
    rules.push(rule);
  }
  return rules;
}

export const ruleMeta = (r) => ({
  id: r.id,
  title: r.title,
  description: r.description,
  severity: r.severity,
  level: r.level,
  category: r.category,
  stage: r.stage,
  mitre: r.mitre,
  correlation: r.correlation?.type ?? 'evento',
  falsepositives: r.falsepositives,
  response: r.response,
  file: r.source,
  yaml: r.yaml ?? null,
});

// ─────────────────────────────── motor ────────────────────────────────────────

function groupKey(rule, ev, step = null) {
  const parts = [];
  const group = {};
  for (const field of rule.groupBy) {
    const actual = step ? rule.correlation?.aliases?.[field]?.[step] ?? field : field;
    const v = fieldOf(ev, actual);
    if (v === undefined || v === null || v === '') return null;
    parts.push(String(v));
    group[field] = v;
  }
  return { key: parts.join('|'), group };
}

export function createGuard(rules = loadRules()) {
  const alerts = [];
  const open = new Map(); // rule|grupo → alerta em aberto (estende em vez de duplicar)
  const state = new Map(rules.map((r) => [r.id, new Map()]));
  const dispatch = new Map();
  const generic = [];
  let dropped = 0;
  let high = 0; // alertas altos/criticos ja levantados (o ao vivo freia neles)
  let seq = 0;
  // IP → primeiro acesso provado (regra com prova_acesso: sempre): exige_acesso_provado
  const accessAt = new Map();

  for (const r of rules) {
    if (!r.eventTypes) generic.push(r);
    else for (const t of r.eventTypes) (dispatch.get(t) ?? dispatch.set(t, []).get(t)).push(r);
  }

  const stateOf = (rule, key) => {
    const m = state.get(rule.id);
    let st = m.get(key);
    if (!st) {
      if (m.size >= MAX_KEYS_PER_RULE) m.delete(m.keys().next().value);
      // w: soma dos pesos da fila (a fila guarda evidencia; a contagem e w)
      st = { q: [], w: 0, values: new Map() };
      m.set(key, st);
    }
    return st;
  };

  function raise(rule, g, ev, { count = 1, seed = [], vars = {} } = {}) {
    if (rule.accessProof === 'sempre' && ev.src_ip && accessEvent(ev) && !accessAt.has(ev.src_ip) && accessAt.size < MAX_KEYS_PER_RULE) accessAt.set(ev.src_ip, ev.ts_ms);
    const okey = `${rule.id}|${g.key}`;
    const cur = open.get(okey);
    if (cur && ev.ts_ms - cur.last_ms <= rule.window) {
      cur.count += weight(ev);
      cur.last_ms = ev.ts_ms;
      cur.last_ts = ev.ts;
      const mark = markOf(ev);
      if (!cur.seen.has(mark) && cur.marks.length < EVIDENCE_MARKS) {
        cur.seen.add(mark);
        cur.marks.push(ev);
      } else {
        cur.tail.push(ev);
        if (cur.tail.length > EVIDENCE_TAIL) cur.tail.shift();
      }
      if (ev.stage) cur.stages.add(ev.stage);
      for (const t of ev.mitre ?? []) cur.mitre.add(t);
      Object.assign(cur.vars, vars);
      return cur;
    }
    if (alerts.length >= MAX_ALERTS) {
      dropped += 1;
      return null;
    }
    const head = [...seed, ev].filter((x, i, arr) => arr.indexOf(x) === i);
    const a = {
      id: `al_${String(++seq).padStart(5, '0')}`,
      rule,
      group: g.group,
      count,
      first_ms: head[0].ts_ms,
      first_ts: head[0].ts,
      last_ms: ev.ts_ms,
      last_ts: ev.ts,
      head: head.length > EVIDENCE_HEAD + 1 ? [...head.slice(0, EVIDENCE_HEAD), head.at(-1)] : head,
      tail: [],
      marks: [],
      seen: new Set(head.map(markOf)),
      stages: new Set(head.map((e) => e.stage).filter(Boolean)),
      mitre: new Set(head.flatMap((e) => e.mitre ?? [])),
      vars: { ...vars },
    };
    alerts.push(a);
    if (SEVERITY_RANK[rule.severity] >= SEVERITY_RANK.alta) high += 1;
    open.set(okey, a);
    return a;
  }

  const within = (st, ts, window) => {
    const q = st.q;
    while (q.length && ts - q[0].ts_ms > window) st.w -= weight(q.shift());
  };
  const push = (st, ev) => {
    st.q.push(ev);
    st.w += weight(ev);
  };
  const reset = (st) => {
    st.q = [];
    st.w = 0;
  };
  // so guarda o necessario: inicio da rajada + as ultimas (o que sai da memoria sai da conta)
  const trim = (st) => {
    if (st.q.length <= 5000) return;
    for (const e of st.q.splice(EVIDENCE_HEAD, st.q.length - 5000)) st.w -= weight(e);
  };

  function evaluate(rule, ev) {
    const c = rule.correlation;
    // o que o IP fez DEPOIS de entrar: quem nao entrou (ou antes de entrar) nao conta
    if (rule.needsAccess && !(ev.src_ip && accessAt.get(ev.src_ip) <= ev.ts_ms)) return;
    if (!c) {
      const cache = {};
      const sel = (name) => (cache[name] ??= rule.selections[name].match(ev));
      if (!rule.condition(sel)) return;
      const g = groupKey(rule, ev) ?? { key: ev.event_type ?? '-', group: {} };
      raise(rule, g, ev);
      return;
    }

    if (c.type === 'event_count') {
      if (!c.rules.some((n) => rule.selections[n].match(ev))) return;
      const g = groupKey(rule, ev);
      if (!g) return;
      const okey = `${rule.id}|${g.key}`;
      const cur = open.get(okey);
      if (cur && ev.ts_ms - cur.last_ms <= c.window) return void raise(rule, g, ev);
      const st = stateOf(rule, g.key);
      push(st, ev);
      within(st, ev.ts_ms, c.window);
      trim(st);
      if (st.w >= c.gte) {
        raise(rule, g, ev, { count: st.w, seed: st.q.slice(0, -1) });
        reset(st);
      }
      return;
    }

    if (c.type === 'value_count') {
      if (!c.rules.some((n) => rule.selections[n].match(ev))) return;
      const g = groupKey(rule, ev);
      const v = fieldOf(ev, c.field);
      if (!g || v === undefined || v === null) return;
      const st = stateOf(rule, g.key);
      st.values.set(String(v), ev.ts_ms);
      for (const [val, ts] of st.values) if (ev.ts_ms - ts > c.window) st.values.delete(val);
      if (st.q.length < EVIDENCE_HEAD) push(st, ev);
      within(st, ev.ts_ms, c.window);
      if (st.values.size >= c.gte) raise(rule, g, ev, { count: st.values.size, seed: st.q, vars: { distinct: st.values.size } });
      return;
    }

    // value_sum: soma de um campo (bytes da resposta) no grupo dentro da janela.
    // Alerta aberto so cresce: a soma segue nele, nao na fila
    if (c.type === 'value_sum') {
      if (!c.rules.some((n) => rule.selections[n].match(ev))) return;
      const g = groupKey(rule, ev);
      if (!g) return;
      const v = Number(fieldOf(ev, c.field)) || 0;
      const cur = open.get(`${rule.id}|${g.key}`);
      if (cur && ev.ts_ms - cur.last_ms <= c.window) {
        raise(rule, g, ev);
        cur.vars.sum += v;
        return;
      }
      const st = stateOf(rule, g.key);
      st.q.push(ev);
      st.sum = (st.sum ?? 0) + v;
      while (st.q.length && ev.ts_ms - st.q[0].ts_ms > c.window) st.sum -= Number(fieldOf(st.q.shift(), c.field)) || 0;
      if (st.q.length > 5000) st.sum -= st.q.splice(EVIDENCE_HEAD, st.q.length - 5000).reduce((s, e) => s + (Number(fieldOf(e, c.field)) || 0), 0);
      if (st.sum >= c.gte) {
        raise(rule, g, ev, { count: st.q.length, seed: st.q.slice(0, -1), vars: { sum: st.sum } });
        st.q = [];
        st.sum = 0;
      }
      return;
    }

    // distributed_then_access: muitos IPs errando senha no mesmo grupo (servidor),
    // cada um pouco — e um deles, que tambem errou, entra numa conta que estava
    // sendo mirada por varios. Nenhum IP sozinho parece insistente; o conjunto e
    // o ataque. O admin que so errou a propria senha no meio do ruido nao casa:
    // a conta dele nao era alvo de varios IPs. Com "acesso: novo", quem entra e
    // um IP que NAO errou: a senha achada pelo robo, usada de outra maquina
    if (c.type === 'distributed_then_access') {
      const [a, b] = c.rules;
      const g = groupKey(rule, ev);
      if (!g) return;
      if (rule.selections[b].match(ev)) {
        const st = state.get(rule.id).get(g.key);
        if (!st) return;
        within(st, ev.ts_ms, c.window);
        const ips = new Set();
        const onUser = new Set();
        const mine = [];
        // falhas na conta que entrou, por IP que nao e o do acesso
        const byIp = new Map();
        let top = 0;
        let topIp = null;
        for (const e of st.q) {
          if (!e.src_ip) continue;
          ips.add(e.src_ip);
          if (e.user && e.user === ev.user) {
            onUser.add(e.src_ip);
            if (e.src_ip !== ev.src_ip) {
              const k = (byIp.get(e.src_ip) ?? 0) + weight(e);
              byIp.set(e.src_ip, k);
              if (k > top) [top, topIp] = [k, e.src_ip];
            }
          }
          if (e.src_ip === ev.src_ip) mine.push(e);
        }
        const accessOk = c.access === 'novo' ? !mine.length : mine.length > 0;
        if (ips.size >= c.minDistinct && onUser.size >= c.minDistinctUser && top >= c.minFailsOneIp && accessOk) {
          const others = st.q.filter((e) => e.src_ip !== ev.src_ip && e.user === ev.user).slice(-2);
          const last = mine.at(-1) ?? others.at(-1);
          raise(rule, g, ev, { count: st.w + 1, seed: [...others, ...mine.slice(-2)], vars: { distinct: ips.size, on_user: onUser.size, a_count: st.w, gap: last ? fmtSpan(ev.ts_ms - last.ts_ms) : '?', top, top_ip: topIp ?? '?' } });
          reset(st);
        }
        return;
      }
      if (rule.selections[a].match(ev)) {
        const st = stateOf(rule, g.key);
        push(st, ev);
        within(st, ev.ts_ms, c.window);
        trim(st);
      }
      return;
    }

    // temporal_ordered: etapa A (com contagem minima) seguida da etapa B, mesmo grupo
    const [a, b] = c.rules;
    if (rule.selections[b].match(ev)) {
      const g = groupKey(rule, ev, b);
      if (!g) return;
      let st = state.get(rule.id).get(g.key);
      if (c.freshAccess) {
        // o mesmo endpoint ja respondia 2xx a esse IP (formulario que devolve 200
        // a senha errada, escritorio atras de um IP, o app do dono): 2xx nao prova
        st ??= stateOf(rule, g.key);
        const seen = st.last_b !== undefined && ev.ts_ms - st.last_b <= c.freshAccess;
        st.last_b = ev.ts_ms;
        if (seen) return;
      }
      if (!st) return;
      within(st, ev.ts_ms, c.window);
      const need = Number(c.minCount[a] ?? 1);
      // teto: "poucas" falhas e outra historia que "muitas" (cada uma tem a sua regra)
      const most = c.maxCount[a] !== undefined ? Number(c.maxCount[a]) : Infinity;
      // espalhadas: a rajada curta e de outra regra; aqui e a forca bruta lenta
      const spread = st.q.length ? st.q.at(-1).ts_ms - st.q[0].ts_ms : 0;
      if (st.w >= need && st.w <= most && st.q.length && spread >= c.minSpan) {
        const burst = rule.humanCap || rule.robotRootLevel ? burstStats(st.q, st.w) : undefined;
        raise(rule, g, ev, { count: st.w + 1, seed: [...st.q.slice(0, EVIDENCE_HEAD - 1), st.q.at(-1)], vars: { a_count: st.w, gap: fmtSpan(ev.ts_ms - st.q.at(-1).ts_ms), spread: fmtSpan(spread), burst } });
        reset(st);
      }
      return;
    }
    if (rule.selections[a].match(ev)) {
      const g = groupKey(rule, ev, a);
      if (!g) return;
      const st = stateOf(rule, g.key);
      push(st, ev);
      within(st, ev.ts_ms, c.window);
      trim(st);
    }
  }

  return {
    rules,
    count: () => alerts.length,
    countHigh: () => high,
    feed(ev) {
      const typed = ev.event_type ? dispatch.get(ev.event_type) : null;
      if (typed) for (const r of typed) evaluate(r, ev);
      for (const r of generic) evaluate(r, ev);
    },
    /**
     * `catchAll`: tamanhos de resposta da "pagina padrao" do site (o que ele
     * devolve com 200 para qualquer caminho, como um SPA). Alerta que so se
     * sustenta num 200 desse tamanho nao prova execucao e cai para baixa.
     */
    end({ catchAll = new Set(), cleanLogins = null, quietLogins = null, busyLogins = null, browsed = null, shells = null, successOf = null, exploits = null, panelOwner = null, knownOwner = null, systematic = null } = {}) {
      const suppressed = alerts.map(finalizeAlert).map((al) => capLone(raiseRobotRoot(capSearch(raiseAbnormal(requireExecution(suppressCatchAll(al, catchAll), shells), exploits))), systematic));
      const capped = cleanLogins ? capCleanSessions(suppressed, cleanLogins, quietLogins) : suppressed;
      const finalized = requireProvenAccess(capKnownOwner(capPanelOwner(capBrowsing(capHumanBursts(capped, busyLogins, successOf), browsed), panelOwner), knownOwner).map(raiseSelfErase));
      return { alerts: finalized, cases: buildCases(finalized), by_rule: summarizeByRule(finalized), dropped, catch_all: [...catchAll], suspects: suspectIps(finalized) };
    },
  };
}

function interpolate(template, vars) {
  return template.replace(/\{([\w.]+)\}/g, (_, k) => (vars[k] !== undefined && vars[k] !== null ? String(vars[k]) : `{${k}}`));
}

const fmtBytes = (b) => (b >= 1_048_576 ? `${(b / 1_048_576).toFixed(1).replace('.', ',')} MB` : b >= 1024 ? `${Math.round(b / 1024)} KB` : `${b} bytes`);

function finalizeAlert(a) {
  const r = a.rule;
  const evidence = [...a.head, ...a.marks, ...a.tail].filter((x, i, arr) => arr.indexOf(x) === i).sort((x, y) => x.ts_ms - y.ts_ms);
  const trigger = evidence.at(-1);
  // quem RODOU o comando (sudo, web shell, cron): a linha do useradd diz so a conta criada
  const executor = [...evidence].reverse().find((e) => e.via && e.user)?.user ?? null;
  const vars = {
    count: a.count.toLocaleString('pt-BR'),
    span: fmtSpan(a.last_ms - a.first_ms),
    first: a.first_ts.slice(11, 19),
    last: a.last_ts.slice(11, 19),
    host: trigger.host ?? '?',
    user: trigger.user ?? '?',
    target_user: trigger.target_user ?? evidence.find((e) => e.target_user)?.target_user ?? '?',
    src_ip: trigger.src_ip ?? '?',
    cmd: trigger.cmd ?? '?',
    path: trigger.http?.path ?? '?',
    endpoint: trigger.http?.path?.split('?')[0] ?? '?',
    status: trigger.http?.status ?? '?',
    size: trigger.http ? fmtBytes(trigger.http.bytes ?? 0) : '?',
    by: executor ? ` (comando executado por ${executor})` : '',
    program: trigger.program ?? '?',
    // linha forjada no journald: o processo que de fato escreveu
    comm: trigger.forged?.comm ?? '?',
    uid: trigger.forged?.uid ?? '?',
    ...Object.fromEntries(Object.entries(a.group).map(([k, v]) => [k, v])),
    ...a.vars,
    // value_sum de bytes: o total que o alerta somou
    ...(a.vars.sum !== undefined ? { total: fmtBytes(a.vars.sum) } : {}),
  };
  const reason = r.summary ? interpolate(r.summary, vars) : `${vars.count} evento(s) casaram a regra entre ${vars.first} e ${vars.last}`;
  return {
    id: a.id,
    rule_id: r.id,
    title: r.title,
    severity: r.severity,
    category: r.category,
    stage: r.stage,
    // fases e tecnicas de TODOS os eventos do alerta, nao so dos guardados como evidencia
    stages: [r.stage, ...evidence.map((e) => e.stage), ...a.stages].filter(Boolean).filter((s, i, arr) => arr.indexOf(s) === i),
    mitre: [...new Set([...r.mitre, ...evidence.flatMap((e) => e.mitre ?? []), ...a.mitre])],
    count: a.count,
    group: a.group,
    entity: Object.entries(a.group).map(([k, v]) => `${k}=${v}`).join(' '),
    first_ts: a.first_ts,
    last_ts: a.last_ts,
    reason,
    evidence,
    falsepositives: r.falsepositives,
    response: r.response,
    case_title: r.caseTitle,
    access_proof: r.accessProof,
    cap: r.cap,
    routine_title: r.routineTitle,
    human_cap: r.humanCap,
    browse_cap: r.browseCap,
    owner_cap: r.ownerCap,
    account_owner_cap: r.accountOwnerCap,
    robot_root_level: r.robotRootLevel,
    lone_cap: r.loneCap,
    needs_access: r.needsAccess,
    burst: a.vars.burst ?? null,
  };
}

// ───────────────────── forca bruta sem sinal de robo ─────────────────────────
// Oito senhas erradas numa conta so, uma a cada 6-9 s, e o login certo: e o
// admin errando a propria senha, nao invasao provada. A regra so confirma com
// sinal de atacante (mais de uma conta, ritmo de maquina, 20+ falhas) ou com
// pos-invasao depois do login; sem isso cai para o teto e so levanta suspeita
const POST_STAGES = new Set(['execucao', 'descoberta', 'escalada', 'persistencia', 'evasao', 'exfiltracao']);

function capHumanBursts(alerts, busyLogins, successOf = null) {
  return alerts.map((al) => {
    if (!al.human_cap || !al.burst || SEVERITY_RANK[al.severity] <= SEVERITY_RANK[al.human_cap]) return al;
    const access = [...al.evidence].reverse().find((e) => ACCEPTED.has(e.event_type) || e.event_type?.startsWith('web.')) ?? al.evidence.at(-1);
    // varias contas no mesmo IP, cada uma errando pouco e entrando: escritorio
    const office = al.burst.robot && Boolean(successOf) && Boolean(access?.src_ip) && officeLike(al.burst.per_user, (user, after) => successOf(access.src_ip, user, after));
    if (al.burst.robot && !office) return al;
    const lid = access?.login_id ?? null;
    const at = access?.ts_ms ?? 0;
    // pos-invasao: sessao do login com comando suspeito, ou outro alerta depois
    // do login ligado a ela (comando via sudo) ou ao mesmo IP
    const post = (lid && busyLogins?.has(lid)) || alerts.some((o) => o !== al && !o.suppressed && SEVERITY_RANK[o.severity] >= SEVERITY_RANK.media && o.evidence.some((e) => e.ts_ms >= at && e.stage && POST_STAGES.has(e.stage) && !e.no_exec && ((lid && e.login_ids?.includes(lid)) || (access?.src_ip && e.src_ip === access.src_ip && e !== access))));
    if (post) return al;
    const b = al.burst;
    if (office) {
      const most = Math.max(...b.per_user.map((u) => u.fails));
      return {
        ...al,
        severity: al.human_cap,
        access_proof: 'suspeita',
        capped: 'mesmo_ip_varias_pessoas',
        reason: `${al.reason} — ${b.per_user.length} contas erraram poucas vezes cada (no máximo ${most}) e cada uma entrou logo depois com a própria senha, sem comando de pós-invasão: provavelmente pessoas atrás do mesmo IP (escritório, NAT), não robô (confirme com elas)`,
      };
    }
    const pace = b.median_gap_ms !== null ? `, uma a cada ~${fmtSpan(b.median_gap_ms)}` : '';
    const who = b.users === 1 ? 'numa conta só' : 'sem conta registrada';
    return {
      ...al,
      severity: al.human_cap,
      access_proof: 'suspeita',
      capped: 'ritmo_humano',
      reason: `${al.reason} — ${b.fails} falhas ${who}${pace}, sem comando de pós-invasão depois: ritmo de gente, provavelmente o dono errando a senha (confirme com ele)`,
    };
  });
}

// IP que tambem navegou no site (pediu paginas comuns): o POST direto no
// script do plugin e mais provavelmente o proprio site funcionando
function capBrowsing(alerts, browsed) {
  if (!browsed) return alerts;
  return alerts.map((al) => {
    if (!al.browse_cap || SEVERITY_RANK[al.severity] <= SEVERITY_RANK[al.browse_cap]) return al;
    const ips = [...new Set(al.evidence.map((e) => e.src_ip).filter(Boolean))];
    if (!ips.length || !ips.every((ip) => browsed(ip))) return al;
    return { ...al, severity: al.browse_cap, capped: 'navegou', reason: `${al.reason} — o mesmo IP também navegou no site normalmente: provável funcionamento do próprio plugin (confira o arquivo)` };
  });
}

// ─────────────────────── sessao por chave (rotina de admin) ───────────────────
// Numa sessao aberta por CHAVE, de um IP que nao fez nada hostil no lote, o que
// parece pos-exploracao costuma ser o administrador trabalhando: instalar um
// exporter em /tmp, criar a conta da colega e por no sudo, desligar o firewall
// por um minuto, esvaziar o syslog com o disco cheio. A regra diz ate onde vai
// nesse caso (teto_sessao_por_chave) e o alerta fica na fila de triagem. O que
// so invasor faz (UID 0, shell reverso) nao tem teto e "suja" a sessao inteira:
// ai nada dela e rebaixado. Chave roubada e o risco aceito: a tela ainda mostra
// a sessao como suspeita, so nao como caso aberto.
// Linha ligada a uma sessao: o comando do sudo e a linha que o useradd escreveu
const sessionLines = (al) => al.evidence.filter((e) => e.login_ids?.length);
const UID0 = new Set(['privesc.uid0_account', 'privesc.uid0_session']);

/**
 * `clean`: sessoes por chave de IP limpo (onde o comando rodou). `quiet`: sessoes
 * de IP sem sinal de ataque, por qualquer metodo — basta para o LOGIN que o
 * alerta cita (a colega entrando com a senha nova na conta que o admin criou).
 */
function capCleanSessions(alerts, clean, quiet = clean) {
  const tainted = new Set();
  for (const al of alerts) {
    if (al.cap || SEVERITY_RANK[al.severity] < SEVERITY_RANK.alta) continue;
    for (const e of sessionLines(al)) for (const id of e.login_ids) tainted.add(id);
  }
  return alerts.map((al) => {
    if (!al.cap || SEVERITY_RANK[al.severity] <= SEVERITY_RANK[al.cap]) return al;
    // todo comando do alerta veio de sudo numa sessao conhecida (cron e web shell nao)
    const cmds = al.evidence.filter((e) => e.via);
    if (!cmds.length || cmds.some((e) => e.via !== 'sudo' || !e.login_ids?.length)) return al;
    // conta com UID 0 nao e rotina em sessao nenhuma
    if (al.evidence.some((e) => UID0.has(e.event_type) || UID0.has(e.cmd_type))) return al;
    const ran = [...cmds, ...sessionLines(al)].flatMap((e) => e.login_ids);
    const logins = al.evidence.filter((e) => e.login_id).map((e) => e.login_id);
    if (!ran.every((id) => clean.has(id) && !tainted.has(id)) || !logins.every((id) => (clean.has(id) || quiet.has(id)) && !tainted.has(id))) return al;
    return {
      ...al,
      severity: al.cap,
      capped: 'sessao_por_chave',
      ...(al.routine_title ? { title: al.routine_title, case_title: al.routine_title } : {}),
      reason: `${al.reason} — numa sessão aberta por chave, de um IP sem nenhum sinal de ataque: provável rotina de administrador (confira com o dono da conta)`,
    };
  });
}

// ─────────────────── o dono da conta entrando no meio do ataque ───────────────
// Muitos IPs errando senha numa conta, e o IP que JA tinha entrado nela antes,
// no mesmo lote e sem comando suspeito, erra uma ou duas vezes e entra: e o dono
// digitando no meio do ataque, nao o robo. O ataque segue no caso; o IP dele
// fica suspeito e fora da lista de bloqueio (confirme com ele antes)
function capKnownOwner(alerts, knownOwner) {
  if (!knownOwner) return alerts;
  return alerts.map((al) => {
    if (!al.account_owner_cap || al.suppressed || SEVERITY_RANK[al.severity] <= SEVERITY_RANK[al.account_owner_cap]) return al;
    const access = [...al.evidence].reverse().find((e) => ACCEPTED.has(e.event_type));
    const known = access?.src_ip && access.user ? knownOwner(access.src_ip, access.user, access.ts_ms) : null;
    if (!known) return al;
    const n = known.fails;
    return {
      ...al,
      severity: al.account_owner_cap,
      access_proof: 'suspeita',
      capped: 'dono_da_conta',
      owner_ip: access.src_ip,
      case_title: 'Força bruta distribuída contra uma conta (o login veio do IP de sempre dela)',
      reason: `${al.reason} — ${access.src_ip} já tinha entrado como ${access.user} antes, neste mesmo log, e errou a senha só ${n} ${n === 1 ? 'vez' : 'vezes'}: provável o dono da conta digitando no meio do ataque (confirme com ele antes de bloquear)`,
    };
  });
}

// ─────────────────────── sinal que sozinho e so tentativa ─────────────────────
// O recado para a IA no User-Agent, de um IP que nao fez mais nada sistematico
// (nem senhas, nem varredura, nem ataque web): tentativa, fica na fila. Com o
// ataque ao lado, o mesmo recado e parte da historia e abre o caso
function capLone(al, systematic) {
  if (!systematic || !al.lone_cap || al.suppressed || SEVERITY_RANK[al.severity] <= SEVERITY_RANK[al.lone_cap]) return al;
  const ips = [...new Set(al.evidence.map((e) => e.src_ip).filter(Boolean))];
  if (!ips.length || ips.some((ip) => systematic(ip))) return al;
  return { ...al, severity: al.lone_cap, capped: 'sem_ataque_sistematico', reason: `${al.reason} — o IP não fez mais nada sistemático (senhas, varredura ou ataque ao site): tentativa, fica na fila` };
}

// ─────────────────────────── robo que acertou o root ─────────────────────────
// Poucas senhas erradas (3 a 7) costumam ser o dono digitando. Todas no root,
// uma a cada menos de 5 s, e o login aceito como root: e maquina, nao gente
function raiseRobotRoot(al) {
  if (!al.robot_root_level || !al.burst || al.suppressed) return al;
  const b = al.burst;
  const access = [...al.evidence].reverse().find((e) => ACCEPTED.has(e.event_type));
  if (b.user !== 'root' || access?.user !== 'root' || b.median_gap_ms === null || b.median_gap_ms >= ROBOT.medianGapMs) return al;
  return {
    ...al,
    severity: al.robot_root_level,
    access_proof: 'sempre',
    case_title: 'Invasão por força bruta SSH no root',
    raised: 'robo_no_root',
    reason: `${al.reason} — todas as senhas erradas no root, uma a cada ~${fmtSpan(b.median_gap_ms)}: ritmo de máquina, não o dono digitando`,
  };
}

// ─────────────────────── dono do painel instalando plugin ─────────────────────
// Entrou no painel sem errar senha, navegou no admin como gente e nao fez nada
// hostil no lote: o plugin enviado e o POST no script dele sao o dono trabalhando.
// Fica auditavel (baixa), sem caso. Quem adivinhou a senha nao passa (errou antes)
function capPanelOwner(alerts, owner) {
  if (!owner) return alerts;
  return alerts.map((al) => {
    if (!al.owner_cap || SEVERITY_RANK[al.severity] <= SEVERITY_RANK[al.owner_cap]) return al;
    const ips = [...new Set(al.evidence.map((e) => e.src_ip).filter(Boolean))];
    if (!ips.length || !ips.every((ip) => owner(ip))) return al;
    return { ...al, severity: al.owner_cap, capped: 'dono_do_painel', reason: `${al.reason} — o mesmo IP entrou no painel sem errar a senha, navegou no admin e enviou o plugin: provável o dono instalando um plugin (confira se ele reconhece o plugin)` };
  });
}

// ─────────────────────── busca do site com palavra de ataque ──────────────────
// "?q=como usar UNION SELECT" e gente buscando. Sem resposta anormal (ver
// raiseAbnormal), a "exploracao com sucesso" que so vive no texto da busca cai
function capSearch(al) {
  if (al.rule_id !== 'web-exploracao-com-sucesso' || al.raised || al.suppressed) return al;
  const hits = al.evidence.filter((e) => e.http);
  if (!hits.length || !hits.every((e) => e.attack_where === 'busca')) return al;
  return { ...al, severity: 'baixa', capped: 'texto_de_busca', reason: `${al.reason} — as palavras de SQL ou de shell estão só no texto da busca, e a resposta tem tamanho normal: provável visitante buscando, não exploração` };
}

// ─────────────────────── invasor apagando o proprio rastro ────────────────────
// Apagar do auth.log o IP (ou as linhas de login) da PROPRIA sessao: nenhum admin
// esconde o proprio acesso. Prova sozinha (ver hostileOf no motor)
function raiseSelfErase(al) {
  if (al.rule_id !== 'adulteracao-de-log' || al.suppressed || !al.evidence.some((e) => e.self_erase)) return al;
  const e = al.evidence.find((x) => x.self_erase);
  return { ...al, severity: 'critica', case_title: 'Acesso escondido: a sessão apagou o próprio rastro do log', raised: 'apagou_o_proprio_rastro', reason: `${al.reason} — o comando apaga do log o rastro da própria sessão que o rodou (${e.self_erase}): quem entrou está escondendo o próprio acesso` };
}

// ─────────────────── o que veio depois de um acesso que caiu ─────────────────
// exige_acesso_provado olha o IP no momento em que o login provou o acesso. Se
// no fim esse login ficou sem prova (ritmo de gente, sem nada depois), o que
// veio depois dele e uso comum: sai da historia e fica so auditavel
function requireProvenAccess(alerts) {
  if (!alerts.some((al) => al.needs_access)) return alerts;
  return alerts.map((al) => {
    if (!al.needs_access || al.suppressed) return al;
    const ip = al.group?.src_ip;
    const first = al.evidence[0]?.ts_ms ?? -Infinity;
    const backed = alerts.some((o) => o !== al && o.access_proof === 'sempre' && !o.suppressed && o.evidence.some((e) => e.src_ip === ip && e.ts_ms <= first && accessEvent(e)));
    if (backed) return al;
    return { ...al, severity: 'baixa', capped: 'acesso_sem_prova', reason: `${al.reason} — o login de antes ficou sem prova de invasão (ritmo de gente, nada depois): sozinho, o volume é uso comum do site` };
  });
}

/** IPs cujo login um alerta apontou como acesso SUSPEITO (prova_acesso: suspeita). */
function suspectIps(alerts) {
  const out = new Set();
  for (const al of alerts) {
    if (al.access_proof !== 'suspeita' || al.suppressed) continue;
    for (const e of al.evidence) if (e.src_ip && ACCEPTED.has(e.event_type)) out.add(e.src_ip);
  }
  return [...out];
}

// ──────────────────────── pagina padrao (catch-all) ───────────────────────────
// Regras cujo alerta depende de a resposta do site ser de verdade: num site que
// devolve 200 com a mesma pagina para qualquer caminho, "/shell.php?cmd=id → 200"
// e so a pagina inicial de novo, nao um web shell.
const NEEDS_REAL_RESPONSE = new Set(['web-shell', 'web-exploracao-com-sucesso', 'web-upload-executado', 'web-exfiltracao', 'credenciais-lidas', 'agendamento-malicioso', 'web-segredo-exposto']);

function suppressCatchAll(al, catchAll) {
  if (!catchAll.size || !NEEDS_REAL_RESPONSE.has(al.rule_id)) return al;
  // o mesmo comando visto tambem no terminal (sudo) nao depende da resposta do site
  if (al.evidence.some((e) => !e.http)) return al;
  // o envio (POST) nao conta: o que precisa ser real e a resposta ao acesso
  const ok = al.evidence.filter((e) => e.http && e.http.method !== 'POST' && e.http.status >= 200 && e.http.status < 300);
  if (!ok.length || !ok.every((e) => catchAll.has(e.http.bytes))) return al;
  for (const e of ok) e.catch_all = true;
  return {
    ...al,
    severity: 'baixa',
    suppressed: 'pagina_padrao',
    reason: `${al.reason} — provável falso positivo: o site devolve a mesma página (${ok[0].http.bytes} bytes) para qualquer caminho, então este 200 não prova execução`,
  };
}

// ─────────────────────── web shell sem prova de execucao ──────────────────────
// O comando foi pedido pela URL, mas nada mostra que rodou (ver createShellProof
// no motor): a resposta e a pagina de sempre, igual para todo mundo. Fica como
// tentativa, sem provar acesso — robo mandando ?cmd=id para a home nao e invasao
const NEEDS_EXECUTION = { 'web-shell': 'media', 'credenciais-lidas': 'baixa', 'agendamento-malicioso': 'baixa' };
const shellHit = (e) => e.via === 'webshell' && e.http?.status >= 200 && e.http?.status < 300;

function requireExecution(al, shells) {
  if (!shells) return al;
  const hits = al.evidence.filter(shellHit);
  // a marca vale para o caso e para o acesso provado; recalculada a cada foto do ao vivo
  for (const e of hits) e.no_exec = !shells.has(e);
  const floor = NEEDS_EXECUTION[al.rule_id];
  if (!floor || al.suppressed || !hits.length || hits.some((e) => !e.no_exec)) return al;
  // o mesmo comando visto tambem no terminal (sudo) nao depende da resposta do site
  if (al.evidence.some((e) => !e.http)) return al;
  // a amostra de evidencia pode nao ter o comando provado do mesmo IP
  if (al.rule_id === 'web-shell' && shells.ips.has(al.group.src_ip)) return al;
  const last = hits.at(-1);
  const why = shells.why(last) ?? 'nada mostra que o comando rodou';
  const severity = SEVERITY_RANK[floor] < SEVERITY_RANK[al.severity] ? floor : al.severity;
  const reason = al.rule_id === 'web-shell'
    ? `${last.src_ip ?? '?'} mandou ${al.count.toLocaleString('pt-BR')} comando(s) para ${last.http.path.split('?')[0]} (último: ${last.cmd ?? '?'}), sem prova de que algum rodou: ${why}`
    : `${al.reason} — pedido pela URL, sem prova de que rodou: ${why}`;
  return { ...al, severity, access_proof: null, unproven: 'sem_prova_de_execucao', unproven_why: why, reason };
}

// ─────────────────── ataque respondido com resposta anormal ───────────────────
// O 200 sozinho nao prova (ver web-exploracao-com-sucesso). Com a resposta fora
// do normal (ver abnormal no motor: metadado da nuvem devolvido, megabytes de
// UNION SELECT, um arquivo diferente a cada caminho pedido), prova: critico
function raiseAbnormal(al, exploits) {
  if (!exploits?.size || al.rule_id !== 'web-exploracao-com-sucesso' || al.suppressed) return al;
  const why = exploits.get(al.group?.src_ip);
  if (!why) return al;
  return { ...al, severity: 'critica', case_title: 'Exploração do site com resposta fora do normal', raised: 'resposta_anormal', raised_why: why, reason: `${al.reason} — resposta fora do normal: ${why}` };
}

// ─────────────────────────────── casos ────────────────────────────────────────

// ACESSO PROVADO e decisao da REGRA (campo prova_acesso no YAML), nao de "ter um
// login aceito no caso": login de admin por chave nao e invasao. "sempre": a
// regra prova sozinha (forca bruta que deu certo, web shell que respondeu
// comando). "com_outro": so quando o caso ja tem outra prova (conta criada e usada).
const ACCEPTED = new Set(['auth.ssh.accepted', 'auth.ssh.root_accepted']);
const ok2xx = (e) => e.http?.status >= 200 && e.http?.status < 300;
// no site: o login que deu certo (redirecionou, abriu o painel ou, na API,
// respondeu 2xx) e o script do plugin respondendo — so contam dentro de regra que prova acesso
const webAccess = (e) => webLoginOk(e) || e.event_type === 'web.admin_panel' || (e.event_type === 'web.plugin_post' && ok2xx(e));
const accessEvent = (e) => !e.catch_all && e.src_ip && (ACCEPTED.has(e.event_type) || (e.event_type === 'web.webshell' && e.via === 'webshell' && ok2xx(e) && !e.no_exec) || webAccess(e));

function accessIpsOf(members) {
  const proven = members.filter((m) => m.access_proof === 'sempre' && !m.suppressed);
  // "com_outro" vale ao lado de outra prova: acesso comprovado ou alerta critico
  // (critico e prova por definicao: conta com UID 0, shell reverso)
  const other = proven.length || members.some((m) => m.severity === 'critica' && !m.suppressed);
  const backed = other ? members.filter((m) => m.access_proof === 'com_outro') : [];
  // ataque ao site com resposta fora do normal (dump do banco, metadado da nuvem
  // devolvido, arquivos lidos): o IP levou o que queria — e o acesso dele
  const exploited = members.filter((m) => m.raised === 'resposta_anormal' && !m.suppressed && m.group?.src_ip).map((m) => m.group.src_ip);
  return [...new Set([...proven, ...backed].flatMap((m) => m.evidence.filter(accessEvent).map((e) => e.src_ip)).concat(exploited))];
}

/**
 * Indicadores de comprometimento dentro de um comando: o IP ou dominio de onde
 * o invasor baixa as ferramentas. Dois alertas que falam com o mesmo servidor
 * externo sao a mesma operacao, mesmo sem IP de origem ou conta em comum.
 * Dominio de hospedagem comum (github, repositorios de pacote, CDNs) NAO liga:
 * o admin baixando do github e o invasor baixando do github nao sao um caso so.
 */
const IOC_RE = /\b(?:https?|ftp):\/\/([a-z0-9.-]+)|\b((?:\d{1,3}\.){3}\d{1,3})\b/gi;
const COMMON_HOSTS = /(?:^|\.)(?:github\.com|githubusercontent\.com|gitlab\.com|bitbucket\.org|pypi\.org|pythonhosted\.org|npmjs\.(?:org|com)|nodejs\.org|debian\.org|ubuntu\.com|canonical\.com|docker\.(?:com|io)|google\.com|googleapis\.com|gstatic\.com|microsoft\.com|amazonaws\.com|cloudfront\.net|cloudflare\.com|fastly\.net|akamai(?:hd)?\.net|letsencrypt\.org|nginx\.org|php\.net|wordpress\.org|getcomposer\.org|packagist\.org|rubygems\.org|golang\.org|go\.dev|sourceforge\.net|nodesource\.com|deb\.nodesource\.com|apache\.org)$/i;
function iocs(cmd) {
  const out = [];
  for (const m of String(cmd ?? '').matchAll(IOC_RE)) {
    const v = (m[1] ?? m[2]).toLowerCase();
    if (isPrivateIp(v) || v === 'localhost' || (m[1] && COMMON_HOSTS.test(v))) continue;
    out.push(v);
  }
  return out;
}

// conta de servico (roda o site): o "sudo" dela no auth.log e o comando do web shell
const SERVICE_ACCOUNT = /^(?:www-data|nginx|apache|httpd|nobody|daemon|php-fpm|tomcat\d*|node|caddy)$/;
const SUDO_TYPES = new Set(['auth.sudo_denied', 'auth.sudo_fail', 'auth.sudo']);

/** Chaves de entidade de um alerta: o que permite dizer "e a mesma historia". */
function alertKeys(al) {
  const keys = new Set();
  const host = al.evidence.find((e) => e.host)?.host ?? '?';
  for (const ev of al.evidence) {
    if (ev.src_ip) keys.add(`ip:${ev.src_ip}`);
    if (ev.login_id) keys.add(`login:${ev.login_id}`);
    for (const id of ev.login_ids ?? []) keys.add(`login:${id}`);
    if (ev.target_user) keys.add(`conta:${ev.host ?? host}|${ev.target_user}`);
    for (const ioc of iocs(ev.cmd)) keys.add(`ioc:${ioc}`);
    // o mesmo script malicioso do site, respondendo com sucesso, e a mesma porta
    // dos fundos — mesmo quando quem a usa chega de outro IP
    // (comando sem prova de execucao nao liga ninguem: a home respondendo a todos)
    if (ev.http && ev.http.status >= 200 && ev.http.status < 300 && !ev.no_exec && (ev.event_type === 'web.plugin_post' || ev.attack?.some((x) => x === 'webshell' || x === 'script_em_uploads'))) keys.add(`script:${ev.http.path.split('?')[0]}`);
  }
  for (const [k, v] of Object.entries(al.group)) if (['user', 'target_user', 'conta'].includes(k)) keys.add(`conta:${host}|${v}`);
  return keys;
}

/**
 * Alerta que so entrou no caso pelo NOME da conta (o mesmo "deploy" do invasor
 * e do admin) e nao por IP, sessao, servidor externo ou script: refaz a uniao sem
 * as chaves de conta e marca quem ficou fora do nucleo (o grupo do alerta lider).
 * O motor nao transforma o IP dessa sessao em invasor so por isso.
 */
function markAccountOnly(attack, find, groups) {
  for (const members of groups.values()) {
    for (const m of members) m.linked_by_account = false;
    if (members.length < 2) continue;
    const idx = members.map((m) => attack.indexOf(m));
    const parent = new Map(idx.map((i) => [i, i]));
    const f = (i) => (parent.get(i) === i ? i : (parent.set(i, f(parent.get(i))), parent.get(i)));
    const owner = new Map();
    for (const i of idx) for (const k of alertKeys(attack[i])) {
      if (k.startsWith('conta:')) continue;
      if (owner.has(k)) parent.set(f(i), f(owner.get(k)));
      else owner.set(k, i);
    }
    // o nucleo: o grupo do alerta mais grave (o mesmo criterio do lider do caso)
    const lead = [...members].sort((x, y) => SEVERITY_RANK[y.severity] - SEVERITY_RANK[x.severity] || x.first_ts.localeCompare(y.first_ts))[0];
    const core = f(attack.indexOf(lead));
    // a ligacao por tempo (web shell e sudo da conta do site) vale como ligacao de verdade
    for (const i of idx) if (f(i) !== core && find(i) === find(core) && !attack[i].evidence.some((e) => e.via === 'webshell' || SERVICE_ACCOUNT.test(e.user ?? ''))) attack[i].linked_by_account = true;
  }
}

function buildCases(alerts) {
  const attack = alerts.filter((a) => a.category !== 'operacional');
  const parent = attack.map((_, i) => i);
  const find = (i) => (parent[i] === i ? i : (parent[i] = find(parent[i])));
  const union = (i, j) => {
    const a = find(i);
    const b = find(j);
    if (a !== b) parent[b] = a;
  };
  const owner = new Map();
  attack.forEach((al, i) => {
    for (const k of alertKeys(al)) {
      if (owner.has(k)) union(owner.get(k), i);
      else owner.set(k, i);
    }
  });
  // ligacao por tempo: o "?cmd=sudo ..." do web shell e o sudo da conta do site
  // registrado no mesmo instante no auth.log sao o mesmo ato, visto de dois lados
  const sudoBySvc = [];
  attack.forEach((al, i) => {
    for (const e of al.evidence) if (SUDO_TYPES.has(e.event_type) && SERVICE_ACCOUNT.test(e.user ?? '')) sudoBySvc.push([e.ts_ms, i]);
  });
  if (sudoBySvc.length) {
    attack.forEach((al, i) => {
      for (const e of al.evidence) {
        if (e.via !== 'webshell' || !/\bsudo\b/.test(e.cmd ?? '')) continue;
        for (const [ts, j] of sudoBySvc) if (Math.abs(ts - e.ts_ms) <= 5_000) union(i, j);
      }
    });
  }
  const groups = new Map();
  attack.forEach((al, i) => {
    const root = find(i);
    (groups.get(root) ?? groups.set(root, []).get(root)).push(al);
  });
  markAccountOnly(attack, find, groups);

  const cases = [];
  for (const members of groups.values()) {
    const top = Math.max(...members.map((m) => SEVERITY_RANK[m.severity]));
    if (top < SEVERITY_RANK.alta) continue; // so alerta medio/baixo: fica na fila, nao vira caso
    members.sort((x, y) => x.first_ts.localeCompare(y.first_ts));
    const lead = [...members].sort((x, y) => SEVERITY_RANK[y.severity] - SEVERITY_RANK[x.severity] || x.first_ts.localeCompare(y.first_ts))[0];
    const evidence = [...new Set(members.flatMap((m) => m.evidence))].sort((x, y) => x.ts_ms - y.ts_ms);
    const stages = STAGES.filter((s) => members.some((m) => m.stages.includes(s)));
    // o dono da conta que entrou no meio do ataque (capKnownOwner): fora da lista
    // de IPs do caso (que vira bloqueio), em "confirme antes de bloquear"
    const owners = new Set(members.filter((m) => m.capped === 'dono_da_conta' && m.owner_ip).map((m) => m.owner_ip));
    const ips = [...new Set(evidence.map((e) => e.src_ip).filter((ip) => ip && !owners.has(ip)))];
    // conta ENVOLVIDA = entrou, foi criada ou executou algo; nome so tentado num
    // login que falhou e lista do robo, nao conta afetada
    const tried = new Set(['auth.ssh.failed', 'auth.ssh.invalid_user', 'auth.ssh.max_attempts', 'auth.pam_fail', 'auth.ssh.preauth_close']);
    const users = [...new Set(evidence.flatMap((e) => [tried.has(e.event_type) ? null : e.user, e.target_user]).filter(Boolean))];
    const hosts = [...new Set(evidence.map((e) => e.host).filter(Boolean))];
    const logins = [...new Set(evidence.flatMap((e) => [e.login_id, ...(e.login_ids ?? [])]).filter(Boolean))];
    // servidores externos citados nos comandos (de onde vem a ferramenta)
    const iocList = [...new Set(evidence.flatMap((e) => iocs(e.cmd)))].filter((v) => !ips.includes(v));
    const accessIps = accessIpsOf(members);
    cases.push({
      title: lead.case_title ?? lead.title,
      severity: Object.keys(SEVERITY_RANK).find((k) => SEVERITY_RANK[k] === top),
      status: 'aberto',
      opened_at: members[0].first_ts,
      last_ts: members.reduce((m, x) => (x.last_ts > m ? x.last_ts : m), members[0].last_ts),
      alerts: members.map((m) => m.id),
      lead_alert: lead.id,
      stages,
      mitre: [...new Set(members.flatMap((m) => m.mitre))],
      entities: { ips, users, hosts, logins, iocs: iocList, access_ips: accessIps.filter((ip) => !owners.has(ip)), ...(owners.size ? { ambiguous_ips: [...owners] } : {}) },
      evidence: evidence.slice(0, 80),
      headline: members.filter((m) => SEVERITY_RANK[m.severity] >= SEVERITY_RANK.media).map((m) => m.reason),
    });
  }
  // mesma severidade: o caso com acesso provado vem primeiro (e a manchete)
  const proven = (c) => (c.entities.access_ips.length ? 1 : 0);
  cases.sort((x, y) => SEVERITY_RANK[y.severity] - SEVERITY_RANK[x.severity] || proven(y) - proven(x) || x.opened_at.localeCompare(y.opened_at));
  cases.forEach((c, i) => (c.id = `cs_${String(i + 1).padStart(3, '0')}`));
  // cada alerta sabe a que caso pertence (a tela agrupa por isso)
  for (const c of cases) for (const id of c.alerts) {
    const al = alerts.find((a) => a.id === id);
    if (al) al.case_id = c.id;
  }
  return cases;
}

function summarizeByRule(alerts) {
  const m = new Map();
  for (const a of alerts) {
    let s = m.get(a.rule_id);
    if (!s) m.set(a.rule_id, (s = { rule_id: a.rule_id, title: a.title, severity: a.severity, category: a.category, alerts: 0, events: 0, entities: new Set(), first_ts: a.first_ts, last_ts: a.last_ts, in_cases: 0 }));
    s.alerts += 1;
    s.events += a.count;
    // alerta rebaixado (pagina padrao) nao pode esconder um da mesma regra que valeu
    if (SEVERITY_RANK[a.severity] > SEVERITY_RANK[s.severity]) s.severity = a.severity;
    s.entities.add(a.entity);
    if (a.first_ts < s.first_ts) s.first_ts = a.first_ts;
    if (a.last_ts > s.last_ts) s.last_ts = a.last_ts;
    if (a.case_id) s.in_cases += 1;
  }
  return [...m.values()]
    .map((s) => ({ ...s, entities: s.entities.size }))
    .sort((x, y) => SEVERITY_RANK[y.severity] - SEVERITY_RANK[x.severity] || y.alerts - x.alerts);
}
