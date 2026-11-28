/**
 * Segmentacao em SESSOES — etapa 2 do pipeline, segunda metade (SDD §5.1).
 *
 * A unidade natural deste dominio nao e o arquivo nem a hora: e o CICLO — um
 * pallet entrando na estacao, sendo processado e liberado. Medido no lote:
 * 2.544 ciclos, 49 com falha de passo explicita.
 *
 * Um ciclo que completou normalmente sao ~390 linhas dizendo que deu certo. Nao
 * carrega causa raiz. Descartar os ciclos saudaveis e a maior reducao do produto
 * e nao perde sinal nenhum.
 *
 * Marcadores (medidos, nao inventados):
 *   abre   CycleinProgress=[True]            2.544 no lote
 *   solta  Setting Enable to Release Signal  4.427 (ISR manda o PLC liberar)
 *   fecha  CycleinProgress=[False]             584 (nem todo ciclo loga)
 *   falha  cycle step:[X]                       49 (passo explicito com erro)
 *
 * O marcador de abertura e um status GET e pode repetir dentro do mesmo ciclo.
 * Por isso so abrimos sessao nova se a atual ja passou pelo "soltar" — senao e
 * poll do mesmo ciclo, nao ciclo novo.
 *
 * `truncada`: o trace rotaciona a cada 2000 KB e um ciclo pode comecar num
 * arquivo e terminar no seguinte. O sessionizador e alimentado como UM stream
 * continuo (arquivos em ordem cronologica), entao truncada so acontece nas
 * bordas do lote ou num buraco de tempo — nao em cada rotacao. Marcar como falha
 * seria falso positivo; descartar seria falha perdida.
 */

import { signature } from '../reduce/signature.js';

const OPEN_RE = /CycleinProgress=\[True\]/;

/**
 * HANDSHAKE DE LIBERACAO (TDS v1.4 §2.14, ultima linha):
 *   "Note that PLC signals W3.B6, Pallet Released and W3.B3, Presence Pallet
 *    are MUTUALLY EXCLUSIVE."
 *
 * Quando o PLC mantem Presence Pallet ON depois de setar Pallet Released, os
 * dois ficam ON — contrato quebrado. O ISR le NIVEL, nao BORDA: ve "tem pallet,
 * tem peca" e reabre ciclo sobre o pallet que ainda esta saindo. Esse ciclo
 * FANTASMA le a tag ja processada (versao 0), classifica como pallet vazio e
 * tenta formatar os ~31 KB da tag — mas o transponder ja esta saindo do campo
 * da antena, e a escrita falha em ~0,15 s (contra ~4,2 s de uma escrita boa).
 *
 * Medido no lote: 306 liberacoes com violacao → 306 ciclos fantasma (100%) →
 * 263 falhas de escrita (86%). Nas 1.904 liberacoes limpas, zero ciclos abertos
 * nessa janela e zero falhas. A falha do MOBY e SINTOMA; a causa e a corrida.
 */
const RELEASED_ON_RE = /Plc Pallet Released Signal on Station = \[\d+\][^|\n]*is ON/;
const PRESENCE_OFF_RE = /Plc Presence Pallet Signal on Station = \[\d+\][^|\n]*is OFF/;
const PRESENCE_ON_RE = /Plc Presence Pallet Signal on Station = \[\d+\][^|\n]*is ON/;
const RELEASE_WINDOW_MS = 60_000;
const CLOSE_RE = /CycleinProgress=\[False\]/;
const RELEASE_RE = /Setting Enable to Release Signal|Pallet Released signal[^|\n]*is ON/i;
const FAIL_STEP_RE = /cycle step:\[(\w+)\]/;

// buraco maior que isto sem evento = a estacao parou ou o lote tem lacuna
const IDLE_GAP_MS = 10 * 60_000;

// quanto de cada sessao com falha sobrevive na memoria (o resto vira contagem)
const KEEP_ERR = 200;
const KEEP_WARN = 40;
const RING = 8; // vizinhanca: as N linhas antes do primeiro erro

// o contador vive em cada sessionizador: re-analisar a mesma pasta (porta B ao
// vivo) tem que produzir os mesmos ids, senao cy_00077 vira cy_02296 na tela
const counter = () => {
  let n = 0;
  return () => `cy_${String(++n).padStart(5, '0')}`;
};

function openSession(ev, kind = 'cycle', nextId) {
  return {
    session_id: nextId(),
    kind,
    station: ev.station,
    opened_at: ev.ts,
    opened_ms: ev.ts_ms,
    closed_at: null,
    last_ms: ev.ts_ms,
    verdict: null,
    failed_step: null,
    release_seen: false,
    closed_clean: false,
    events: 0,
    errors: 0,
    warnings: 0,
    kept: [ev],
    _ring: [],
    _warnKept: 0,
    _errKept: 0,
    files: new Set([ev.raw_ref.file]),
  };
}

function attach(s, ev) {
  s.events += 1;
  s.last_ms = ev.ts_ms;
  s.files.add(ev.raw_ref.file);

  if (ev.level === 'err') {
    s.errors += 1;
    if (s._errKept < KEEP_ERR) {
      // a vizinhanca do PRIMEIRO erro e o que conta a historia
      if (s._errKept === 0 && s._ring.length) s.kept.push(...s._ring);
      s._ring.length = 0;
      s.kept.push(ev);
      s._errKept += 1;
    }
    if (!s.failed_step) s.failed_step = FAIL_STEP_RE.exec(ev.message)?.[1] ?? null;
    return;
  }

  if (ev.level === 'warning') {
    s.warnings += 1;
    // o passo que falhou tambem e anunciado num Warning ("We [WILL] send error cycle step")
    if (!s.failed_step) s.failed_step = FAIL_STEP_RE.exec(ev.message)?.[1] ?? null;
    if (s._warnKept < KEEP_WARN) {
      s.kept.push(ev);
      s._warnKept += 1;
    }
    return;
  }

  s._ring.push(ev);
  if (s._ring.length > RING) s._ring.shift();
}

function finalize(s, { closedClean }) {
  s.closed_clean = closedClean;
  s.closed_at = new Date(Math.floor(s.last_ms)).toISOString().replace('Z', '');
  s.duration_ms = Math.round(s.last_ms - s.opened_ms);

  if (s.kind === 'burst') {
    // rajada sem erro = so warnings = ruido (SDD §5.1)
    s.verdict = s.errors > 0 ? 'falha' : 'ruido';
  } else if (s.errors > 0) s.verdict = 'falha';
  else if (!closedClean) s.verdict = 'truncada';
  else s.verdict = 'ok';

  // SEVERIDADE DO INCIDENTE (briefing §3.3 "classificar criticidade"):
  //   critica = falhou e NAO liberou o pallet — ciclo abortado ou travado
  //   alta    = falhou mas liberou — o retry recuperou, com custo de tempo/peca
  //   media   = so warnings (ruido com volume)
  // Para rajada (log generico) nao existe "liberou": vai pelo volume de erro.
  if (s.verdict === 'falha') {
    s.severity = s.kind === 'burst' ? (s.errors >= 10 ? 'critica' : 'alta') : s.release_seen ? 'alta' : 'critica';
  } else if (s.verdict === 'ruido') s.severity = 'media';
  else if (s.verdict === 'truncada') s.severity = 'indeterminada';
  else s.severity = 'normal';

  // sessao fantasma que falhou nao e "falha do dispositivo": e consequencia da
  // corrida no handshake. O veredito continua falha; a CAUSA muda de lugar.
  if (s.ghost && s.verdict === 'falha') s.cause_hint = 'ciclo fantasma (handshake de liberação, TDS §2.14)';

  s.files = [...s.files];
  delete s._ring;
  delete s._warnKept;
  delete s._errKept;
  delete s.last_ms;
  delete s.last_signal_ms;
  delete s.opened_ms;

  // sessao saudavel nao guarda evento nenhum: so a estatistica sobrevive
  if (s.verdict === 'ok') s.kept = [];
  return s;
}

/**
 * Acumulador de assinaturas no mesmo formato que groupBySignature() devolve, so
 * que incremental: o lote nao cabe em memoria, entao agregamos evento a evento.
 *
 * Para err/warning a chave e a assinatura mascarada completa. Para info/verbose
 * e o Method Name — que ja e um template por construcao e custa zero regex.
 * Sao 1,4 M de linhas: rodar 20 mascaras em cada uma so para contar ruido nao
 * se paga.
 */
export function createSignatureIndex() {
  const groups = new Map();

  return {
    feed(ev) {
      const sig =
        ev.level === 'err' || ev.level === 'warning'
          ? signature(ev.message.split('\n', 1)[0])
          : (ev.method ?? ev.message.slice(0, 80));
      const key = `${ev.level} ${sig}`;
      const g = groups.get(key);
      if (!g) {
        groups.set(key, {
          ts: ev.ts,
          ts_last: ev.ts,
          source: 'trace',
          unit: ev.station ?? null,
          severity: ev.level,
          message: ev.message.split('\n', 1)[0].slice(0, 300),
          signature: sig,
          method: ev.method,
          count: 1,
          baseline_count: null,
          novelty: null,
          samples: [ev.raw_ref],
          // dias em que a assinatura apareceu: e o que permite dizer "isto nao
          // existia em maio e apareceu em julho" — anomalia por periodo (§3.3)
          days: new Set([ev.ts.slice(0, 10)]),
        });
        return;
      }
      g.count += 1;
      if (ev.ts > g.ts_last) g.ts_last = ev.ts;
      if (g.samples.length < 3) g.samples.push(ev.raw_ref);
      g.days.add(ev.ts.slice(0, 10));
    },
    groups: () => [...groups.values()].map((g) => ({ ...g, days: [...g.days].sort() })),
  };
}

/**
 * Sessionizador por RAJADA — fallback para log SEM marcador de ciclo (.log/.csv
 * genericos, briefing §3.1). Sessao = janela que abre no primeiro erro/warning
 * e se estende enquanto sinais continuam chegando a menos de `gapMs` um do
 * outro. As linhas info logo antes entram como vizinhanca. E a "janela do
 * incidente" quando o dominio nao tem ciclo.
 */
export function createBurstSessionizer({ gapMs = 5 * 60_000 } = {}) {
  const sessions = [];
  let current = null;
  const outside = { events: 0, errors: 0, warnings: 0, kept: [] };
  const ring = [];
  const nextId = counter();

  function close() {
    if (!current) return;
    sessions.push(finalize(current, { closedClean: true }));
    current = null;
  }

  return {
    feed(ev) {
      const signal = ev.level === 'err' || ev.level === 'warning';
      if (current && ev.ts_ms - current.last_signal_ms > gapMs) close();

      if (!current) {
        if (!signal) {
          outside.events += 1;
          ring.push(ev);
          if (ring.length > RING) ring.shift();
          return;
        }
        current = openSession(ev, 'burst', nextId);
        current.kept = [...ring]; // vizinhanca antes do primeiro sinal
        current.events = 0;
        ring.length = 0;
      }

      attach(current, ev);
      if (signal) current.last_signal_ms = ev.ts_ms;
    },
    end() {
      close();
      return { sessions, outside };
    },
  };
}

export function createSessionizer() {
  const sessions = [];
  let current = null;
  const outside = { events: 0, errors: 0, warnings: 0, kept: [] };
  const nextId = counter();
  // handshake: liberacao aberta enquanto Presence Pallet nao caiu
  let release = null; // { ms, overlap: bool, overlapAfter }
  const handshake = { releases: 0, violations: 0, ghosts: 0, ghostsFailed: 0, examples: [] };

  function close(s, closedClean) {
    sessions.push(finalize(s, { closedClean }));
    current = null;
  }

  return {
    /** Eventos devem chegar em ordem cronologica — o chamador garante. */
    feed(ev) {
      // buraco de tempo: a sessao aberta nao vai fechar mais
      if (current && ev.ts_ms - current.last_ms > IDLE_GAP_MS) close(current, false);

      const msg = ev.message;

      // ── handshake de liberacao (TDS §2.14) ──
      if (release && ev.ts_ms - release.ms > RELEASE_WINDOW_MS) release = null;
      if (RELEASED_ON_RE.test(msg)) {
        release = { ms: ev.ts_ms, overlap: false, overlapAfter: null, ref: ev.raw_ref };
        handshake.releases += 1;
      } else if (release) {
        if (PRESENCE_OFF_RE.test(msg)) release = null; // pallet saiu: janela limpa
        else if (PRESENCE_ON_RE.test(msg) && !release.overlap) {
          release.overlap = true;
          release.overlapAfter = (ev.ts_ms - release.ms) / 1000;
          handshake.violations += 1;
        }
      }

      if (OPEN_RE.test(msg)) {
        if (current && current.release_seen) close(current, true);
        if (!current) {
          current = openSession(ev, 'cycle', nextId);
          current.events = 1;
          // ciclo aberto durante a violacao = ciclo fantasma
          if (release?.overlap) {
            current.ghost = true;
            current.ghost_after_release_s = Number(((ev.ts_ms - release.ms) / 1000).toFixed(2));
            current.ghost_ref = release.ref;
            handshake.ghosts += 1;
            if (handshake.examples.length < 3) handshake.examples.push({ session_id: current.session_id, at: current.opened_at, after_release_s: current.ghost_after_release_s, release_ref: release.ref });
          }
          return;
        }
        // senao: poll de status dentro do mesmo ciclo
      }

      if (!current) {
        outside.events += 1;
        if (ev.level === 'err') {
          outside.errors += 1;
          if (outside.kept.length < 200) outside.kept.push(ev);
        } else if (ev.level === 'warning') outside.warnings += 1;
        return;
      }

      attach(current, ev);
      if (RELEASE_RE.test(msg)) current.release_seen = true;
      if (CLOSE_RE.test(msg)) close(current, true);
    },

    /** Fim do lote: o que ficou aberto e truncado por definicao. */
    end() {
      if (current) close(current, false);
      handshake.ghostsFailed = sessions.filter((s) => s.ghost && s.verdict === 'falha').length;
      handshake.cleanFailed = sessions.filter((s) => !s.ghost && s.verdict === 'falha').length;
      handshake.clean = sessions.filter((s) => !s.ghost).length;
      return { sessions, outside, handshake };
    },
  };
}

/** Resumo do funil — o numero que vai no topo da tela (SDD §11). */
export function funnel(sessions, outside, totals) {
  const by = { ok: 0, falha: 0, truncada: 0, ruido: 0 };
  const steps = {};
  for (const s of sessions) {
    by[s.verdict] += 1;
    if (s.failed_step) steps[s.failed_step] = (steps[s.failed_step] ?? 0) + 1;
  }
  return {
    lines: totals.lines,
    records: totals.records,
    orphans: totals.orphans,
    sessions: sessions.length,
    by_verdict: by,
    failed_steps: steps,
    outside_cycle: { events: outside.events, errors: outside.errors, warnings: outside.warnings },
  };
}
