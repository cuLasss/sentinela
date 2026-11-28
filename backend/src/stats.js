/**
 * TRANSPARENCIA — quanto o Sentinela gasta desta maquina, medido e nao estimado.
 *
 * A cada 5 s: CPU do processo (process.cpuUsage, em % de UM nucleo) e memoria
 * residente. Mais o que ja passou por aqui desde que ligou (linhas, analises,
 * laboratorios, avisos) e o teto que o systemd impoe ao servico (lido do cgroup).
 *
 * So numeros agregados: nada de IP, nome de maquina, caminho ou conteudo de log.
 * Um "medidor" acompanha um periodo (o resumo da semana do modo vigia): CPU
 * media e pico de memoria entre o inicio do medidor e agora.
 */

import { readFileSync } from 'node:fs';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { cpus } from 'node:os';

const SAMPLE_MS = 5_000;
const KEEP = 72; // 6 min de historico na tela
const samples = [];
const meters = new Set();
const totals = { analyses: 0, lines: 0, labs: 0, lab_lines: 0, notices: 0 };
// a analise mais rapida medida nesta maquina (linhas por segundo). E o unico
// numero que sobrevive a um reinicio: so a medida, nada de quem rodou. So
// grava com SENTINELA_DATA (o servico instalado), nunca em teste ou desenvolvimento
const RECORD_FILE = process.env.SENTINELA_DATA ? join(process.env.SENTINELA_DATA, 'recorde.json') : null;
let best = null;
try {
  if (RECORD_FILE) {
    const r = JSON.parse(readFileSync(RECORD_FILE, 'utf8'));
    if (r.lines_per_s > 0 && r.lines > 0 && r.ms > 0) best = { lines_per_s: r.lines_per_s, lines: r.lines, ms: r.ms, at: r.at ?? null };
  }
} catch {
  /* primeira vez, ou arquivo ilegivel: comeca sem recorde */
}
let lastCpu = process.cpuUsage();
let lastAt = process.hrtime.bigint();
let peakRss = 0;
let timer = null;
const startedAt = Date.now();

const mb = (bytes) => Math.round(bytes / 1048576);
const round1 = (x) => Math.round(x * 10) / 10;

function sample() {
  const now = process.hrtime.bigint();
  const d = process.cpuUsage(lastCpu);
  const us = Number(now - lastAt) / 1000;
  lastCpu = process.cpuUsage();
  lastAt = now;
  const rss = process.memoryUsage.rss();
  peakRss = Math.max(peakRss, rss);
  for (const m of meters) m.peak = Math.max(m.peak, rss);
  samples.push({ t: Date.now(), cpu: us > 0 ? round1(((d.user + d.system) / us) * 100) : 0, rss: mb(rss) });
  if (samples.length > KEEP) samples.shift();
}

export function startSampler() {
  if (timer) return;
  // a medida comeca agora: o arranque do Node (carregar modulos) nao entra no grafico
  lastCpu = process.cpuUsage();
  lastAt = process.hrtime.bigint();
  setTimeout(sample, 1_000).unref();
  timer = setInterval(sample, SAMPLE_MS);
  timer.unref();
}

/**
 * Uma analise terminou. O total conta todas; o recorde de vazao so o cenario de
 * demonstracao (`benchmark`), com volume que mede o motor: arquivo de visitante
 * nao inventa numero (51 milhoes de linhas em branco "rodam" rapidissimo).
 */
export function recordRun({ lines = 0, ms = 0, benchmark = false } = {}) {
  totals.analyses += 1;
  totals.lines += lines;
  if (benchmark && lines > 0 && ms > 0) {
    const lps = Math.round((lines / ms) * 1000);
    if (lines >= 100_000 && (!best || lps > best.lines_per_s)) {
      best = { lines_per_s: lps, lines, ms, at: new Date().toISOString() };
      if (RECORD_FILE) writeFile(RECORD_FILE, JSON.stringify(best), { mode: 0o600 }).catch(() => {});
    }
  }
}

export function recordLab({ lines = 0 } = {}) {
  totals.labs += 1;
  totals.lab_lines += lines;
}

export const recordNotice = (n = 1) => {
  totals.notices += n;
};

/** Teto do servico imposto pelo systemd (cgroup v2), quando ha. */
function cgroupLimits() {
  try {
    const rel = readFileSync('/proc/self/cgroup', 'utf8').split('\n').find((l) => l.startsWith('0::'))?.slice(3).trim();
    if (!rel) return null;
    const read = (f) => readFileSync(`/sys/fs/cgroup${rel}/${f}`, 'utf8').trim();
    const mem = read('memory.max');
    const [quota, period] = read('cpu.max').split(/\s+/);
    return {
      memoria_mb: mem === 'max' ? null : mb(Number(mem)),
      nucleos: quota === 'max' ? null : round1(Number(quota) / Number(period)),
    };
  } catch {
    return null;
  }
}
let limits;

/** Medidor de periodo: CPU media e pico de memoria desde o inicio dele. */
export function createMeter() {
  const m = { cpu0: process.cpuUsage(), t0: process.hrtime.bigint(), peak: process.memoryUsage.rss(), since: new Date().toISOString() };
  meters.add(m);
  return {
    read() {
      const d = process.cpuUsage(m.cpu0);
      const us = Number(process.hrtime.bigint() - m.t0) / 1000;
      return { since: m.since, cpu_media: us > 0 ? round1(((d.user + d.system) / us) * 100) : 0, memoria_pico_mb: mb(Math.max(m.peak, process.memoryUsage.rss())) };
    },
    reset() {
      m.cpu0 = process.cpuUsage();
      m.t0 = process.hrtime.bigint();
      m.peak = process.memoryUsage.rss();
      m.since = new Date().toISOString();
    },
    stop: () => meters.delete(m),
  };
}

/** A foto publica: o que a pagina de transparencia mostra. */
export function snapshot({ analysesOpen = 0, labsRunning = 0 } = {}) {
  limits ??= cgroupLimits() ?? { memoria_mb: null, nucleos: null };
  const last = samples.at(-1);
  const mem = process.memoryUsage();
  return {
    agora: {
      cpu: last?.cpu ?? 0,
      memoria_mb: mb(mem.rss),
      heap_mb: mb(mem.heapUsed),
      analises_abertas: analysesOpen,
      laboratorios_rodando: labsRunning,
    },
    maquina: { nucleos: cpus().length },
    teto: limits,
    pico_memoria_mb: mb(Math.max(peakRss, mem.rss)),
    ligado_desde: new Date(startedAt).toISOString(),
    ligado_ha_s: Math.round((Date.now() - startedAt) / 1000),
    total: { ...totals },
    recorde: best,
    // [instante, % de cpu, MB]
    serie: samples.map((s) => [s.t, s.cpu, s.rss]),
    amostra_s: SAMPLE_MS / 1000,
  };
}
