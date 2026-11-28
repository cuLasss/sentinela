import { runProbes } from '../ssh/exec.js';

/**
 * Metricas de poll — precisam ser BARATAS. Rodam a cada poucos segundos numa VPS
 * de 1 vCPU que tambem esta servindo a aplicacao do cliente. Tudo aqui e leitura
 * de /proc ou comando O(1). Nada de systemctl, du ou journalctl neste caminho —
 * isso e trabalho do fingerprint (1x) e do coletor de logs (sob demanda).
 */

const PROBES = {
  meminfo: 'grep -E \'^(MemTotal|MemAvailable|SwapTotal|SwapFree):\' /proc/meminfo',
  loadavg: 'cat /proc/loadavg',
  stat: 'grep \'^cpu \' /proc/stat',
  disks: 'df -P -k',
  inodes: 'df -P -i',
  // `comm` trunca em 15 chars e vira "node /var/www/c"; `args` traz a linha toda
  top_mem: 'ps -eo pid,user,pcpu,pmem,rss,args --sort=-pmem --no-headers | head -n 6 | cut -c1-160',
  top_cpu: 'ps -eo pid,user,pcpu,pmem,rss,args --sort=-pcpu --no-headers | head -n 6 | cut -c1-160',
};

/** guarda o snapshot anterior de /proc/stat por sessao pra calcular %CPU no delta */
const cpuPrev = new Map();

export async function collectMetrics(session) {
  const r = await runProbes(session, PROBES, { timeoutMs: 15000 });

  const mem = {};
  for (const line of (r.meminfo ?? '').split('\n')) {
    const m = /^(\w+):\s+(\d+)/.exec(line.trim());
    if (m) mem[m[1]] = Number(m[2]);
  }

  const memTotal = mem.MemTotal ?? 0;
  const memAvail = mem.MemAvailable ?? 0;
  const swapTotal = mem.SwapTotal ?? 0;
  const swapFree = mem.SwapFree ?? 0;

  const load = (r.loadavg ?? '')
    .trim()
    .split(/\s+/)
    .slice(0, 3)
    .map(Number)
    .map((n) => (Number.isFinite(n) ? n : 0));

  const inodePct = parseInodes(r.inodes ?? '');

  return {
    mem_total_kb: memTotal,
    mem_available_kb: memAvail,
    mem_used_pct: memTotal ? round((1 - memAvail / memTotal) * 100) : 0,
    swap_total_kb: swapTotal,
    swap_used_kb: swapTotal - swapFree,
    load: load.length === 3 ? load : [0, 0, 0],
    cpu_used_pct: cpuPercent(session.id, r.stat ?? ''),
    disks: parseDf(r.disks ?? '', inodePct),
    top_processes: parseProcesses(r.top_mem, r.top_cpu),
  };
}

/**
 * %CPU real exige dois pontos no tempo: /proc/stat e contador acumulado desde o
 * boot. Na primeira coleta nao ha delta, entao devolvemos null em vez de um
 * numero errado (o front mostra "—").
 */
function cpuPercent(sessionId, statLine) {
  const f = statLine.trim().split(/\s+/).slice(1).map(Number);
  if (f.length < 4 || f.some((n) => !Number.isFinite(n))) return null;

  const idle = f[3] + (f[4] ?? 0); // idle + iowait
  const total = f.reduce((a, b) => a + b, 0);
  const prev = cpuPrev.get(sessionId);
  cpuPrev.set(sessionId, { idle, total });

  if (!prev) return null;
  const dTotal = total - prev.total;
  const dIdle = idle - prev.idle;
  if (dTotal <= 0) return null;
  return round((1 - dIdle / dTotal) * 100);
}

function parseDf(text, inodePct) {
  const out = [];
  for (const line of text.split('\n').slice(1)) {
    const p = line.trim().split(/\s+/);
    if (p.length < 6) continue;
    const [filesystem, size, used, , pct, mount] = p;
    // pseudo-filesystems poluem o dashboard e nunca sao causa de incidente
    if (/^(tmpfs|devtmpfs|udev|overlay|squashfs)$/.test(filesystem)) continue;
    if (/^\/(?:run|dev|sys|proc)/.test(mount)) continue;
    out.push({
      mount,
      filesystem,
      size_kb: Number(size) || 0,
      used_kb: Number(used) || 0,
      used_pct: Number(String(pct).replace('%', '')) || 0,
      inodes_used_pct: inodePct.get(mount) ?? null,
    });
  }
  return out;
}

function parseInodes(text) {
  const map = new Map();
  for (const line of text.split('\n').slice(1)) {
    const p = line.trim().split(/\s+/);
    if (p.length < 6) continue;
    map.set(p[5], Number(String(p[4]).replace('%', '')) || 0);
  }
  return map;
}

function parseProcesses(topMem, topCpu) {
  const byPid = new Map();
  for (const block of [topMem, topCpu]) {
    for (const line of String(block ?? '').split('\n')) {
      const p = line.trim().split(/\s+/);
      if (p.length < 6) continue;
      const pid = Number(p[0]);
      if (!Number.isFinite(pid) || byPid.has(pid)) continue;
      byPid.set(pid, {
        pid,
        user: p[1],
        cpu_pct: Number(p[2]) || 0,
        mem_pct: Number(p[3]) || 0,
        rss_kb: Number(p[4]) || 0,
        command: p.slice(5).join(' '),
      });
    }
  }
  return [...byPid.values()];
}

const round = (n) => Number(n.toFixed(1));

export function forgetSession(sessionId) {
  cpuPrev.delete(sessionId);
}
