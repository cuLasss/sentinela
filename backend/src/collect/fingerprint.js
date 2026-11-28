import { runProbes } from '../ssh/exec.js';

/**
 * Fingerprint da maquina — roda UMA vez por conexao.
 *
 * Dois motivos pra separar isso das metricas: (1) e caro (systemctl, ss, du) e a
 * VPS de teste tem 1 vCPU; (2) e o bloco ESTAVEL do prompt. Como nao muda entre
 * as perguntas do usuario, ele fica antes do cache breakpoint e as perguntas
 * seguintes do chat leem do cache em vez de reprocessar tudo.
 */

const PROBES = {
  hostname: 'hostname -f || hostname',
  os_release: 'cat /etc/os-release',
  kernel: 'uname -r',
  arch: 'uname -m',
  uptime_s: 'cut -d. -f1 /proc/uptime',
  cpu_count: 'nproc',
  timezone: 'timedatectl show -p Timezone --value || cat /etc/timezone',
  utc_offset: 'date +%z',
  virt: 'systemd-detect-virt || echo none',
  // capabilities: o que existe determina quais fontes de log sao possiveis
  bins: [
    'for b in systemctl journalctl docker podman nginx apache2 httpd mysql psql',
    'redis-server fail2ban-client ufw firewalld kubectl; do',
    'command -v $b >/dev/null 2>&1 && echo $b; done',
  ].join(' '),
  services: 'systemctl list-units --type=service --state=running --no-pager --no-legend | awk \'{print $1}\'',
  failed: 'systemctl list-units --state=failed --no-pager --no-legend | awk \'{print $2}\'',
  ports: 'ss -tulpnH 2>/dev/null || netstat -tulpn 2>/dev/null | tail -n +3',
};

export async function collectFingerprint(session) {
  const r = await runProbes(session, PROBES, { timeoutMs: 45000 });

  const os = parseKeyValue(r.os_release ?? '');
  const bins = new Set(
    (r.bins ?? '')
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean)
  );

  const fp = {
    host: session.target.host,
    hostname: (r.hostname ?? '').trim() || session.target.host,
    os: unquote(os.PRETTY_NAME ?? os.NAME ?? 'desconhecido'),
    os_id: unquote(os.ID ?? 'unknown'),
    kernel: (r.kernel ?? '').trim(),
    arch: (r.arch ?? '').trim(),
    cpu_count: toInt(r.cpu_count, 1),
    uptime_s: toInt(r.uptime_s, 0),
    timezone: (r.timezone ?? '').trim() || 'UTC',
    utc_offset_min: parseOffset((r.utc_offset ?? '').trim()),
    virtualization: (r.virt ?? '').trim() || null,
    capabilities: {
      systemd: bins.has('systemctl'),
      journald: bins.has('journalctl'),
      docker: bins.has('docker'),
      podman: bins.has('podman'),
      nginx: bins.has('nginx'),
      apache: bins.has('apache2') || bins.has('httpd'),
      mysql: bins.has('mysql'),
      postgres: bins.has('psql'),
      redis: bins.has('redis-server'),
      fail2ban: bins.has('fail2ban-client'),
      firewall: bins.has('ufw') || bins.has('firewalld'),
      kubernetes: bins.has('kubectl'),
    },
    services_running: lines(r.services).map((s) => s.replace(/\.service$/, '')),
    units_failed: lines(r.failed),
    listening_ports: parsePorts(r.ports ?? ''),
  };

  session.fingerprint = fp;
  return fp;
}

function parseKeyValue(text) {
  const out = {};
  for (const line of text.split('\n')) {
    const eq = line.indexOf('=');
    if (eq > 0) out[line.slice(0, eq).trim()] = line.slice(eq + 1).trim();
  }
  return out;
}

const unquote = (s) => String(s).replace(/^["']|["']$/g, '');
const lines = (s) =>
  String(s ?? '')
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);
const toInt = (s, d) => {
  const n = parseInt(String(s ?? '').trim(), 10);
  return Number.isFinite(n) ? n : d;
};

function parseOffset(z) {
  const m = /^([+-])(\d{2})(\d{2})$/.exec(z);
  if (!m) return 0;
  const mins = Number(m[2]) * 60 + Number(m[3]);
  return m[1] === '-' ? -mins : mins;
}

function parsePorts(text) {
  const out = [];
  const seen = new Set();
  for (const line of lines(text)) {
    const proto = /^tcp/i.test(line) ? 'tcp' : /^udp/i.test(line) ? 'udp' : null;
    if (!proto) continue;
    // pega o ultimo ":<numero>" do campo de endereco local
    const addr = line.split(/\s+/).find((f) => /:\d+$/.test(f) && !/^users:/.test(f));
    if (!addr) continue;
    const port = Number(addr.slice(addr.lastIndexOf(':') + 1));
    if (!Number.isFinite(port)) continue;
    const proc = /"([^"]+)"/.exec(line)?.[1] ?? null;
    const key = `${proto}:${port}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ port, proto, process: proc });
  }
  return out.sort((a, b) => a.port - b.port);
}
