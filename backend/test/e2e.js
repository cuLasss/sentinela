/**
 * Teste end-to-end contra um servidor real.
 * Roda todo o pipeline menos a chamada ao modelo (essa depende da chave do usuario).
 *
 *   H=ip U=root P=senha node test/e2e.js
 *   H=ip U=root K=/caminho/da/chave node test/e2e.js
 */
import { readFileSync } from 'node:fs';
import * as pool from '../src/ssh/pool.js';
import { collectFingerprint } from '../src/collect/fingerprint.js';
import { discoverSources } from '../src/collect/logs.js';
import { collectMetrics } from '../src/collect/metrics.js';
import { buildBundle, renderForPrompt } from '../src/reduce/bundle.js';

const t0 = Date.now();
const lap = (label) => console.log(`  [${String(Date.now() - t0).padStart(6)}ms] ${label}`);
const h1 = (s) => console.log(`\n${'='.repeat(64)}\n${s}\n${'='.repeat(64)}`);

const session = await pool.connect({
  host: process.env.H,
  port: Number(process.env.PORT ?? 22),
  username: process.env.U,
  password: process.env.P,
  privateKey: process.env.K ? readFileSync(process.env.K) : undefined,
  passphrase: process.env.KP,
});
lap('conectado');

h1('1. FINGERPRINT');
const fp = await collectFingerprint(session);
lap('fingerprint');
console.log(`  ${fp.hostname} — ${fp.os}`);
console.log(`  kernel ${fp.kernel} ${fp.arch} | ${fp.cpu_count} cpu | up ${Math.floor(fp.uptime_s / 86400)}d`);
console.log(`  tz ${fp.timezone} (offset ${fp.utc_offset_min}min) | virt ${fp.virtualization}`);
console.log(`  capacidades: ${Object.entries(fp.capabilities).filter(([, v]) => v).map(([k]) => k).join(', ')}`);
console.log(`  units falhadas: ${fp.units_failed.join(', ') || '(nenhuma)'}`);
console.log(`  portas: ${fp.listening_ports.map((p) => `${p.port}${p.process ? `/${p.process}` : ''}`).join(' ')}`);

h1('2. DESCOBERTA DE FONTES');
const sources = await discoverSources(session);
lap('fontes');
for (const s of sources) {
  const extra = s.units ? ` (${s.units.length} units)` : s.bytes ? ` (${(s.bytes / 1024).toFixed(0)} KB)` : '';
  console.log(`  ${s.kind.padEnd(9)} ${s.id}${extra}`);
}

h1('3. METRICAS');
await collectMetrics(session); // primeira leitura: sem delta de CPU ainda
await new Promise((r) => setTimeout(r, 1200));
const m = await collectMetrics(session);
lap('metricas (2 leituras p/ delta de cpu)');
console.log(`  mem ${m.mem_used_pct}% (${Math.round(m.mem_available_kb / 1024)} MB livres de ${Math.round(m.mem_total_kb / 1024)} MB)`);
console.log(`  swap ${Math.round(m.swap_used_kb / 1024)} MB de ${Math.round(m.swap_total_kb / 1024)} MB`);
console.log(`  load ${m.load.join(' ')} | cpu ${m.cpu_used_pct}%`);
for (const d of m.disks) console.log(`  disco ${d.mount} ${d.used_pct}% (inodes ${d.inodes_used_pct}%)`);
console.log(`  top: ${m.top_processes.slice(0, 3).map((p) => `${p.command}(${p.mem_pct}%)`).join(' ')}`);

h1('4. BUNDLE — ultimas 6 horas, com baseline');
const to = new Date();
const from = new Date(to.getTime() - 6 * 3600_000);
const bundle = await buildBundle(session, { from, to, requestedByUser: 'ultimas 6 horas' });
lap('bundle completo');

console.log(`  linhas lidas:      ${bundle.reduction.total_lines_scanned}`);
console.log(`  eventos de saida:  ${bundle.reduction.total_events_out}`);
console.log(`  COMPRESSAO:        ${bundle.reduction.compression_ratio}x`);
for (const n of bundle.reduction.notes) console.log(`  aviso: ${n}`);
console.log('\n  por fonte:');
for (const s of bundle.sources) {
  console.log(`    ${s.id.padEnd(34)} ${String(s.lines_scanned).padStart(6)} -> ${String(s.lines_kept).padStart(4)}` +
    `${s.truncated ? '  [TRUNCADA]' : ''}${s.error ? `  [ERRO: ${s.error}]` : ''}`);
}

h1('5. TOP EVENTOS (por novidade vs baseline)');
const novos = bundle.events.filter((e) => e.baseline_count === 0);
console.log(`  ${novos.length} de ${bundle.events.length} eventos sao NOVOS (ausentes no baseline)\n`);
for (const e of [...bundle.events].sort((a, b) => (b.novelty ?? 0) - (a.novelty ?? 0)).slice(0, 12)) {
  console.log(`  ${e.severity.toUpperCase().padEnd(7)} x${String(e.count).padEnd(4)} base=${String(e.baseline_count).padEnd(4)} nov=${e.novelty}`);
  console.log(`    sig: ${e.signature.slice(0, 100)}`);
}

h1('6. PROMPT FINAL');
const { stable, volatile } = renderForPrompt(bundle);
console.log(`  bloco estavel (cacheado): ${stable.length} chars ~${Math.round(stable.length / 3.5)} tokens`);
console.log(`  bloco volatil:            ${volatile.length} chars ~${Math.round(volatile.length / 3.5)} tokens`);
console.log(`  TOTAL:                    ~${Math.round((stable.length + volatile.length) / 3.5)} tokens\n`);
console.log(stable.split('\n').slice(0, 12).join('\n'));
console.log('  ...');
console.log(volatile.split('\n').slice(-18).join('\n'));

lap('FIM');
session.close();
process.exit(0);
