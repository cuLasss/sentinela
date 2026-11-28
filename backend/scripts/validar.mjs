#!/usr/bin/env node
/**
 * Validacao com log de fora: roda o pipeline inteiro (o mesmo da demo) sobre
 * arquivos que NAO vieram do nosso gerador e imprime so numeros agregados —
 * nenhum IP, conta ou nome de maquina sai daqui, para o resultado poder ser
 * publicado sem publicar dado de ninguem.
 *
 *   node scripts/validar.mjs <arquivo> [<arquivo> ...]
 *
 * Usado com o dataset publico de pesquisa Loghub (OpenSSH_2k.log e Linux_2k.log,
 * github.com/logpai/loghub): baixe os arquivos e aponte para eles. Os arquivos
 * nao entram no repositorio.
 */

import { basename } from 'node:path';
import * as an from '../src/pipeline/analysis.js';

const files = process.argv.slice(2);
if (!files.length) {
  console.error('uso: node scripts/validar.mjs <arquivo> [<arquivo> ...]');
  process.exit(2);
}

const nf = new Intl.NumberFormat('pt-BR');
const a = an.create({ name: 'validacao', origin: 'cli' });
for (const f of files) await an.addServerFile(a, f, { owned: false });
const t0 = Date.now();
await an.run(a);
if (a.status !== 'ready') {
  console.error(`falhou: ${a.error}`);
  process.exit(1);
}
const o = an.overview(a);
const f = o.funnel;
const roles = f.actors_by_role ?? {};
const byRule = new Map();
for (const al of o.alerts) byRule.set(al.rule_id, (byRule.get(al.rule_id) ?? 0) + 1);

console.log(`arquivos: ${files.map((x) => basename(x)).join(', ')}`);
console.log(`linhas: ${nf.format(f.lines)} · registros com data: ${nf.format(f.records)} · em ${nf.format(Date.now() - t0)} ms`);
console.log(`eventos de seguranca: ${nf.format(f.security_events)}`);
// "suspeito" (entrou depois de errar, sem prova) so aparece quando existe: a linha
// publicada no README continua com o mesmo formato
console.log(`IPs vistos: ${nf.format(f.actors_total)} (atacante ${nf.format(roles.atacante ?? 0)} · ruido ${nf.format(roles.ruido ?? 0)} · invasor ${nf.format(roles.invasor ?? 0)}${roles.suspeito ? ` · suspeito ${nf.format(roles.suspeito)}` : ''} · legitimo ${nf.format(roles.legitimo ?? 0)})`);
console.log(`alertas: ${nf.format(o.alerts.length)}${byRule.size ? ` (${[...byRule].map(([k, v]) => `${k} ${v}`).join(', ')})` : ''}`);
console.log(`casos: ${o.cases.length}${o.cases.length ? ` (${o.cases.map((c) => `${c.title.replace(/\s·.*$/, '')} [${c.severity}]`).join('; ')})` : ''}`);
console.log(`veredito: ${o.assessment.verdict} / ${o.assessment.severity}`);
await an.remove(a.id);
process.exit(0);
