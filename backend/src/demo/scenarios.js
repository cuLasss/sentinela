/**
 * CENARIOS DE DEMONSTRACAO — logs 100% sinteticos, gerados por nos.
 *
 * Nenhum dado real de terceiros: IPs das faixas reservadas para documentacao
 * (RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) e redes privadas,
 * hosts e usuarios ficticios. O botao "Abrir demonstracao" roda o pipeline
 * INTEIRO sobre estes arquivos a cada clique — nada e pre-calculado.
 */

import { existsSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

const SAMPLES = process.env.SENTINELA_SAMPLES ?? fileURLToPath(new URL('../../../samples/', import.meta.url));

export const SCENARIOS = [
  {
    id: 'servidor-web-comprometido',
    title: 'Servidor web comprometido',
    summary: 'Três dias de logs de um servidor Linux com site público: tráfego normal, robôs de busca, varreduras da internet e, escondido no meio, um ataque que deu certo.',
    files: ['cenario-web01/auth.log', 'cenario-web01/access.log'],
    lines: 1_019_026,
  },
  {
    id: 'invasao-pelo-site',
    title: 'Invasão pelo site (portal de matrículas)',
    summary: 'Dois dias de um portal escolar: um "documento" da matrícula que era um script, comandos pelo navegador, um agendamento que não para e os documentos dos alunos levados pelo próprio site.',
    files: ['cenario-portal/access.log', 'cenario-portal/auth.log', 'cenario-portal/syslog'],
    lines: 129_924,
  },
  {
    id: 'servidor-web-rapido',
    title: 'Servidor web comprometido (versão rápida)',
    summary: 'O mesmo ataque, com menos tráfego em volta: cerca de 50 mil linhas, resultado em poucos segundos.',
    files: ['cenario-web01-rapido/auth.log', 'cenario-web01-rapido/access.log'],
    lines: 52_927,
  },
  {
    id: 'forca-bruta-ssh',
    title: 'Força bruta SSH (amostra curta)',
    summary: '45 linhas de auth.log: tentativas em sequência, login aceito e as ações do invasor logo depois.',
    files: ['ssh-bruteforce.log'],
    lines: 45,
  },
];

export function listScenarios() {
  return SCENARIOS.map((s) => {
    const paths = s.files.map((f) => join(SAMPLES, f));
    const available = paths.every((p) => existsSync(p));
    return {
      id: s.id,
      title: s.title,
      summary: s.summary,
      available,
      bytes: available ? paths.reduce((sum, p) => sum + statSync(p).size, 0) : 0,
      // os cenarios sao deterministicos: o gerador sempre escreve estas linhas
      lines: s.lines ?? null,
      files: s.files.map((f) => f.split('/').pop()),
    };
  });
}

export function scenarioPaths(id) {
  const s = SCENARIOS.find((x) => x.id === id);
  if (!s) throw new Error(`Cenário ${id} não existe`);
  const paths = s.files.map((f) => join(SAMPLES, f));
  const missing = paths.filter((p) => !existsSync(p));
  if (missing.length) throw new Error(`Cenário ${id} não foi gerado neste servidor (rode: npm run cenario)`);
  return { scenario: s, paths };
}
