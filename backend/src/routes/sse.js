/**
 * SSE sem derrubar o servidor: cabecalhos, batimento e escrita que nunca toca
 * numa resposta ja encerrada. Escrever depois do fim emite 'error' na resposta —
 * sem ouvinte, esse erro mata o processo inteiro (todas as analises de todos).
 */

export function openSse(res, { beatMs = 15_000 } = {}) {
  res.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache, no-transform',
    Connection: 'keep-alive',
    'X-Accel-Buffering': 'no',
  });
  // cliente que cai no meio (aba fechada, rede ruim): nada a fazer, so nao morrer
  res.on('error', () => {});
  const alive = () => !res.writableEnded && !res.destroyed;
  // batimento: proxies derrubam conexao ociosa (laboratorio pausado, IA pensando)
  const beat = setInterval(() => {
    if (alive()) res.write(': ping\n\n');
    else clearInterval(beat);
  }, beatMs);
  const stop = () => clearInterval(beat);
  res.on('close', stop);
  res.on('finish', stop);
  return {
    alive,
    send(obj) {
      if (alive()) res.write(`data: ${JSON.stringify(obj)}\n\n`);
    },
  };
}
