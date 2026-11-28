/**
 * PERGUNTAS SUGERIDAS — geradas do contexto real, nao de uma lista fixa.
 *
 * Uma lista fixa ("qual a causa raiz?") envelhece mal: num lote sem ciclo
 * fantasma ela pergunta sobre ciclo fantasma; num lote sem anomalia ela
 * pergunta sobre anomalia. Pior, ensina o operador a fazer perguntas genericas.
 *
 * Aqui cada sugestao so aparece se o dado que ela investiga EXISTE, e cita o
 * numero — entao a pergunta ja carrega metade da resposta e o operador aprende
 * o que o sistema sabe. As perguntas sao ordenadas do achado mais forte para o
 * mais fraco, que e a ordem em que um investigador perguntaria.
 */

const n = (v) => Number(v ?? 0).toLocaleString('pt-BR');

export function sugerirPerguntas(ctx, { max = 8 } = {}) {
  if (!ctx) return [];
  const f = ctx.funnel ?? {};
  const hs = f.handshake;
  const modos = ctx.failure_modes ?? [];
  const anomalias = ctx.anomalies ?? [];
  const topo = ctx.topology;
  const sev = f.by_severity ?? {};
  const prod = ctx.producao;
  const out = [];

  // Producao primeiro: e a pergunta que o pessoal de chao de fabrica faz antes
  // de perguntar sobre falha — "quanto saiu?" vem antes de "por que quebrou?".
  if (prod?.liberadas > 0) {
    const dias = prod.por_dia ?? [];
    const ultimo = dias[dias.length - 1];
    out.push({
      etiqueta: 'produção',
      texto: `Quantas pecas a linha entregou neste lote e quais desenhos rodaram? Compare os ${n(prod.liberadas)} liberados por PartNumber e diga qual dominou.`,
    });
    if (ultimo) {
      out.push({
        etiqueta: 'produção 24h',
        texto: `No dia ${ultimo.dia.slice(8, 10)}/${ultimo.dia.slice(5, 7)} sairam ${n(ultimo.total)} pecas. Como isso se compara com os outros dias do lote, e o que explica a diferenca?`,
      });
    }
    const scrap = prod.status_resultado?.Scrap;
    if (scrap) {
      out.push({
        etiqueta: 'refugo',
        texto: `Foram ${n(scrap)} operacoes com status Scrap contra ${n(prod.liberadas)} pecas liberadas. As falhas do lote explicam esse refugo ou sao coisas separadas?`,
      });
    }
  }

  // 1. o achado que separa: quando ha uma condicao com taxa de falha discrepante
  if (hs?.ghosts > 0) {
    const taxaF = hs.ghosts ? Math.round((hs.ghosts_failed / hs.ghosts) * 100) : 0;
    const taxaL = hs.clean ? Math.round((hs.clean_failed / hs.clean) * 100) : 0;
    out.push({
      etiqueta: 'causa raiz',
      texto: `${n(hs.ghosts_failed)} de ${n(hs.ghosts)} ciclos fantasma falharam (${taxaF}%) contra ${taxaL}% dos ciclos limpos. Isso prova que a causa esta no handshake e nao no dispositivo? O que enfraqueceria essa conclusao?`,
    });
    out.push({
      etiqueta: 'resolução',
      texto: 'Como corrigir isso na pratica — no PLC, no ISR, ou nos dois? Liste as acoes em ordem de risco, dizendo qual evidencia motiva cada uma e o que pode quebrar.',
    });
  }

  // 2. o modo dominante, com o numero na pergunta
  const dom = modos[0];
  if (dom) {
    const rotulo = dom.key.replace(/^(passo|erro):/, '');
    out.push({
      etiqueta: 'modo dominante',
      texto: `O modo "${rotulo.slice(0, 70)}" responde por ${n(dom.count)} das ${n(f.by_verdict?.falha)} sessoes com falha. Reconstrua o mecanismo passo a passo pela sessao ${dom.representative}, citando os event_id.`,
    });
  }

  // 3. severidade: o caso que nao se recuperou e o mais grave do lote
  if (sev.critica > 0) {
    out.push({
      etiqueta: 'impacto',
      texto: `${n(sev.critica)} sessao(oes) falhou sem liberar o pallet e ${n(sev.alta)} se recuperaram no retry. O que houve de diferente na que nao se recuperou?`,
    });
  }

  // 4. o que mudou no periodo
  if (anomalias.length) {
    const a = anomalias[0];
    out.push({
      etiqueta: 'anomalia',
      texto: `"${(a.signature ?? '').slice(0, 60)}" nao existia no primeiro dia e apareceu ${n(a.count)} vezes depois. O que mudou no ambiente entre os dois periodos?`,
    });
  }

  // 5. correlacao entre sistemas: a aresta quente do grafo
  const quente = (topo?.edges ?? []).filter((e) => e.events >= 50 && e.errors > 0)[0];
  if (quente) {
    const nome = new Map((topo.nodes ?? []).map((x) => [x.id, x.label]));
    out.push({
      etiqueta: 'correlação',
      texto: `A aresta ${nome.get(quente.from) ?? quente.from} → ${nome.get(quente.to) ?? quente.to} tem ${Math.round((quente.errors / quente.events) * 100)}% de erro enquanto as outras estao proximas de zero. O que isso descarta como causa?`,
    });
  }

  // 6. checagem contra a especificacao
  if (ctx.environment?.description) {
    out.push({
      etiqueta: 'protocolo',
      texto: 'Comparando com o ciclo especificado no TDS: em que passo o comportamento observado se afasta do documentado, e onde ele esta correto?',
    });
  }

  // 7. o que o lote NAO responde — a pergunta que evita conclusao apressada
  out.push({
    etiqueta: 'lacunas',
    texto: 'O que este lote NAO permite concluir? Liste as lacunas e, para cada uma, que dado seria preciso coletar.',
  });

  return out.slice(0, max);
}
