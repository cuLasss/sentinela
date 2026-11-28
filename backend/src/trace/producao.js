/**
 * PRODUCAO — o que a linha entregou, extraido do mesmo trace.
 *
 * Ate aqui o pipeline so contava FALHA. Mas o operador tambem pergunta coisas
 * de chao de fabrica: "quantas pecas sairam?", "quais desenhos rodaram nas
 * ultimas 24 h?", "quanto foi refugo?". A resposta esta no log e nao estava
 * chegando na IA — o contexto falava so de erro.
 *
 * As linhas que carregam producao no trace do ISR:
 *
 *   Updating SerialNumber read to SrsInterface (StationId = 9465,
 *     SerialNumber = 9769734, PartNumber = 463579220, ShortCode = 7437,
 *     GAN = , ProductStatus = Delivered)          ← peca identificada
 *   Sending Pallet Released Message to SrsInterface (SerialNumber = N, ...)
 *                                                  ← peca LIBERADA (saiu)
 *   The result status for OpId: 326, ... analyzed is: Scrap   ← refugo
 *   Pallet Status Value [N] (EmptyPallet = [True], Rework = [False], ...)
 *                                                  ← classificacao do pallet
 *
 * CONTAGEM POR SERIAL DISTINTO, nao por linha. Um mesmo pallet aparece varias
 * vezes (retry, poll, ciclo fantasma reabrindo sobre a mesma peca) — contar
 * ocorrencia infla a producao justamente nas horas com falha, que e o pior
 * erro possivel: mostraria a linha "produzindo mais" quando estava quebrando.
 */

const RE = {
  identificada:
    /Updating SerialNumber read to SrsInterface \(StationId = (\d+), SerialNumber = (\d+), PartNumber = (\d+), ShortCode = ([^,]*), GAN = ([^,]*), ProductStatus = (\w+)/,
  liberada: /Sending Pallet Released Message to SrsInterface \(SerialNumber = (\d+)/,
  resultado: /The result status for OpId: (\d+), with value \[(\d+)\], analyzed is: (\w+)/,
  palletStatus: /Pallet Status Value \[\d+\] \(EmptyPallet = \[(\w+)\], Unrepair = \[(\w+)\], PalletMaster = \[(\w+)\], Rework = \[(\w+)\]/,
};

// teto de seguranca: um lote patologico nao pode estourar a memoria por causa
// de um Set de seriais. 200k cobre semanas de producao desta estacao.
const MAX_SERIAIS = 200_000;

const hora = (ts) => ts.slice(0, 13); // "2026-07-30T16"
const dia = (ts) => ts.slice(0, 10);

export function createProducao() {
  const seriais = new Map(); // serial -> { part, sc, status, liberado, ts }
  const porHora = new Map();
  const statusResultado = new Map(); // Scrap | Unworked | ...
  const pallet = { normal: 0, vazio: 0, rework: 0, unrepair: 0, master: 0 };
  let liberadasSemId = 0;
  let estourou = false;

  const bump = (m, k) => m.set(k, (m.get(k) ?? 0) + 1);

  return {
    feed(ev) {
      const m = ev.message;

      const id = RE.identificada.exec(m);
      if (id) {
        const [, estacao, serial, part, sc, gan, status] = id;
        if (!seriais.has(serial)) {
          if (seriais.size >= MAX_SERIAIS) estourou = true;
          else seriais.set(serial, { part, sc: sc.trim(), gan: gan.trim(), status, estacao, ts: ev.ts, liberado: false });
        }
        return;
      }

      const lib = RE.liberada.exec(m);
      if (lib) {
        const s = seriais.get(lib[1]);
        // liberacao e o marco de "saiu da estacao": e por ele que contamos
        if (s) {
          if (!s.liberado) {
            s.liberado = true;
            s.ts_saida = ev.ts;
            bump(porHora, hora(ev.ts));
          }
        } else liberadasSemId += 1; // liberou sem ter passado pela identificacao
        return;
      }

      const r = RE.resultado.exec(m);
      if (r) {
        bump(statusResultado, r[3]);
        return;
      }

      const p = RE.palletStatus.exec(m);
      if (p) {
        const [, vazio, unrepair, master, rework] = p;
        if (vazio === 'True') pallet.vazio += 1;
        else if (rework === 'True') pallet.rework += 1;
        else if (unrepair === 'True') pallet.unrepair += 1;
        else if (master === 'True') pallet.master += 1;
        else pallet.normal += 1;
      }
    },

    resultado() {
      const porPeca = new Map();
      let liberadas = 0;
      let primeiro = null;
      let ultimo = null;

      for (const s of seriais.values()) {
        const chave = `${s.part}|${s.sc}`;
        const p = porPeca.get(chave) ?? { part_number: s.part, short_code: s.sc, identificadas: 0, liberadas: 0 };
        p.identificadas += 1;
        if (s.liberado) {
          p.liberadas += 1;
          liberadas += 1;
          const t = s.ts_saida ?? s.ts;
          if (!primeiro || t < primeiro) primeiro = t;
          if (!ultimo || t > ultimo) ultimo = t;
        }
        porPeca.set(chave, p);
      }

      const horas = [...porHora.entries()].sort((a, b) => a[0].localeCompare(b[0]));
      const porDia = new Map();
      for (const [h, c] of horas) porDia.set(dia(h), (porDia.get(dia(h)) ?? 0) + c);

      // "em 24 h": a media so faz sentido sobre as horas em que a linha rodou;
      // dividir pelo intervalo total contaria as paradas como producao zero e
      // esconderia a vazao real.
      const ativas = horas.length;
      const totalHoras = horas.reduce((a, [, c]) => a + c, 0);

      return {
        seriais_distintos: seriais.size,
        liberadas,
        liberadas_sem_identificacao: liberadasSemId,
        truncado: estourou,
        primeiro,
        ultimo,
        pecas: [...porPeca.values()].sort((a, b) => b.liberadas - a.liberadas),
        por_dia: [...porDia.entries()].map(([d, total]) => ({ dia: d, total })).sort((a, b) => a.dia.localeCompare(b.dia)),
        por_hora: horas.map(([h, total]) => ({ hora: h, total })),
        horas_ativas: ativas,
        media_por_hora_ativa: ativas ? Number((totalHoras / ativas).toFixed(1)) : 0,
        pico_hora: horas.reduce((best, [h, c]) => (!best || c > best.total ? { hora: h, total: c } : best), null),
        status_resultado: Object.fromEntries(statusResultado),
        pallet,
      };
    },
  };
}

/** Bloco <producao> do contexto — o que deixa a IA responder sobre a linha. */
export function renderProducao(p) {
  if (!p || (!p.liberadas && !p.seriais_distintos)) return null;
  const n = (v) => Number(v ?? 0).toLocaleString('pt-BR');
  const dm = (d) => `${d.slice(8, 10)}/${d.slice(5, 7)}`;

  const linhas = [
    '<producao>',
    'O que a linha entregou nesta janela. Contado por SERIAL DISTINTO, nao por linha de log:',
    'um mesmo pallet reaparece em retry e em ciclo fantasma, e contar ocorrencia inflaria',
    'a producao justamente nas horas com falha.',
    '',
    `pecas identificadas (serial distinto): ${n(p.seriais_distintos)}`,
    `pecas LIBERADAS (sairam da estacao): ${n(p.liberadas)}`,
  ];
  if (p.liberadas_sem_identificacao) linhas.push(`liberacoes sem identificacao previa: ${n(p.liberadas_sem_identificacao)}`);
  if (p.primeiro) linhas.push(`primeira saida ${p.primeiro.replace('T', ' ').slice(0, 19)} · ultima ${p.ultimo.replace('T', ' ').slice(0, 19)}`);
  linhas.push(`vazao: ${n(p.media_por_hora_ativa)} pecas/hora nas ${n(p.horas_ativas)} horas com producao`);
  if (p.pico_hora) linhas.push(`pico: ${n(p.pico_hora.total)} pecas em ${p.pico_hora.hora.replace('T', ' ')}h`);

  if (p.pecas?.length) {
    linhas.push('', 'por desenho (PartNumber · ShortCode) — liberadas / identificadas:');
    for (const x of p.pecas.slice(0, 12)) {
      linhas.push(`  ${x.part_number}${x.short_code ? ` · SC ${x.short_code}` : ''} — ${n(x.liberadas)} / ${n(x.identificadas)}`);
    }
    if (p.pecas.length > 12) linhas.push(`  ... mais ${p.pecas.length - 12} desenhos`);
  }

  if (p.por_dia?.length) {
    linhas.push('', 'por dia:');
    for (const d of p.por_dia) linhas.push(`  ${dm(d.dia)} — ${n(d.total)} pecas`);
  }

  const st = Object.entries(p.status_resultado ?? {});
  if (st.length) linhas.push('', `status de operacao registrados: ${st.map(([k, v]) => `${k} ${n(v)}`).join(' · ')}`);

  const pl = p.pallet ?? {};
  linhas.push(
    `pallets por tipo: normal ${n(pl.normal)} · vazio ${n(pl.vazio)} · rework ${n(pl.rework)} · unrepair ${n(pl.unrepair)} · master ${n(pl.master)}`,
  );
  linhas.push('Numeros CONTADOS EM CODIGO sobre o lote inteiro. Sao exatos.', '</producao>');
  return linhas.join('\n');
}
