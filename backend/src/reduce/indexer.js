/**
 * Índice do incidente — a camada que transforma log em resposta.
 *
 * Por que existe: agrupar por assinatura responde bem "o que quebrou", mas
 * responde mal "quantos". Perguntar a um modelo "quantos visitantes entraram
 * hoje" com 583 linhas no contexto é pedir para ele contar de cabeça — ele erra,
 * e erra com confiança. Contagem é trabalho de código.
 *
 * Então o bundle passa a levar duas coisas com papéis distintos:
 *
 *   índice     números exatos, pré-calculados, pequenos  → responde "quantos/quais"
 *   evidência  eventos agrupados e ranqueados            → responde "o que/por quê"
 *
 * É a mesma ideia de um índice de banco: a tabela continua com milhares de
 * linhas, mas a pergunta agregada não varre a tabela.
 *
 * O índice é calculado sobre os eventos NORMALIZADOS (antes do agrupamento por
 * assinatura), porque agrupar já perde a cardinalidade que a contagem precisa.
 */

const bucketKey = (iso, minutos) => {
  const t = new Date(iso).getTime();
  const ms = minutos * 60_000;
  return new Date(Math.floor(t / ms) * ms).toISOString();
};

const inc = (map, k, delta = 1) => {
  if (k == null || k === '') return;
  map.set(k, (map.get(k) ?? 0) + delta);
};

const topo = (map, n = 20) =>
  [...map.entries()].sort((a, b) => b[1] - a[1]).slice(0, n).map(([valor, contagem]) => ({ valor, contagem }));

const percentil = (arr, p) => {
  if (!arr.length) return null;
  const s = [...arr].sort((a, b) => a - b);
  return Math.round(s[Math.min(s.length - 1, Math.floor((p / 100) * s.length))]);
};

const GRAVE = new Set(['emerg', 'alert', 'crit', 'err']);

/**
 * @param {Array} events eventos normalizados (não agrupados)
 * @param {{from: Date, to: Date}} janela
 */
export function buildIndex(todosEventos, { from, to, cobertura = [] }) {
  // Amostras de fonte agregada remotamente sao evidencia, nao contabilidade: os
  // numeros dessas fontes entram por mesclarAgregado(), ja cobrindo 100% do
  // arquivo. Conta-las aqui seria somar duas vezes o mesmo dado.
  const events = todosEventos.filter((e) => !e._amostra);

  const spanMin = Math.max(1, (to - from) / 60_000);
  const passo = spanMin <= 30 ? 1 : spanMin <= 180 ? 5 : spanMin <= 1440 ? 15 : 60;

  const visitantes = new Map(); // ip -> agregado
  const sessoes = new Map(); // sessionId -> agregado
  const rotas = new Map(); // route -> agregado
  const baldes = new Map(); // instante -> contagens
  const porTipo = new Map();
  const porUnidade = new Map();
  const porSeveridade = new Map();
  const usuarios = new Map();
  const correlacoes = new Set();

  for (const e of events) {
    inc(porSeveridade, e.severity);
    inc(porTipo, e.event_type ?? '(não classificado)');
    inc(porUnidade, e.unit);
    if (e.user) inc(usuarios, e.user);
    if (e.correlation_id) correlacoes.add(e.correlation_id);

    const grave = GRAVE.has(e.severity);

    // --- balde temporal: a forma da janela, não o conteúdo ---
    const bk = bucketKey(e.ts, passo);
    const b = baldes.get(bk) ?? { t: bk, total: 0, graves: 0 };
    b.total++;
    if (grave) b.graves++;
    baldes.set(bk, b);

    // --- visitante por IP ---
    if (e.ip) {
      const v = visitantes.get(e.ip) ?? {
        ip: e.ip, eventos: 0, graves: 0, primeiro: e.ts, ultimo: e.ts,
        sessoes: new Set(), rotas: new Set(),
      };
      v.eventos++;
      if (grave) v.graves++;
      if (e.ts < v.primeiro) v.primeiro = e.ts;
      if (e.ts > v.ultimo) v.ultimo = e.ts;
      if (e.session_id) v.sessoes.add(e.session_id);
      if (e.route) v.rotas.add(e.route);
      visitantes.set(e.ip, v);
    }

    // --- sessão ---
    if (e.session_id) {
      const s = sessoes.get(e.session_id) ?? {
        id: e.session_id, eventos: 0, graves: 0, inicio: e.ts, fim: e.ts,
        ip: e.ip ?? null, rotas: new Set(),
      };
      s.eventos++;
      if (grave) s.graves++;
      if (e.ts < s.inicio) s.inicio = e.ts;
      if (e.ts > s.fim) s.fim = e.ts;
      if (!s.ip && e.ip) s.ip = e.ip;
      if (e.route) s.rotas.add(e.route);
      sessoes.set(e.session_id, s);
    }

    // --- rota ---
    if (e.route) {
      const r = rotas.get(e.route) ?? {
        rota: e.route, chamadas: 0, erros: 0, status: {}, duracoes: [],
      };
      r.chamadas++;
      if (grave) r.erros++;
      if (e.status != null) r.status[e.status] = (r.status[e.status] ?? 0) + 1;
      if (Number.isFinite(e.duration_ms)) r.duracoes.push(e.duration_ms);
      rotas.set(e.route, r);
    }
  }

  const listaVisitantes = [...visitantes.values()]
    .map((v) => ({
      ip: v.ip,
      eventos: v.eventos,
      graves: v.graves,
      sessoes: v.sessoes.size,
      rotas: v.rotas.size,
      primeiro: v.primeiro,
      ultimo: v.ultimo,
      duracao_s: Math.round((new Date(v.ultimo) - new Date(v.primeiro)) / 1000),
    }))
    .sort((a, b) => b.eventos - a.eventos);

  const listaSessoes = [...sessoes.values()]
    .map((s) => ({
      id: s.id,
      ip: s.ip,
      eventos: s.eventos,
      graves: s.graves,
      rotas: s.rotas.size,
      inicio: s.inicio,
      fim: s.fim,
      duracao_s: Math.round((new Date(s.fim) - new Date(s.inicio)) / 1000),
    }))
    .sort((a, b) => (a.inicio < b.inicio ? -1 : 1));

  const listaRotas = [...rotas.values()]
    .map((r) => ({
      rota: r.rota,
      chamadas: r.chamadas,
      erros: r.erros,
      status: r.status,
      p50_ms: percentil(r.duracoes, 50),
      p95_ms: percentil(r.duracoes, 95),
      max_ms: r.duracoes.length ? Math.round(Math.max(...r.duracoes)) : null,
    }))
    .sort((a, b) => b.erros - a.erros || b.chamadas - a.chamadas);

  return {
    janela: { de: from.toISOString(), ate: to.toISOString(), minutos: Math.round(spanMin) },

    // Estes números são EXATOS e contados em código. O modelo deve citá-los como
    // fato, nunca recontar a partir da evidência (que é amostrada e agrupada).
    totais: {
      eventos: events.length,
      graves: events.filter((e) => GRAVE.has(e.severity)).length,
      visitantes: listaVisitantes.length,
      sessoes: listaSessoes.length,
      rotas: listaRotas.length,
      correlacoes: correlacoes.size,
      usuarios: usuarios.size,
    },

    visitantes: listaVisitantes.slice(0, 50),
    sessoes: listaSessoes.slice(0, 50),
    rotas: listaRotas.slice(0, 30),

    // forma da janela: onde o volume se concentra e onde os graves aparecem
    linha_do_tempo: [...baldes.values()].sort((a, b) => (a.t < b.t ? -1 : 1)),
    passo_min: passo,

    severidades: Object.fromEntries([...porSeveridade.entries()].sort((a, b) => b[1] - a[1])),
    tipos: topo(porTipo, 20),
    unidades: topo(porUnidade, 20),
    usuarios: topo(usuarios, 20),

    // Cobertura por fonte, sempre presente. O cabecalho do <indice> muda de tom
    // conforme isto: com cobertura total ele afirma exatidao; com fonte truncada
    // ele diz que os totais sao PISOS. Numero exato e numero-piso levam a decisoes
    // diferentes, e o modelo nao tem como distinguir sozinho.
    cobertura,

    // truncamentos declarados: o modelo precisa saber quando a lista não é a conta
    truncado: {
      visitantes: Math.max(0, listaVisitantes.length - 50),
      sessoes: Math.max(0, listaSessoes.length - 50),
      rotas: Math.max(0, listaRotas.length - 30),
    },
  };
}

/**
 * Funde um agregado calculado REMOTAMENTE (awk no host) dentro do índice.
 *
 * Existe porque arquivo grande não pode vir para o Node: medido, um access log de
 * 10 milhões de linhas só cabia se o host agregasse e mandasse 17 KB. Mas o índice
 * precisa ser um só — o modelo não deve receber "duas contabilidades", uma local e
 * uma remota, e ter que somar de cabeça.
 *
 * Cada dimensão soma; nenhuma sobrescreve. E a cobertura fica registrada por fonte,
 * porque um número exato sobre 100% do arquivo e um número exato sobre a cauda são
 * coisas diferentes e o modelo precisa saber qual recebeu.
 */
export function mesclarAgregado(ix, agg, { sourceId, minutosLocal = 0 } = {}) {
  const T = agg.totais ?? {};
  const dentro = T.dentro ?? 0;

  ix.totais.eventos += dentro;
  ix.totais.graves += T.erros ?? 0;

  // as chaves de tempo do awk vêm na hora local do log; normaliza para UTC
  const paraUTC = (k) => {
    const iso = `${k.slice(0, 4)}-${k.slice(4, 6)}-${k.slice(6, 8)}T${k.slice(8, 10)}:${k.slice(10, 12)}:00Z`;
    return new Date(new Date(iso).getTime() - minutosLocal * 60_000).toISOString();
  };

  const porIP = new Map(ix.visitantes.map((v) => [v.ip, v]));
  for (const v of agg.ips ?? []) {
    const at = porIP.get(v.ip);
    if (at) {
      at.eventos += v.eventos;
      at.graves += v.erros;
    } else {
      const novo = {
        ip: v.ip,
        eventos: v.eventos,
        graves: v.erros,
        sessoes: 0,
        rotas: 0,
        primeiro: paraUTC(v.primeiro),
        ultimo: paraUTC(v.ultimo),
        duracao_s: 0,
      };
      novo.duracao_s = Math.max(0, Math.round((new Date(novo.ultimo) - new Date(novo.primeiro)) / 1000));
      ix.visitantes.push(novo);
      porIP.set(v.ip, novo);
    }
  }
  // Reordena e recorta DEPOIS de fundir. A lista ja chegava cortada em 50; somar
  // por cima dela sem recortar de novo fazia a lista crescer sem limite e podia
  // mostrar um visitante fraco no lugar de um forte que veio do agregado.
  ix.visitantes.sort((a, b) => b.eventos - a.eventos);
  ix.totais.visitantes = porIP.size;
  ix.truncado.visitantes = Math.max(0, porIP.size - 50);
  ix.visitantes = ix.visitantes.slice(0, 50);

  const porRota = new Map(ix.rotas.map((r) => [r.rota, r]));
  for (const r of agg.rotas ?? []) {
    const at = porRota.get(r.rota);
    if (at) {
      at.chamadas += r.chamadas;
      at.erros += r.erros;
      for (const [st, n] of Object.entries(r.status ?? {})) at.status[st] = (at.status[st] ?? 0) + n;
      at.max_ms = Math.max(at.max_ms ?? 0, r.max_ms ?? 0);
      // percentil do agregado cobre o arquivo inteiro; o local, um punhado de
      // linhas. Sobrescrever e o certo — mediar os dois inventaria um numero
      // que nao corresponde a nenhuma medicao.
      at.p50_ms = r.p50_ms;
      at.p95_ms = r.p95_ms;
      at.p99_ms = r.p99_ms;
      at.media_ms = r.media_ms;
    } else {
      porRota.set(r.rota, r);
      ix.rotas.push(r);
    }
  }
  ix.rotas.sort((a, b) => b.erros - a.erros || b.chamadas - a.chamadas);
  ix.totais.rotas = porRota.size;
  ix.truncado.rotas = Math.max(0, porRota.size - 30);
  ix.rotas = ix.rotas.slice(0, 30);

  const porMin = new Map(ix.linha_do_tempo.map((b) => [b.t, b]));
  for (const v of agg.volume ?? []) {
    const t = paraUTC(v.min);
    const at = porMin.get(t);
    if (at) {
      at.total += v.total;
      at.graves += v.erros;
    } else {
      const novo = { t, total: v.total, graves: v.erros };
      porMin.set(t, novo);
      ix.linha_do_tempo.push(novo);
    }
  }
  ix.linha_do_tempo.sort((a, b) => (a.t < b.t ? -1 : 1));

  // status HTTP vira severidade com o mesmo critério do coletor local
  for (const [st, n] of Object.entries(agg.status ?? {})) {
    const cod = Number(st);
    const sev = cod >= 500 ? 'err' : cod === 429 || cod === 401 || cod === 403 ? 'warning' : cod >= 400 ? 'notice' : 'info';
    ix.severidades[sev] = (ix.severidades[sev] ?? 0) + n;
  }

  // enriquece a entrada que buildIndex ja criou para esta fonte, em vez de somar
  // uma segunda linha de cobertura para o mesmo arquivo
  const c = (ix.cobertura ??= []).find((x) => x.fonte === sourceId);
  const dados = {
    fonte: sourceId,
    metodo: 'agregado no servidor',
    linhas_lidas: T.lidas ?? 0,
    linhas_total: T.lidas ?? 0,
    linhas_na_janela: dentro,
    completa: true,
    malformadas: T.malformadas ?? 0,
    teto_ip_estourado: (T.ip_estourou ?? 0) > 0,
    teto_rota_estourado: (T.rota_estourou ?? 0) > 0,
  };
  if (c) Object.assign(c, dados);
  else ix.cobertura.push(dados);

  return ix;
}

/** Serializa o índice para o prompt: compacto, tabular, sem JSON. */
export function renderIndex(ix) {
  const L = [];
  const t = ix.totais;

  const parciais = (ix.cobertura ?? []).filter((c) => c.completa === false);
  const completo = parciais.length === 0;

  L.push('<indice>');
  if (completo) {
    L.push('Números abaixo são CONTADOS EM CÓDIGO sobre TODOS os eventos da janela.');
    L.push('São exatos. Cite-os diretamente; não reconte a partir de <eventos>, que é amostra agrupada.');
  } else {
    L.push('Números abaixo são CONTADOS EM CÓDIGO sobre os eventos EFETIVAMENTE LIDOS.');
    L.push(
      `ATENCAO: ${parciais.length} fonte(s) nao foi(ram) lida(s) por inteiro. ` +
        'Estes totais sao PISOS, nao censos — o valor real e IGUAL OU MAIOR. ' +
        'Diga isso ao operador quando citar qualquer total; nunca apresente um piso como numero exato.'
    );
    for (const c of parciais) {
      L.push(`  ${c.fonte}: ${(c.linhas_lidas ?? 0).toLocaleString('pt-BR')} de ${(c.linhas_total ?? 0).toLocaleString('pt-BR')} linhas${c.nota ? ` — ${c.nota}` : ''}`);
    }
  }
  L.push('Nao reconte a partir de <eventos>, que e amostra agrupada.');
  L.push('');
  L.push(
    `janela ${ix.janela.de} → ${ix.janela.ate} (${ix.janela.minutos} min)`
  );
  L.push(
    `totais: ${t.eventos} eventos · ${t.graves} graves · ${t.visitantes} visitantes (IP distinto) · ` +
      `${t.sessoes} sessões · ${t.rotas} rotas · ${t.usuarios} usuários`
  );

  if (ix.cobertura?.length) {
    L.push('');
    L.push('cobertura por fonte:');
    for (const c of ix.cobertura) {
      const lidas = (c.linhas_lidas ?? 0).toLocaleString('pt-BR');
      const tot = (c.linhas_total ?? c.linhas_lidas ?? 0).toLocaleString('pt-BR');
      L.push(
        `  ${c.fonte}: ${lidas}/${tot} linhas · ${c.metodo}` +
          `${c.completa === false ? ' · PARCIAL' : ' · completa'}` +
          `${c.teto_ip_estourado ? ' [lista de IP truncada, total exato]' : ''}` +
          `${c.malformadas ? ` [${c.malformadas} malformadas]` : ''}` +
          `${c.nota ? ` — ${c.nota}` : ''}`
      );
    }
  }

  L.push('');
  L.push('severidade: ' + Object.entries(ix.severidades).map(([k, v]) => `${k}=${v}`).join(' · '));

  if (ix.tipos.length) {
    L.push('tipos: ' + ix.tipos.slice(0, 12).map((x) => `${x.valor}=${x.contagem}`).join(' · '));
  }
  if (ix.unidades.length) {
    L.push('unidades: ' + ix.unidades.slice(0, 12).map((x) => `${x.valor}=${x.contagem}`).join(' · '));
  }

  if (ix.visitantes.length) {
    L.push('');
    L.push(`<visitantes total="${t.visitantes}">`);
    L.push('ip | eventos | graves | sessões | rotas | primeiro | último | permanência');
    for (const v of ix.visitantes) {
      L.push(
        `${v.ip} | ${v.eventos} | ${v.graves} | ${v.sessoes} | ${v.rotas} | ` +
          `${v.primeiro.slice(11, 19)} | ${v.ultimo.slice(11, 19)} | ${v.duracao_s}s`
      );
    }
    if (ix.truncado.visitantes) L.push(`... mais ${ix.truncado.visitantes} não listados (o total acima continua exato)`);
    L.push('</visitantes>');
  }

  if (ix.sessoes.length) {
    L.push('');
    L.push(`<sessoes total="${t.sessoes}">`);
    L.push('id | ip | eventos | graves | rotas | início | fim | duração');
    for (const s of ix.sessoes) {
      L.push(
        `${s.id} | ${s.ip ?? '-'} | ${s.eventos} | ${s.graves} | ${s.rotas} | ` +
          `${s.inicio.slice(11, 19)} | ${s.fim.slice(11, 19)} | ${s.duracao_s}s`
      );
    }
    if (ix.truncado.sessoes) L.push(`... mais ${ix.truncado.sessoes} não listadas`);
    L.push('</sessoes>');
  }

  if (ix.rotas.length) {
    L.push('');
    L.push(`<rotas total="${t.rotas}">`);
    // p99 e max sao os que denunciam incidente que atinge poucos por cento das
    // requisicoes: com 2% de erros lentos, p95 continua normal. Sem p99 na tabela,
    // o modelo confunde p95 com max e atribui a latencia do pior caso a mediana.
    L.push('rota | chamadas | erros | status | p50 | p95 | p99 | max  (latencias em ms)');
    for (const r of ix.rotas) {
      const st = Object.entries(r.status).map(([k, v]) => `${k}:${v}`).join(',') || '-';
      L.push(
        `${r.rota} | ${r.chamadas} | ${r.erros} | ${st} | ` +
          `${r.p50_ms ?? '-'} | ${r.p95_ms ?? '-'} | ${r.p99_ms ?? '-'} | ${r.max_ms ?? '-'}`
      );
    }
    if (ix.truncado.rotas) L.push(`... mais ${ix.truncado.rotas} não listadas`);
    L.push('</rotas>');
  }

  const picos = ix.linha_do_tempo.filter((b) => b.total > 0);
  if (picos.length) {
    L.push('');
    L.push(`<volume passo="${ix.passo_min}min">`);
    L.push(picos.map((b) => `${b.t.slice(11, 16)}=${b.total}${b.graves ? `(${b.graves}!)` : ''}`).join(' '));
    L.push('</volume>');
  }

  L.push('</indice>');
  return L.join('\n');
}
