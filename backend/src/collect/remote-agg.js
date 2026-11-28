/**
 * Agregação remota — a resposta ao problema de escala.
 *
 * O coletor lia o fim do arquivo e reduzia no Node. Medido contra um access log
 * de 1.000.000 de linhas (180 MB): cobria 2,2% do arquivo, perdia inteiramente um
 * incidente de 2.575 erros 500, e reportava 40 visitantes onde havia 79 — com o
 * índice apresentado ao modelo como contagem exata. Escala quebrada é ruim;
 * escala que MENTE é inaceitável, porque o prompt manda o modelo confiar no número.
 *
 * Aqui a computação vai até o dado. O host varre o arquivo inteiro com awk/sort e
 * devolve só agregados. O tráfego passa a ser proporcional à SAÍDA (alguns KB),
 * nunca à ENTRADA (gigabytes).
 *
 * Restrições reais do host de teste, verificadas antes de projetar:
 *   - mawk 1.3.4, não gawk  -> sem gensub, strftime, asort
 *   - 437 MB de RAM livres  -> array associativo sem limite estoura
 *   - 1 vCPU                -> uma passada, não várias
 *   - locale en_US.UTF-8    -> LC_ALL=C obrigatório em todo sort
 *   - jq ausente            -> JSONL agrega com awk, não com jq
 */

/** Teto de chaves distintas por dimensão. Acima disso o awk reportaria memória, não dado. */
const CAP = { ip: 50_000, rota: 5_000, amostra: 30 };

/** Acima disso a requisição conta como lenta e vira candidata a amostra. */
const LENTO_MS = 1000;

/** Buckets logarítmicos de latência: percentil com memória O(1) por rota. */
const LAT_BUCKETS = [
  1, 2, 3, 5, 8, 12, 18, 25, 35, 50, 70, 100, 150, 220, 320, 470, 700,
  1000, 1500, 2200, 3200, 4700, 7000, 10000, 15000, 22000, 32000, 60000, 120000,
];

const MESES = 'Jan 1 Feb 2 Mar 3 Apr 4 May 5 Jun 6 Jul 7 Aug 8 Sep 9 Oct 10 Nov 11 Dec 12';

/**
 * Programa awk que varre um access log combined e emite agregados.
 *
 * Formato de saída: `chave<TAB>valor` — uma linha por métrica. Parse trivial e
 * tamanho limitado por CAP, então a resposta não cresce com o arquivo.
 *
 * Janela: comparamos uma string YYYYMMDDhhmmss montada do próprio timestamp do
 * log. Evita depender de strftime/mktime (que mawk não tem) e não assume que o
 * arquivo está ordenado por tempo.
 */
export function awkAccessLog({ deLocal, ateLocal }) {
  // Recebe a janela JA CONVERTIDA para o fuso do proprio log.
  //
  // O access log do nginx carimba hora local com offset ("[22/Aug/2026:03:37:27
  // -0300]"). Montar a chave em hora local e compara-la com uma janela em UTC
  // erra por exatamente o offset — 3 horas, no servidor de teste. Fazer a conta
  // no awk exigiria mktime, que o mawk nao tem; entao a conversao acontece no
  // Node, que sabe o offset lido do proprio arquivo.
  const de = compact(deLocal);
  const ate = compact(ateLocal);

  return [
    `BEGIN{`,
    `  split("${MESES}", m, " ");`,
    `  for (i = 1; i < length(m); i += 2) mes[m[i]] = sprintf("%02d", m[i+1]);`,
    `  split("${LAT_BUCKETS.join(' ')}", lb, " ");`,
    `  nlb = length(lb);`,
    `  DE="${de}"; ATE="${ate}";`,
    `}`,
    // $4 = "[22/Aug/2026:03:37:27"
    `{`,
    `  lidas++;`,
    `  t = substr($4, 2);`,
    `  d = substr(t, 1, 2); mo = substr(t, 4, 3); y = substr(t, 8, 4); hms = substr(t, 13, 8);`,
    `  if (!(mo in mes)) { malformadas++; next }`,
    `  gsub(/:/, "", hms);`,
    `  k = y mes[mo] d hms;`,
    `  if (k < DE || k > ATE) { fora++; next }`,
    `  dentro++;`,
    ``,
    // status é o campo após a requisição entre aspas; duração é o último campo
    `  st = $9 + 0; dur = $NF + 0;`,
    `  ip = $1; rota = $7; sub(/\\?.*$/, "", rota);`,
    ``,
    `  status[st]++;`,
    `  erro = (st >= 500) ? 1 : 0;`,
    `  if (erro) erros++;`,
    ``,
    // balde de minuto: onde o volume e os erros se concentram
    `  min = substr(k, 1, 12);`,
    `  vol[min]++; if (erro) volerr[min]++;`,
    ``,
    `  if (nip < ${CAP.ip} || ip in ipc) { if (!(ip in ipc)) nip++; ipc[ip]++;`,
    `    if (ipfirst[ip] == "" || k < ipfirst[ip]) ipfirst[ip] = k;`,
    `    if (k > iplast[ip]) iplast[ip] = k;`,
    `    if (erro) iperr[ip]++;`,
    `  } else ipcap++;`,
    ``,
    `  if (nrt < ${CAP.rota} || rota in rtc) { if (!(rota in rtc)) nrt++;`,
    `    rtc[rota]++; if (erro) rterr[rota]++;`,
    `    rtst[rota "|" st]++;`,
    `    b = nlb; for (i = 1; i <= nlb; i++) if (dur <= lb[i]) { b = i; break }`,
    `    lat[rota "|" b]++; rtsum[rota] += dur; if (dur > rtmax[rota]) rtmax[rota] = dur;`,
    `  } else rtcap++;`,
    ``,
    // Amostra colhida na MESMA passada. Sem ela, um arquivo grande produziria
    // índice perfeito e evidência zero: o modelo saberia QUANTOS erros houve, mas
    // não teria uma linha sequer para mostrar como eram.
    `  if (erro) { if (nse < ${CAP.amostra}) am["e" ++nse] = "erro|" $0 }`,
    `  else if (dur >= ${LENTO_MS}) { if (nsl < ${CAP.amostra}) am["l" ++nsl] = "lento|" $0 }`,
    `  else if (st >= 400) { if (nsv < ${CAP.amostra}) am["v" ++nsv] = "cliente|" $0 }`,
    `}`,
    `END{`,
    `  print "lidas\\t" lidas+0; print "dentro\\t" dentro+0; print "fora\\t" fora+0;`,
    `  print "malformadas\\t" malformadas+0; print "erros\\t" erros+0;`,
    `  print "ip_distintos_vistos\\t" nip+0; print "ip_estourou\\t" ipcap+0;`,
    `  print "rota_distintas_vistas\\t" nrt+0; print "rota_estourou\\t" rtcap+0;`,
    `  for (x in status) print "status\\t" x "\\t" status[x];`,
    `  for (x in vol) print "vol\\t" x "\\t" vol[x] "\\t" volerr[x]+0;`,
    `  for (x in ipc) print "ip\\t" x "\\t" ipc[x] "\\t" iperr[x]+0 "\\t" ipfirst[x] "\\t" iplast[x];`,
    `  for (x in rtc) print "rota\\t" x "\\t" rtc[x] "\\t" rterr[x]+0 "\\t" rtsum[x]+0 "\\t" rtmax[x]+0;`,
    `  for (x in rtst) { split(x, p, "|"); print "rotastatus\\t" p[1] "\\t" p[2] "\\t" rtst[x] }`,
    `  for (x in lat) { split(x, p, "|"); print "lat\\t" p[1] "\\t" lb[p[2]+0] "\\t" lat[x] }`,
    `  for (x in am) print "amostra\\t" am[x];`,
    `  print "amostrado\\t" nse+0 "\\t" nsl+0 "\\t" nsv+0;`,
    `}`,
  ].join('\n');
}

/** "2026-08-22T03:37:27.000Z" -> "20260822033727" (comparável como string) */
function compact(iso) {
  return iso.slice(0, 19).replace(/[-:T]/g, '');
}

const shellQuote = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;

/**
 * Monta o comando remoto. O awk vai por base64 porque o programa tem aspas,
 * chaves e barras — passar inline por SSH é um convite a corrupção de escape.
 */
export function comandoAgregacao({ path, deLocal, ateLocal }) {
  const prog = awkAccessLog({ deLocal, ateLocal });
  const b64 = Buffer.from(prog, 'utf8').toString('base64');
  return (
    `P=$(mktemp) && printf '%s' '${b64}' | base64 -d > "$P" && ` +
    // LC_ALL=C: sem ele o mawk aplica collation de locale e fica mais lento sem ganho
    `LC_ALL=C nice -n 10 awk -f "$P" ${shellQuote(path)}; rm -f "$P"`
  );
}

/**
 * Cardinalidade exata de IPs distintos por sort externo.
 *
 * O array do awk é limitado por CAP para não estourar a RAM do host; `sort -u` usa
 * merge externo em disco, então dá o número exato com memória limitada mesmo em
 * arquivos de gigabytes. Roda só quando o awk avisa que estourou o teto — nos
 * casos normais, o número do awk já é exato e esta passada é pulada.
 */
export function comandoDistintos({ path }) {
  return (
    `LC_ALL=C nice -n 10 awk '{print $1}' ${shellQuote(path)} | ` +
    `LC_ALL=C sort -u -S 64M -T /tmp | wc -l`
  );
}

/** Converte a saída tabular do awk num objeto. */
export function parseAgregacao(texto) {
  const t = { status: {}, volume: [], ips: [], rotas: [], rotaStatus: {}, latencia: {}, amostras: [] };
  const num = {};

  for (const linha of texto.split('\n')) {
    if (!linha) continue;
    const p = linha.split('\t');
    switch (p[0]) {
      case 'status':
        t.status[p[1]] = Number(p[2]);
        break;
      case 'vol':
        t.volume.push({ min: p[1], total: Number(p[2]), erros: Number(p[3]) });
        break;
      case 'ip':
        t.ips.push({ ip: p[1], eventos: Number(p[2]), erros: Number(p[3]), primeiro: p[4], ultimo: p[5] });
        break;
      case 'rota':
        t.rotas.push({ rota: p[1], chamadas: Number(p[2]), erros: Number(p[3]), soma: Number(p[4]), max: Number(p[5]) });
        break;
      case 'rotastatus':
        (t.rotaStatus[p[1]] ??= {})[p[2]] = Number(p[3]);
        break;
      case 'lat':
        (t.latencia[p[1]] ??= []).push({ ate: Number(p[2]), n: Number(p[3]) });
        break;
      case 'amostra': {
        const bar = p[1].indexOf('|');
        t.amostras.push({ classe: p[1].slice(0, bar), linha: p[1].slice(bar + 1) });
        break;
      }
      case 'amostrado':
        t.amostradas = { erro: Number(p[1]), lento: Number(p[2]), cliente: Number(p[3]) };
        break;
      default:
        if (p.length === 2) num[p[0]] = Number(p[1]);
    }
  }

  t.totais = num;
  t.volume.sort((a, b) => (a.min < b.min ? -1 : 1));
  t.ips.sort((a, b) => b.eventos - a.eventos);
  t.rotas.sort((a, b) => b.erros - a.erros || b.chamadas - a.chamadas);

  // percentil a partir do histograma: memória O(1) no host, precisão do bucket.
  // O bundle declara isso como aproximado — número aproximado com rótulo honesto
  // vale mais que número exato que não cabe na memória.
  for (const r of t.rotas) {
    const h = (t.latencia[r.rota] ?? []).sort((a, b) => a.ate - b.ate);
    const total = h.reduce((s, x) => s + x.n, 0);
    r.p50_ms = percentilHistograma(h, total, 0.5);
    r.p95_ms = percentilHistograma(h, total, 0.95);
    // p99 e o que denuncia incidente que atinge poucos por cento das requisicoes:
    // no teste, 2,2% de erros lentos nao mexiam no p95 e apareciam so no p99
    r.p99_ms = percentilHistograma(h, total, 0.99);
    r.max_ms = r.max;
    r.media_ms = r.chamadas ? Math.round(r.soma / r.chamadas) : null;
    r.status = t.rotaStatus[r.rota] ?? {};
    delete r.soma;
    delete r.max;
  }

  return t;
}

function percentilHistograma(hist, total, p) {
  if (!total) return null;
  const alvo = total * p;
  let acc = 0;
  for (const b of hist) {
    acc += b.n;
    if (acc >= alvo) return b.ate;
  }
  return hist.length ? hist[hist.length - 1].ate : null;
}

/**
 * Lê o offset de fuso carimbado no próprio arquivo e converte a janela UTC para a
 * hora local do log.
 *
 * Descobrir o offset do arquivo em vez de assumir o fuso do servidor importa:
 * logs rotacionados, copiados de outra máquina ou de container com TZ diferente
 * carregam o offset de origem, não o do host que os hospeda agora.
 */
export function comandoOffset({ path }) {
  // $5 do combined log e o offset ("-0300]"); awk dispensa backreference de sed,
  // que em template literal do JS vira escape octal e nao compila
  return `head -1 ${shellQuote(path)} | awk '{print $5}'`;
}

/** "-0300" -> -180 minutos */
export function offsetParaMinutos(txt) {
  const m = /^([+-])(\d{2})(\d{2})/.exec((txt ?? '').trim().replace(/[[\]]/g, ''));
  if (!m) return null;
  const min = Number(m[2]) * 60 + Number(m[3]);
  return m[1] === '-' ? -min : min;
}

/** Date (UTC) -> string ISO na hora local do log */
export function paraHoraLocal(date, offsetMin) {
  return new Date(date.getTime() + offsetMin * 60_000).toISOString();
}
