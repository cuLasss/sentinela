/**
 * RESUMO DA SEMANA — o "esta tudo certo" que ninguem manda.
 *
 * Aviso so chega quando algo acontece; uma semana de silencio pode ser paz ou o
 * Sentinela parado. O resumo prova que ele esta vivo e mostra o tamanho do
 * barulho que ele filtrou: tentativas de senha, varreduras no site, de quantos
 * IPs, as contas e caminhos mais visados — e quanto ele mesmo gastou da maquina.
 *
 * Conta o que passa pelo motor ao vivo (o historico lido ao ligar nao entra: ja
 * foi contado ou e de antes do periodo). Memoria limitada: cada contador de IP,
 * conta e caminho tem teto.
 */

const MAX_IPS = 100_000;
const MAX_KEYS = 5_000;
const RECENT_CONN = 512; // conexoes com "Invalid user" esperando o "Failed password" da mesma tentativa
const SSH_TRY = new Set(['auth.ssh.failed', 'auth.ssh.invalid_user']);
const WEB_PROBE = new Set(['web.scan', 'web.attack', 'web.webshell']);
const HOSTILE = new Set([...SSH_TRY, 'auth.ssh.max_attempts', ...WEB_PROBE]);
const SEV = { info: 0, baixa: 1, media: 2, alta: 3, critica: 4 };
const WEEKDAY = ['domingo', 'segunda', 'terça', 'quarta', 'quinta', 'sexta', 'sábado'];

const nf = new Intl.NumberFormat('pt-BR');
const n = (x) => nf.format(x ?? 0);
const pct = (x) => new Intl.NumberFormat('pt-BR', { maximumFractionDigits: x < 1 ? 2 : 1 }).format(x ?? 0);
const bump = (map, key, by = 1) => {
  if (map.has(key) || map.size < MAX_KEYS) map.set(key, (map.get(key) ?? 0) + by);
};
const top = (map, k = 3) => [...map].sort((x, y) => y[1] - x[1]).slice(0, k);
const route = (p) => String(p ?? '').split('?')[0];

/** "seg 17/11 09:00" no fuso deste servidor. */
export function when(ms, { tz } = {}) {
  const d = new Date(ms);
  const p = Object.fromEntries(new Intl.DateTimeFormat('pt-BR', { timeZone: tz, weekday: 'short', day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false }).formatToParts(d).map((x) => [x.type, x.value]));
  return `${p.weekday.replace('.', '')} ${p.day}/${p.month} ${p.hour}:${p.minute}`;
}

/**
 * Proximo envio: semanal (dia da semana + hora) ou diario (hora), no relogio
 * local do servidor. `from` exclusivo: chamado na hora exata, devolve o proximo.
 */
export function nextDue(from, { period = 'semanal', weekday = 1, hour = 9 } = {}) {
  const d = new Date(from);
  d.setHours(hour, 0, 0, 0);
  if (period === 'diario') {
    if (d.getTime() <= from) d.setDate(d.getDate() + 1);
    return d.getTime();
  }
  let add = (weekday - d.getDay() + 7) % 7;
  if (add === 0 && d.getTime() <= from) add = 7;
  d.setDate(d.getDate() + add);
  return d.getTime();
}

export function createDigest({ now = () => Date.now() } = {}) {
  let since = now();
  let acc;
  const reset = (at = now()) => {
    since = at;
    acc = {
      lines: 0,
      sshTries: 0,
      webProbes: 0,
      ips: new Set(),
      ipsCapped: false,
      users: new Map(),
      paths: new Map(),
      recent: new Set(),
      notices: [],
      noticeCount: 0,
      worst: 'info',
    };
  };
  reset(since);

  return {
    get since() {
      return since;
    },
    /** Cada evento que o motor acabou de normalizar (ao vivo). */
    feed(ev) {
      // "message repeated 5 times: [ Failed password ... ]" sao cinco tentativas
      const times = ev.repeat > 1 ? ev.repeat : 1;
      acc.lines += 1;
      const t = ev.event_type;
      if (!t || !HOSTILE.has(t)) return;
      if (ev.src_ip) {
        if (acc.ips.size < MAX_IPS) acc.ips.add(ev.src_ip);
        else if (!acc.ips.has(ev.src_ip)) acc.ipsCapped = true;
      }
      if (SSH_TRY.has(t)) {
        // "Invalid user x" e o "Failed password for invalid user x" que vem logo
        // depois sao a MESMA tentativa; as outras senhas da conexao contam
        const conn = `${ev.src_ip}|${ev.src_port ?? ''}`;
        if (t === 'auth.ssh.invalid_user') {
          if (ev.src_port) acc.recent.add(conn);
          if (acc.recent.size > RECENT_CONN) acc.recent.delete(acc.recent.values().next().value);
        } else if (ev.invalid_user && acc.recent.delete(conn)) return;
        acc.sshTries += times;
        if (ev.user) bump(acc.users, ev.user, times);
      } else if (WEB_PROBE.has(t)) {
        acc.webProbes += times;
        const p = route(ev.http?.path);
        if (p) bump(acc.paths, p.length > 60 ? `${p.slice(0, 59)}…` : p, times);
      }
    },
    /** Os avisos que sairam no periodo (o resumo cita os que importam). */
    noteNotice(msg) {
      if (!msg || msg.kind === 'resumo' || msg.kind === 'teste') return;
      acc.noticeCount += 1;
      if ((SEV[msg.severity] ?? 0) > (SEV[acc.worst] ?? 0)) acc.worst = msg.severity;
      const item = { title: msg.title, kind: msg.kind, severity: msg.severity, at: msg.ts_log, seq: acc.noticeCount };
      if (acc.notices.length < 6) acc.notices.push(item);
      else {
        // lista cheia: o mais grave entra no lugar do mais leve (o mais antigo entre os leves)
        let k = 0;
        for (let i = 1; i < acc.notices.length; i++) if ((SEV[acc.notices[i].severity] ?? 0) < (SEV[acc.notices[k].severity] ?? 0)) k = i;
        if ((SEV[item.severity] ?? 0) > (SEV[acc.notices[k].severity] ?? 0)) acc.notices[k] = item;
      }
    },
    reset,
    /** Os numeros do periodo (a API mostra; a mensagem e montada a partir disto). */
    numbers() {
      return {
        desde: new Date(since).toISOString(),
        linhas: acc.lines,
        tentativas_ssh: acc.sshTries,
        varreduras_web: acc.webProbes,
        ips_hostis: acc.ips.size,
        ips_acima_do_teto: acc.ipsCapped,
        contas_mais_tentadas: top(acc.users).map(([conta, vezes]) => ({ conta, vezes })),
        caminhos_mais_procurados: top(acc.paths).map(([caminho, vezes]) => ({ caminho, vezes })),
        avisos: acc.noticeCount,
        avisos_lista: [...acc.notices].sort((x, y) => x.seq - y.seq),
        pior: acc.worst,
      };
    },
    /**
     * A mensagem, no mesmo formato de um aviso (todo canal ja sabe entregar).
     * `label`: "da semana", "do dia", "do período". `usage`: o medidor do processo.
     */
    build({ host = null, label = 'da semana', to = now(), usage = null, link = null, tz, footer = null } = {}) {
      const x = this.numbers();
      const lines = [`De ${when(since, { tz })} a ${when(to, { tz })}:`];
      lines.push(`• ${n(x.linhas)} linhas de log analisadas`);
      if (x.tentativas_ssh) lines.push(`• ${n(x.tentativas_ssh)} tentativa${x.tentativas_ssh === 1 ? '' : 's'} de login no SSH`);
      if (x.varreduras_web) lines.push(`• ${n(x.varreduras_web)} varredura${x.varreduras_web === 1 ? '' : 's'} e tentativa${x.varreduras_web === 1 ? '' : 's'} de exploração no site`);
      if (x.ips_hostis) lines.push(`• vindas de ${x.ips_acima_do_teto ? 'mais de ' : ''}${n(x.ips_hostis)} IP${x.ips_hostis === 1 ? '' : 's'} diferente${x.ips_hostis === 1 ? '' : 's'}`);
      if (x.contas_mais_tentadas.length) lines.push(`• contas mais tentadas: ${x.contas_mais_tentadas.map((u) => `${u.conta} (${n(u.vezes)})`).join(', ')}`);
      if (x.caminhos_mais_procurados.length) lines.push(`• mais procurados no site: ${x.caminhos_mais_procurados.map((p) => `${p.caminho} (${n(p.vezes)})`).join(', ')}`);
      if (!x.avisos) lines.push(x.tentativas_ssh || x.varreduras_web ? '• nenhum caso aberto: foi tudo ruído de robô, sem acesso' : '• nenhum caso aberto');
      else {
        lines.push(`• ${n(x.avisos)} aviso${x.avisos === 1 ? '' : 's'} enviado${x.avisos === 1 ? '' : 's'}:`);
        for (const a of x.avisos_lista) lines.push(`   ${a.title}${a.at ? ` (${when(Date.parse(a.at), { tz })})` : ''}`);
        if (x.avisos > x.avisos_lista.length) lines.push(`   … e mais ${n(x.avisos - x.avisos_lista.length)}`);
      }
      if (usage) lines.push(`• o Sentinela usou em média ${pct(usage.cpu_media)}% de um núcleo e no máximo ${n(usage.memoria_pico_mb)} MB de memória`);
      if (footer) lines.push('', footer);
      const worst = !x.avisos ? 'info' : x.pior === 'critica' ? 'critica' : 'alta';
      return {
        id: `resumo_${new Date(to).toISOString().slice(0, 10)}_${Date.now().toString(36)}`,
        kind: 'resumo',
        severity: worst,
        host,
        title: `📊 Resumo ${label}${host ? ` · ${host}` : ''}`,
        body: lines.join('\n'),
        stages: [],
        actions: x.avisos ? ['Abra o painel do Sentinela para ver os casos'] : [],
        evidence: [],
        proof: [],
        numbers: x,
        ts_log: new Date(to).toISOString(),
        link,
      };
    },
  };
}

export const weekdayName = (d) => WEEKDAY[d] ?? String(d);
