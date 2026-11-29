/**
 * RELATORIO POR REGRAS — o modo degradado de verdade.
 *
 * Sem chave de IA (ou com a IA fora do ar no meio da geracao), o Sentinela
 * ainda entrega o relatorio completo: os mesmos nove cabecalhos, montados a
 * partir do que o pipeline CONTOU e CORRELACIONOU — casos e alertas da Guarda,
 * sessoes de login, atores, rajadas. Nenhuma frase e inventada: cada fato
 * cita o event_id da linha crua e cada numero cita o bloco de onde veio, e o
 * texto passa pela mesma auditoria que o relatorio da IA.
 *
 * A porta de entrada do caso decide a narrativa: login SSH aceito, script do
 * site executado (web shell) ou — quando os logs enviados nao mostram nenhuma
 * das duas — "porta de entrada nao demonstrada", dito com essas palavras.
 *
 * O que ele NAO faz: interpretar intencao, ponderar nuance, escrever como um
 * analista. Isso e o papel do Analista e do Revisor quando ha uma chave. Aqui
 * o compromisso e outro: nunca deixar o operador sem resposta.
 */

import { REPORT_HEADERS } from '../ai/prompt-analise.js';
import { STAGE_LABEL, typeLabel, isPrivateIp } from '../security/normalize.js';
import { VERDICT_LABEL } from '../pipeline/context.js';

const hms = (ts) => (ts ? ts.slice(11, 19) : '--:--:--');
const dm = (ts) => (ts ? `${ts.slice(8, 10)}/${ts.slice(5, 7)}` : '');
const when = (ts) => `${dm(ts)} ${hms(ts)} UTC`;
const n = (v) => Number(v ?? 0).toLocaleString('pt-BR');
const code = (s, max = 110) => `\`${String(s ?? '').replace(/`/g, "'").slice(0, max)}${String(s ?? '').length > max ? '…' : ''}\``;
const RANK = { critica: 4, alta: 3, media: 2, baixa: 1, info: 0 };
const VERDICT_TEXT = {
  incidente_confirmado: 'incidente confirmado',
  atividade_suspeita: 'atividade suspeita',
  tentativa_sem_sucesso: 'tentativa sem sucesso',
  problema_operacional: 'problema operacional',
  sem_sinal: 'sem sinal de incidente',
};
const SEV_PT = { critica: 'crítica', alta: 'alta', media: 'média', baixa: 'baixa' };
const FAILS = new Set(['auth.ssh.failed', 'auth.ssh.max_attempts']);
const ACCEPTED = new Set(['auth.ssh.accepted', 'auth.ssh.root_accepted']);
// fases que so existem DEPOIS de alguem entrar
const POST_STAGES = ['execucao', 'escalada', 'persistencia', 'evasao', 'exfiltracao'];
// conta de servico roda o site: trava-la derruba o servico, nao o invasor
const SERVICE_ACCOUNT = /^(?:www-data|nginx|apache|httpd|nobody|daemon|php-fpm|tomcat\d*|node|caddy)$/;
const FIELD = { user_agent: 'User-Agent', referer: 'Referer', caminho: 'caminho da URL', usuario_ssh: 'usuário do SSH', mensagem: 'mensagem' };

const uniq = (arr) => [...new Set(arr)];
// '1 usuário testado', '3 usuários testados'
const count = (k, one, many) => `${n(k)} ${Number(k) === 1 ? one : many}`;
// sigla no comeco (POST, SSH) fica como esta
const lowerFirst = (s) => (/^[A-Z]{2}/.test(s) ? s : s.charAt(0).toLowerCase() + s.slice(1));
const list = (arr) => (arr.length <= 1 ? arr.join('') : `${arr.slice(0, -1).join(', ')} e ${arr.at(-1)}`);
const routeOf = (p) => String(p ?? '').split('?')[0];
const span = (ms) => (ms < 60_000 ? `${Math.max(1, Math.round(ms / 1000))} s` : ms < 3_600_000 ? `${Math.round(ms / 60_000)} min` : `${(ms / 3_600_000).toFixed(1).replace('.0', '').replace('.', ',')} h`);
const size = (b) => (b >= 1_048_576 ? `${(b / 1_048_576).toFixed(1).replace('.', ',')} MB` : b >= 1024 ? `${Math.round(b / 1024)} KB` : `${b} bytes`);

export function buildRuleReport(ctx) {
  const ev = (id) => ctx.events[id];
  // a rajada e citada pelo primeiro ERRO, nao pela vizinhanca que veio antes dele
  const firstErr = (b) => b?.kept.find((id) => ev(id)?.level === 'err') ?? b?.kept[0];
  const lead = ctx.cases[0] ?? null;
  const caseAlerts = lead ? lead.alerts.map((id) => ctx.alerts.find((al) => al.id === id)).filter(Boolean) : [];
  const caseLogins = lead ? ctx.logins.filter((s) => lead.entities.logins.includes(s.id)) : [];
  const byRule = (id) => caseAlerts.filter((al) => al.rule_id === id);
  const cited = new Set();
  const cite = (...ids) => {
    const items = uniq(ids.flat().filter(Boolean));
    items.forEach((id) => cited.add(id));
    return items.length ? items.join(', ') : '';
  };

  // ── eventos do caso em ordem ──
  const ids = lead ? uniq([...lead.evidence, ...caseLogins.flatMap((s) => [s.start_event, ...s.commands, s.end_event])]).filter((id) => ev(id)) : [];
  ids.sort((x, y) => ev(x).ts.localeCompare(ev(y).ts) || x.localeCompare(y));

  // ── porta de entrada: login SSH aceito ou script do site executado ──
  const sshEntry = ids.find((id) => ACCEPTED.has(ev(id).type)) ?? null;
  // so prova a entrada pelo site o arquivo enviado e aberto como programa ou o
  // script que RODOU comando; exploracao com 200 sozinha e suspeita, nao porta
  // aberta (e o que a Guarda rebaixou como pagina padrao nao conta)
  const uploadAl = byRule('web-upload-executado').find((al) => !al.suppressed) ?? null;
  // web shell sem prova de execucao (resposta igual a da pagina) nao e porta de entrada
  const shellAls = byRule('web-shell').filter((al) => !al.suppressed && !al.unproven);
  const webUpload = uploadAl?.evidence[0] ?? null; // o envio (POST)
  const webEntry = uploadAl?.evidence.at(-1) ?? shellAls[0]?.evidence[0] ?? null;
  const entry = [sshEntry, webEntry].filter(Boolean).sort((a, b) => ev(a).ts.localeCompare(ev(b).ts))[0] ?? null;
  const viaWeb = Boolean(entry) && entry === webEntry && entry !== sshEntry;
  const entryEv = entry ? ev(entry) : null;
  const shellPath = viaWeb ? routeOf(entryEv.http?.path) : null;
  const shellCmds = shellAls.reduce((s, al) => s + al.count, 0);
  const users = lead?.entities.users ?? [];
  const svcAccounts = users.filter((u) => SERVICE_ACCOUNT.test(u));
  // travar so conta que foi USADA (entrou, rodou sudo, foi criada) — nao cada
  // nome que a forca bruta tentou ("admin", "oracle" nem existem no servidor)
  const usedAccounts = uniq(ids.flatMap((id) => [ACCEPTED.has(ev(id).type) || ev(id).via === 'sudo' ? ev(id).user : null, ev(id).target_user]).filter(Boolean));
  const humanAccounts = usedAccounts.filter((u) => !SERVICE_ACCOUNT.test(u));
  // root nao se trava (sem acesso de emergencia depois): fecha-se o login dele no SSH
  const lockable = humanAccounts.filter((u) => u !== 'root');
  const rootAccess = ids.some((id) => ev(id).type === 'auth.ssh.root_accepted');
  const extIps = (lead?.entities.ips ?? []).filter((ip) => !isPrivateIp(ip));
  const intIps = (lead?.entities.ips ?? []).filter((ip) => isPrivateIp(ip));
  const webUser = svcAccounts[0] ?? null;
  const iocs = lead?.entities.iocs ?? [];
  // o mesmo web shell usado por quem NAO e o IP que o instalou
  const reuse = viaWeb ? shellAls.filter((al) => !al.evidence.some((id) => ev(id)?.src_ip === entryEv.src_ip)) : [];
  // pacote baixado do site, ou MB tirados da API pela conta invadida
  const exfilAls = [...byRule('web-exfiltracao'), ...byRule('web-coleta-depois-do-login')];
  // entrada pelo painel do site: senha adivinhada e login aceito (prova de acesso)
  const panelAl = [...byRule('web-login-depois-de-forca-bruta'), ...byRule('web-login-app-depois-de-forca-bruta')].find((al) => !al.suppressed && al.access_proof === 'sempre') ?? null;
  // login do app ou da API: nao e o painel do WordPress
  const appLogin = panelAl?.rule_id === 'web-login-app-depois-de-forca-bruta';
  const panelEntry = !entry && panelAl ? panelAl.evidence.at(-1) : null;
  const kindOf = (id) => ev(id).cmd_type ?? ev(id).type;
  const cronIds = ids.filter((id) => ev(id).via === 'cron');
  const credIds = ids.filter((id) => kindOf(id) === 'cred.file_read');
  const archiveIds = ids.filter((id) => kindOf(id) === 'collection.archive');
  const sshByPassword = Boolean(sshEntry) && /Accepted password/.test(ev(sshEntry).message ?? '');
  const entryActor = entryEv ? ctx.actors.find((a) => a.ip === entryEv.src_ip) : null;
  const entryInternal = Boolean(entryEv?.src_ip) && isPrivateIp(entryEv.src_ip);
  const downloaded = ids.some((id) => ['exec.download', 'exec.tmp_binary'].includes(kindOf(id)));
  const postAccess = entryEv ? caseAlerts.some((al) => POST_STAGES.includes(al.stage) && al.first_ts >= entryEv.ts) : false;
  // sem caso: quem entrou (papel invasor) e sessoes com comando suspeito
  const invaders = ctx.actors.filter((a) => a.role === 'invasor');
  // quem entrou depois de errar a senha ou de atacar, sem prova de invasao
  const suspects = ctx.actors.filter((a) => a.role === 'suspeito');
  const susSessions = ctx.logins.filter((s) => s.suspicious > 0);
  const suspectText = (a) =>
    a.ssh.office
      ? `${a.ip} entrou como ${list(uniq(a.ssh.accepted.map((x) => x.user).filter(Boolean)))}, cada conta depois das próprias senhas erradas (${n(a.ssh.failed)} no total), sem comando de pós-invasão: provável escritório atrás do mesmo IP (${cite(a.evidence.slice(0, 2), a.ssh.accepted.slice(0, 3).map((x) => x.event_id))})`
      : `${a.ip} entrou${a.ssh.accepted[0]?.user ? ` como ${a.ssh.accepted[0].user}` : ''}${a.ssh.failed ? ` depois de ${n(a.ssh.failed)} senha(s) errada(s)` : ' depois de atacar'} (${cite(a.evidence.slice(0, 2), a.ssh.accepted.slice(0, 1).map((x) => x.event_id))})`;

  // ── linha do tempo: falhas, varreduras e execucoes do mesmo cron viram UMA
  // linha (com o intervalo inteiro), na posicao da primeira ──
  const timeline = [];
  const runs = new Map();
  for (const id of ids) {
    const e = ev(id);
    const kind = FAILS.has(e.type) || e.type === 'auth.ssh.invalid_user' ? 'falhas' : e.type === 'web.scan' ? 'varredura' : e.via === 'cron' && e.cmd ? 'agendado' : null;
    if (kind) {
      const key = kind === 'agendado' ? `${kind}|${e.user}|${e.cmd}` : `${kind}|${e.src_ip}`;
      const run = runs.get(key);
      if (run) {
        run.ids.push(id);
        if (e.ts > run.to) run.to = e.ts;
        continue;
      }
      const r = { kind, ip: e.src_ip, from: e.ts, to: e.ts, ids: [id] };
      runs.set(key, r);
      timeline.push(r);
    } else timeline.push({ kind: 'evento', e, id });
  }
  const alertOf = (id) => caseAlerts.find((al) => al.evidence.includes(id));

  const describe = (e, id) => {
    if (e.via === 'webshell') return `Comando pelo web shell${e.cmd_type ? ` — ${lowerFirst(typeLabel(e.cmd_type))}` : ''}: ${code(e.cmd)}${viaWeb && e.src_ip !== entryEv.src_ip ? ` (de ${e.src_ip})` : ''}`;
    if (id === webUpload) return `Arquivo enviado ao site: ${e.http.method} ${code(e.http.path, 60)} → ${e.http.status} (de ${e.src_ip})`;
    if (viaWeb && id === entry) return `Arquivo enviado aberto como programa: ${e.http.method} ${code(e.http.path, 60)} → ${e.http.status} (de ${e.src_ip})`;
    if (e.type === 'web.exfil') return `${typeLabel(e.type)}: ${code(e.http.path, 60)} → ${e.http.status}, ${size(e.http.bytes ?? 0)} (para ${e.src_ip})`;
    if (e.injection && e.http) return `${typeLabel(e.type)}, no campo ${FIELD[e.injection.field] ?? e.injection.field}: ${code(e.injection.excerpt, 70)} (de ${e.src_ip})`;
    if (e.type?.startsWith('auth.sudo_') && e.cmd) return `${typeLabel(e.type)} (${e.user}): ${code(e.cmd)}`;
    if (e.cmd) return `${typeLabel(e.type)}: ${code(e.cmd)}`;
    if (e.http) return `${typeLabel(e.type)}: ${e.http.method} ${code(e.http.path, 60)} → ${e.http.status}`;
    return `${typeLabel(e.type)}${e.user ? ` (${e.user}${e.src_ip ? ` de ${e.src_ip}` : ''})` : e.src_ip ? ` (${e.src_ip})` : ''}`;
  };
  const stageOf = (e) => {
    if (!e.stage) return '';
    // no web shell, a tecnica que importa e a do comando (a ultima da lista)
    const tech = e.via === 'webshell' ? e.mitre?.at(-1) : e.mitre?.[0];
    return ` · ${STAGE_LABEL[e.stage] ?? e.stage}${tech ? ` ${tech}` : ''}`;
  };

  const lines = {};

  // ─────────────────────────────── resumo ────────────────────────────────────
  const as = ctx.assessment;
  const resumo = [`Severidade do incidente: ${SEV_PT[as.severity] ?? as.severity}`, `Veredito: ${VERDICT_TEXT[as.verdict]}`, ''];
  if (lead) {
    const parts = [];
    if (entry && !viaWeb) {
      if (entryActor?.ssh.failed) parts.push(`O IP ${entryEv.src_ip} fez ${n(entryActor.ssh.failed)} tentativas de senha no SSH e entrou na conta ${entryEv.user} em ${when(entryEv.ts)} (${cite(entry)}) [fonte:atores].`);
      else parts.push(`Login SSH aceito na conta ${entryEv.user} a partir de ${entryEv.src_ip} em ${when(entryEv.ts)} (${cite(entry)}) [fonte:casos].`);
    } else if (viaWeb) {
      const up = webUpload ? ev(webUpload) : null;
      if (up) parts.push(`O IP ${entryEv.src_ip} enviou um arquivo pelo formulário ${code(routeOf(up.http.path), 60)} em ${when(up.ts)} (${cite(webUpload)}) e, ${span(Date.parse(entryEv.ts) - Date.parse(up.ts))} depois, abriu esse arquivo como programa: ${code(shellPath, 70)} respondeu como script (${cite(entry)}) [fonte:casos].`);
      else parts.push(`O IP ${entryEv.src_ip} acessou com sucesso o script ${code(shellPath, 70)} em ${when(entryEv.ts)} (${cite(entry)}) [fonte:casos].`);
      if (shellCmds) parts.push(`É um web shell: ${n(shellCmds)} comando(s) rodaram no servidor pelo navegador${webUser ? `, como ${webUser}, o usuário do site` : ''} (${cite(shellAls.map((al) => al.evidence[0]))}).`);
    } else if (panelEntry) {
      const pe = ev(panelEntry);
      parts.push(`O IP ${pe.src_ip} errou a senha ${appLogin ? 'no login do site' : 'do painel do site'} várias vezes e, em ${when(pe.ts)}, o login deu certo: ${pe.http.method} ${code(routeOf(pe.http.path), 60)} → ${pe.http.status} (${cite(panelAl.evidence[0], panelEntry)}) [fonte:casos].`);
    } else {
      parts.push(`A Guarda abriu o caso ${lead.id} — ${lead.title} — unindo ${lead.alerts.length} alertas (${cite(lead.evidence.slice(0, 2))}) [fonte:casos]. Os logs enviados não mostram por onde o invasor entrou.`);
    }
    const after = entryEv ? entryEv.ts : '';
    const before = entryEv ? caseAlerts.filter((al) => al.last_ts < after && RANK[al.severity] >= 3) : [];
    if (before.length) parts.push(`Antes disso: ${uniq(before.map((al) => lowerFirst(al.title))).join('; ')} (${cite(before.map((al) => al.evidence[0]))}).`);
    const post = caseAlerts.filter((al) => POST_STAGES.includes(al.stage) && al.rule_id !== 'conta-criada-usada' && !reuse.includes(al) && !exfilAls.includes(al) && al.first_ts >= after);
    if (post.length) parts.push(`${entry ? 'Depois do acesso' : 'No servidor'}: ${uniq(post.map((al) => lowerFirst(al.title))).join('; ')} (${cite(post.map((al) => al.evidence.at(-1)))}).`);
    const back = caseAlerts.find((al) => al.rule_id === 'conta-criada-usada');
    if (back) parts.push(`A porta dos fundos foi usada: ${back.reason} (${cite(back.evidence.at(-1))}).`);
    for (const al of reuse) parts.push(`A porta dos fundos foi usada de novo: ${al.reason} (${cite(al.evidence[0])}).`);
    for (const al of exfilAls) parts.push(`Dados saíram do servidor: ${al.reason} (${cite(al.evidence.at(-1))})${archiveIds.length ? `, um pacote montado pelo web shell minutos antes (${cite(archiveIds[0])})` : ''}.`);
    const prio = [];
    if (viaWeb) prio.push(`tirar do ar o script ${code(shellPath, 60)}`);
    if (extIps.length) prio.push(`bloquear ${list(extIps)}`);
    if (intIps.length) prio.push(`examinar ${intIps.length > 1 ? 'as máquinas internas' : 'a máquina interna'} ${list(intIps)}`);
    if (iocs.length) prio.push(`cortar a saída para ${list(iocs)}`);
    if (cronIds.length || ids.some((id) => kindOf(id) === 'persistence.cron')) prio.push('remover o agendamento do cron');
    if (lockable.length) prio.push('travar as contas envolvidas');
    if (rootAccess) prio.push('fechar o login de root pelo SSH');
    prio.push('preservar evidência antes de limpar');
    parts.push(`O caso cobre as fases ${lead.stages.map((s) => STAGE_LABEL[s] ?? s).join(' → ')} [fonte:casos]. Prioridade agora: ${list(prio)}.`);
    resumo.push(parts.join(' '));
  } else if (invaders.length || susSessions.length || suspects.length) {
    // acesso ou comando suspeito que nenhuma regra alta ligou num caso
    const parts = [];
    if (invaders.length) parts.push(`${n(invaders.length)} IP(s) tentaram e obtiveram acesso ao servidor [fonte:atores]: ${invaders.slice(0, 3).map((a) => `${a.ip} (${cite(a.evidence.slice(0, 2))})`).join(', ')}.`);
    if (suspects.length) parts.push(`${n(suspects.length)} IP(s) entraram depois de errar a senha ou de atacar, sem prova de invasão [fonte:atores]: ${suspects.slice(0, 3).map(suspectText).join('; ')}. Pode ser o dono da conta digitando errado.`);
    if (susSessions.length) parts.push(`${n(susSessions.length)} sessão(ões) de login rodaram comandos que merecem olhar humano [fonte:sessoes_de_login]: ${susSessions.slice(0, 3).map((s) => `${s.user} vindo de ${s.ip ?? '?'} em ${when(s.start_ts)} (${cite(s.start_event, s.commands.slice(0, 2))})`).join('; ')}.`);
    parts.push('A Guarda não abriu caso: nenhuma regra de severidade alta ligou esses eventos. Prioridade: confirmar com o dono de cada conta se o acesso e os comandos foram dele; se não foram, travar a conta e bloquear o IP.');
    resumo.push(parts.join(' '));
  } else if (as.verdict === 'tentativa_sem_sucesso' && !ctx.funnel.actors_by_role.atacante && (ctx.alerts ?? []).some((al) => al.unproven)) {
    // so comando de web shell sem prova de execucao: o que houve foi o pedido
    const tries = ctx.alerts.filter((al) => al.unproven);
    resumo.push(`${n(new Set(tries.map((al) => al.group?.src_ip).filter(Boolean)).size)} IP(s) mandaram comando de web shell pela URL e nada mostra que algum rodou: ${tries[0].reason} (${cite(tries[0].evidence.at(-1))}) [fonte:alertas]. Prioridade: abrir o script no servidor e conferir se ele executa o que chega no parâmetro.`);
  } else if (as.verdict === 'tentativa_sem_sucesso') {
    const atk = ctx.actors.filter((a) => a.role === 'atacante');
    resumo.push(`${n(ctx.funnel.actors_by_role.atacante)} IP(s) atacaram de forma sistemática e nenhum obteve acesso [fonte:funil]. O mais insistente foi ${atk[0]?.ip ?? 'n/d'}${atk[0] ? ` (${cite(atk[0].evidence.slice(0, 2))})` : ''}. Não há login aceito nem comando suspeito ligado a eles [fonte:sessoes_de_login]. Prioridade: reduzir a superfície (login só por chave, bloqueio automático de quem insiste).`);
  } else if (as.verdict === 'problema_operacional') {
    const b = ctx.bursts[0];
    resumo.push(`O lote não mostra sinal de ataque com acesso [fonte:triagem]; o que se destaca é uma rajada de ${n(b?.errors)} erros${b ? ` entre ${when(b.opened_at)} e ${when(b.closed_at)} (${cite(firstErr(b))})` : ''} [fonte:rajadas_operacionais]. Prioridade: cruzar o horário com deploys e reinícios.`);
  } else {
    resumo.push(`Nenhum ator com ataque sistemático, nenhum comando suspeito e nenhuma rajada de erro no lote [fonte:triagem]. Ruído de fundo da internet aparece em [fonte:ruido_de_fundo], sem acesso obtido.`);
  }
  resumo.push('', '_Relatório gerado pelas regras do Sentinela, sem IA: cada frase vem de um alerta, de uma sessão ou de uma contagem calculada em código._');
  lines['Resumo executivo'] = resumo.join('\n');

  // ─────────────────────────────── linha do tempo ────────────────────────────
  if (timeline.length) {
    const out = [];
    const end = ctx.window?.to ? Date.parse(ctx.window.to) : null;
    timeline.forEach((t, i) => {
      const first = i === 0 ? '**PRIMEIRO SINAL** — ' : '';
      const lastMark = i === timeline.length - 1 ? '**DESFECHO** — ' : '';
      if (t.kind === 'falhas') {
        const a = ctx.actors.find((x) => x.ip === t.ip);
        out.push(`- ${first}${lastMark}${when(t.from)} → ${hms(t.to)} — ${a ? n(a.ssh.failed) : t.ids.length} falhas de senha SSH vindas de ${t.ip}${a ? `, ${count(a.ssh.users_tried, 'usuário testado', 'usuários testados')}` : ''} · Acesso inicial T1110 (${cite(t.ids[0], t.ids.at(-1))}) [fonte:atores]`);
        return;
      }
      if (t.kind === 'varredura') {
        const paths = uniq(t.ids.map((id) => ev(id).http?.path).filter(Boolean));
        const al = caseAlerts.find((x) => x.rule_id === 'web-varredura' && x.evidence.some((id) => t.ids.includes(id)));
        out.push(`- ${first}${lastMark}${when(t.from)} → ${hms(t.to)} — varredura de ${n(Math.max(al?.count ?? 0, paths.length))} caminhos sensíveis no site vinda de ${t.ip} (${paths.slice(0, 4).map((x) => code(x, 30)).join(', ')}${paths.length > 4 ? ', …' : ''}) · Reconhecimento T1595.003 (${cite(t.ids[0], t.ids.at(-1))})`);
        return;
      }
      if (t.kind === 'agendado') {
        const e0 = ev(t.ids[0]);
        const total = Math.max(alertOf(t.ids[0])?.count ?? 0, t.ids.length);
        const every = total > 1 ? Math.round((Date.parse(t.to) - Date.parse(t.from)) / (total - 1) / 60_000) : 0;
        const active = end !== null && end - Date.parse(t.to) < 15 * 60_000;
        out.push(`- ${first}${lastMark}${when(t.from)} → ${hms(t.to)} — o cron de ${e0.user} executou ${code(e0.cmd)} ${n(total)} vez(es)${every ? `, a cada ~${every} min` : ''}${active ? ', e seguia ativo no fim do lote' : ''}${stageOf(e0)} (${cite(t.ids[0], t.ids.at(-1))}) [fonte:alertas]`);
        return;
      }
      const e = t.e;
      const access = t.id === entry ? '**ACESSO** — ' : '';
      out.push(`- ${first}${access}${lastMark}${when(e.ts)} — ${describe(e, t.id)}${stageOf(e)} (${cite(t.id)})`);
    });
    lines['Linha do tempo'] = out.join('\n');
  } else if (ctx.timeline.length) {
    lines['Linha do tempo'] = ctx.timeline.slice(0, 12).map((id, i) => `- ${i === 0 ? '**PRIMEIRO SINAL** — ' : ''}${when(ev(id).ts)} — ${typeLabel(ev(id).type)}${ev(id).src_ip ? ` (${ev(id).src_ip})` : ''} (${cite(id)})`).join('\n');
  }

  // ─────────────────────────────── correlacao ────────────────────────────────
  {
    const out = [];
    if (lead) {
      for (const ip of lead.entities.ips) {
        const fromIp = caseAlerts.filter((al) => al.evidence.some((id) => ev(id)?.src_ip === ip));
        if (fromIp.length > 1) out.push(`- **Mesmo IP**: ${ip} aparece em ${fromIp.length} alertas do caso — ${uniq(fromIp.map((al) => al.title.toLowerCase())).join('; ')} (${cite(fromIp.map((al) => al.evidence[0]))}) [fonte:alertas].`);
      }
      for (const s of caseLogins) {
        if (s.commands.length) out.push(`- **Mesma sessão**: ${s.commands_total === 1 ? 'o único comando via sudo foi atribuído' : `os ${n(s.commands_total)} comandos via sudo foram atribuídos`} à sessão ${s.id}, aberta pelo login de ${s.ip} (${cite(s.start_event)}) e ${s.end_ts ? `encerrada às ${hms(s.end_ts)}` : 'ainda aberta no fim do lote'}${s.end_event ? ` (${cite(s.end_event)})` : ''} — pelo PID do sshd, usuário e janela de tempo${s.ambiguous ? '; ATENÇÃO: atribuição ambígua, havia outra sessão do mesmo usuário aberta' : ''} [fonte:sessoes_de_login].`);
      }
      for (const ioc of iocs) {
        const withIoc = caseAlerts.filter((al) => al.evidence.some((id) => ev(id)?.cmd?.toLowerCase().includes(ioc)));
        if (withIoc.length > 1) out.push(`- **Mesmo servidor externo**: ${ioc} aparece nos comandos de ${withIoc.length} alertas — ${uniq(withIoc.map((al) => al.title.toLowerCase())).join('; ')} (${cite(withIoc.map((al) => al.evidence.find((id) => ev(id)?.cmd?.toLowerCase().includes(ioc))))}): é de lá que vem a ferramenta do invasor [fonte:casos].`);
      }
      if (!caseLogins.length) {
        for (const u of svcAccounts) {
          const withUser = caseAlerts.filter((al) => al.evidence.some((id) => ev(id)?.user === u));
          if (withUser.length > 1) out.push(`- **Mesma conta**: ${u}, o usuário que roda o site, aparece em ${withUser.length} alertas — ${uniq(withUser.map((al) => al.title.toLowerCase())).join('; ')} (${cite(withUser.map((al) => al.evidence.find((id) => ev(id)?.user === u)))}): é com essa conta que rodam os comandos do web shell [fonte:casos].`);
        }
      }
      if (reuse.length) {
        const who = uniq(shellAls.flatMap((al) => al.evidence.map((id) => ev(id)?.src_ip)).filter(Boolean));
        out.push(`- **Mesmo script**: ${code(shellPath, 70)} respondeu a ${list(who)} (${cite(shellAls.map((al) => al.evidence[0]))}) — é o mesmo web shell, reaproveitado de outro IP [fonte:casos].`);
      }
      const back = caseAlerts.find((al) => al.rule_id === 'conta-criada-usada');
      if (back) out.push(`- **Mesma conta**: ${back.reason} (${cite(back.evidence[0], back.evidence.at(-1))}) — é isso que liga o segundo IP ao caso [fonte:casos].`);
      const fb = caseAlerts.find((al) => al.rule_id === 'ssh-forca-bruta-com-acesso');
      if (fb) out.push(`- **Mesmo fato se repetindo**: as falhas de senha são a mesma assinatura repetida, não incidentes distintos [fonte:assinaturas].`);
      const cronAl = cronIds.length ? alertOf(cronIds[0]) : null;
      if (cronAl && cronAl.count > 2) out.push(`- **Mesmo fato se repetindo**: as ${n(cronAl.count)} execuções do cron são o mesmo agendamento disparando — uma persistência ativa, não ${n(cronAl.count)} incidentes [fonte:alertas].`);
    }
    // alertas que ficaram FORA de caso — inclusive os da mesma regra de um alerta que entrou
    const noise = (ctx.alerts_by_rule ?? []).filter((r) => r.alerts > (r.in_cases ?? 0) && r.category !== 'operacional');
    if (noise.length) out.push(`- **Fora do caso**: ${noise.map((r) => `${n(r.alerts - (r.in_cases ?? 0))} alerta(s) de "${r.title.toLowerCase()}"${r.in_cases ? '' : ` de ${n(r.entities)} origem(ns)`}`).join('; ')} — sem IP, sessão, conta ou servidor externo em comum com o caso; é a radiação de fundo de um servidor exposto [fonte:alertas] [fonte:ruido_de_fundo].`);
    const op = (ctx.alerts_by_rule ?? []).filter((r) => r.category === 'operacional');
    if (op.length && ctx.bursts[0]) out.push(`- **Operacional, separado**: a rajada de ${n(ctx.bursts[0].errors)} erros de ${when(ctx.bursts[0].opened_at)} não compartilha IP nem conta com o caso (${cite(firstErr(ctx.bursts[0]))}) [fonte:rajadas_operacionais].`);
    lines['Correlação entre eventos'] = out.join('\n');
  }

  // ─────────────────────────────── hipoteses ─────────────────────────────────
  {
    const out = [];
    // os logins por senha DO CASO; os de fora dele sao configuracao, nao causa
    const pwd = (lead ? caseAlerts : []).filter((al) => al.rule_id === 'ssh-login-senha-externo');
    const pwdAll = (ctx.alerts ?? []).filter((al) => al.rule_id === 'ssh-login-senha-externo');
    // 1. causa / falha
    if (lead && !viaWeb && (pwd.length || sshByPassword)) {
      const origin = entryInternal ? 'a partir da rede interna' : 'a partir de IP público';
      out.push(`- **Causa / falha** — login por senha ${entryInternal ? 'aceito no SSH' : 'exposto à internet'}. A favor: o acesso foi por SENHA ${origin} (${cite(sshEntry ?? pwd[0]?.evidence[0])})${pwd.length ? ` e houve ${pwd.length} login(s) por senha vindos de fora no caso [fonte:alertas]` : ''}. Contra: não demonstrado no contexto se a senha era fraca, repetida ou vazada. Teste: conferir \`PasswordAuthentication\` em /etc/ssh/sshd_config e a política de senha da conta afetada.`);
    } else if (!lead && pwdAll.length) {
      out.push(`- **Causa / falha** — risco de configuração, sem incidente demonstrado: houve ${pwdAll.length} login(s) por SENHA vindos de IP público (${cite(pwdAll[0].evidence.at(-1))}) [fonte:alertas]. Contra: ${suspects.some((a) => a.ssh.failed) ? 'houve senhas erradas antes de um deles, mas nenhum foi ligado a comando de pós-invasão' : 'nenhum deles foi precedido de força bruta nem ligado a comando de pós-invasão'}. Teste: exigir login só por chave (\`PasswordAuthentication no\`) e confirmar com os donos das contas.`);
    } else if (viaWeb && webUpload) {
      out.push(`- **Causa / falha** — envio de arquivo sem validação suficiente, com a pasta de uploads executando scripts. A favor: o formulário ${code(routeOf(ev(webUpload).http.path), 60)} aceitou o envio (${cite(webUpload)}) e o arquivo respondeu como programa em ${code(shellPath, 70)} (${cite(entry)}) [fonte:alertas]. Contra: não demonstrado no contexto qual verificação falhou (extensão, tipo declarado ou conteúdo do arquivo). Teste: em homologação, enviar um .php inofensivo pelo mesmo formulário e conferir se o servidor web executa scripts dentro de /uploads.`);
    } else if (viaWeb) {
      out.push(`- **Causa / falha** — script executável exposto no site. A favor: ${code(shellPath, 70)} respondeu com sucesso como programa (${cite(entry)}) [fonte:alertas]. Contra: o envio do arquivo não está no lote; não dá para dizer como ele chegou lá. Teste: conferir a data de criação do arquivo no servidor e o log da aplicação nesse horário.`);
    } else {
      out.push('- **Causa / falha** — examinada: o contexto não mostra configuração fraca que explique os eventos (nenhum login por senha vindo da internet) [fonte:alertas]. Teste: revisar a configuração do sshd e do servidor web mesmo assim.');
    }
    // 2. invasor
    if (lead) {
      const mitre = lead.mitre.filter((m) => /^T\d/.test(m)).slice(0, 8).join(', ');
      const tests = [];
      if (ids.some((id) => ['exec.download', 'exec.tmp_binary'].includes(kindOf(id)))) tests.push('calcular o sha256 dos arquivos baixados');
      if (ids.some((id) => ev(id).type === 'privesc.uid0_account')) tests.push('listar contas com UID 0 no /etc/passwd');
      if (viaWeb) tests.push(`procurar outros scripts ${/\/wp-content\/(?:plugins|themes)\//i.test(shellPath ?? '') ? 'em wp-content/plugins e themes' : 'na pasta de uploads'} além de ${code(shellPath, 60)}`);
      if (cronIds.length) tests.push(`listar o crontab de ${list(uniq(cronIds.map((id) => ev(id).user)))} (\`crontab -l -u <conta>\`)`);
      if (exfilAls.length) tests.push('conferir o que havia nos arquivos baixados');
      if (!tests.length) tests.push('revisar os processos e os arquivos criados no período do caso');
      // o "contra" sai do que o lote mostra: comando sem prova de execucao, todas
      // as respostas do script do mesmo tamanho, mais de um script
      const unprovenShell = caseAlerts.filter((al) => al.unproven);
      const shellSizes = uniq(shellAls.flatMap((al) => al.evidence.map((id) => ev(id)?.http?.bytes)).filter((b) => Number.isFinite(b)));
      const shellRoutes = uniq(shellAls.flatMap((al) => al.evidence.map((id) => routeOf(ev(id)?.http?.path ?? ''))).filter(Boolean));
      const webAgainst =
        shellCmds > 1 && shellSizes.length === 1
          ? `todas as respostas do script têm o mesmo tamanho (${n(shellSizes[0])} bytes): a execução se apoia ${webUpload ? 'no envio do arquivo' : 'no script em pasta de upload'}, não na saída dos comandos`
          : `nenhuma evidência contrária no contexto; os comandos chegaram ${shellRoutes.length > 1 ? `por ${shellRoutes.length} scripts` : 'todos pelo mesmo script'}, vindos de ${entryInternal ? 'IP da rede interna' : 'IP externo'}`;
      const against = caseLogins.some((s) => s.ambiguous)
        ? 'a atribuição de parte dos comandos é ambígua'
        : unprovenShell.length
          ? `parte dos comandos pelo site não tem prova de que rodou: ${unprovenShell[0].unproven_why ?? 'a resposta é a da página de sempre'} (${cite(unprovenShell[0].evidence.at(-1))})`
          : caseLogins.length
            ? 'nenhuma evidência contrária no contexto; os comandos estão atribuídos a uma única sessão'
            : viaWeb
              ? webAgainst
              : caseAlerts.some((al) => al.raised)
                ? 'o access log mostra o tamanho da resposta, não o conteúdo; o que saiu só o log da aplicação confirma'
                : 'nenhuma evidência contrária no contexto';
      out.push(`- **Ação de invasor** — cadeia ${lead.stages.map((s) => STAGE_LABEL[s] ?? s).join(' → ')}${mitre ? ` (técnicas ${mitre})` : ''}. A favor: ${caseAlerts.filter((al) => RANK[al.severity] >= 3).map((al) => `${al.title.toLowerCase()}${al.raised_why ? ` — ${al.raised_why}` : ''} (${cite(al.evidence.at(-1))})`).join('; ')}. Contra: ${against}. Teste: ${list(tests)}.`);
    } else if (invaders.length || susSessions.length || suspects.length) {
      const favor = [
        ...invaders.slice(0, 2).map((a) => `${a.ip} obteve acesso (${cite(a.evidence.slice(0, 2))})`),
        ...suspects.slice(0, 2).map(suspectText),
        ...susSessions.slice(0, 2).map((s) => `a sessão de ${s.user} rodou ${n(s.suspicious)} comando(s) suspeito(s) (${cite(s.commands.slice(0, 2))})`),
      ];
      out.push(`- **Ação de invasor** — plausível, sem caso aberto. A favor: ${favor.join('; ')} [fonte:atores] [fonte:sessoes_de_login]. Contra: nenhuma regra de severidade alta casou; pode ser o dono da conta fazendo manutenção. Teste: confirmar com o dono da conta e revisar \`last\` e o histórico de comandos.`);
    } else if (ctx.actors.some((a) => a.role === 'atacante')) {
      out.push(`- **Ação de invasor** — tentativa sem sucesso: ${n(ctx.funnel.actors_by_role.atacante)} IP(s) com ataque sistemático [fonte:funil]. Contra: nenhum login aceito nem comando suspeito ligado a eles [fonte:sessoes_de_login]. Teste: confirmar que os IPs mais insistentes estão bloqueados.`);
    } else if ((ctx.alerts ?? []).some((al) => al.unproven)) {
      const al = ctx.alerts.find((x) => x.unproven);
      out.push(`- **Ação de invasor** — tentativa de web shell, sem prova de execução: ${al.reason} (${cite(al.evidence.at(-1))}) [fonte:alertas]. Contra: a resposta não mostra saída de comando. Teste: abrir o script no servidor e conferir se ele executa o que chega no parâmetro.`);
    } else {
      out.push('- **Ação de invasor** — examinada e sem sustentação: nenhum ataque sistemático, acesso ou comando suspeito no lote [fonte:triagem].');
    }
    // 3. operacional / benigno
    // o que o web shell rodou de fato, nao uma lista pronta
    const SHELL_KIND = { 'exec.download': 'download', 'exec.tmp_binary': 'binário em pasta temporária', 'persistence.cron': 'agendamento', 'cred.file_read': 'leitura de senhas', 'collection.archive': 'compactação de dados', 'exec.reverse_shell': 'shell reverso', 'discovery.recon': 'reconhecimento' };
    const shellKinds = uniq(ids.filter((id) => ev(id).via === 'webshell').flatMap((id) => [SHELL_KIND[ev(id).cmd_type], /\bsudo\b/.test(ev(id).cmd ?? '') ? 'sudo' : null]).filter(Boolean));
    const legit = ctx.logins.filter((s) => s.ip_role === 'legitimo');
    const crawl = ctx.background?.crawler;
    const benign = [];
    if (legit.length) benign.push(`${legit.length} sessão(ões) de login legítimas por chave a partir de rede interna (${cite(legit.slice(0, 2).map((s) => s.start_event))}) [fonte:sessoes_de_login]`);
    if (ctx.bursts[0]) benign.push(`uma rajada de ${n(ctx.bursts[0].errors)} erros em ${when(ctx.bursts[0].opened_at)} (${cite(firstErr(ctx.bursts[0]))}) [fonte:rajadas_operacionais]`);
    if (crawl?.actors) benign.push(`${n(crawl.actors)} robôs de busca com ${n(crawl.requests)} requisições sem sinal de ataque [fonte:ruido_de_fundo]`);
    const discard = !lead
      ? 'É a explicação mais simples para o que não está em caso.'
      : viaWeb
        ? `Descartada como explicação do caso: ${webUpload ? 'o script foi enviado ao site e executado' : 'o script respondeu a comandos'} a partir de ${entryInternal ? 'IP da rede interna' : 'IP externo'}${shellKinds.length ? `, e o que ele rodou (${shellKinds.join(', ')}) não é operação do site` : ''} [fonte:casos].`
        : sshEntry && (entryActor?.ssh.failed || postAccess)
          ? `Descartada como explicação do caso: o acesso veio ${entryInternal ? 'da rede interna' : 'de IP externo'}${sshByPassword ? ', por senha' : ''}${entryActor?.ssh.failed ? ', depois de tentativas sistemáticas' : ''}${postAccess ? ', e foi seguido de comandos de pós-invasão' : ''} [fonte:casos].`
          : sshEntry
            ? 'Não descartada: o login pode ser de alguém da equipe — sem tentativas antes nem comando de pós-invasão depois, só o dono da conta confirma [fonte:casos].'
            : 'Descartada como explicação do caso: os alertas do caso descrevem ações de ataque, não de manutenção [fonte:casos].';
    out.push(`- **Operacional / benigno** — ${benign.length ? `existe atividade benigna no lote: ${benign.join('; ')}.` : 'não há atividade operacional relevante no lote.'} ${discard} Teste: confirmar com a equipe os deploys e acessos administrativos do período.`);
    lines['Hipóteses'] = out.join('\n');
  }

  // ─────────────────────────────── causa raiz ────────────────────────────────
  if (lead && entry && !viaWeb) {
    const accTs = entryEv.ts;
    const steps = caseAlerts.filter((al) => RANK[al.severity] >= 3 && al.first_ts > accTs && al.rule_id !== 'ssh-forca-bruta-com-acesso').map((al) => `${al.title.toLowerCase()} (${cite(al.evidence.at(-1))})`);
    const fromWhere = entryInternal ? 'a partir da rede interna' : 'a partir de IP externo';
    const how = sshByPassword && entryActor?.ssh.failed ? `acesso indevido por força bruta de senha no SSH, ${entryInternal ? 'a partir da rede interna' : 'possibilitado por login por senha exposto à internet'}` : sshByPassword ? `acesso indevido por senha no SSH, ${fromWhere}` : `acesso indevido por login SSH ${fromWhere}`;
    const mech = [entryActor?.ssh.failed ? 'tentativas repetidas' : null, 'login aceito', caseLogins.some((s) => s.commands.length) ? 'comandos na mesma sessão' : null].filter(Boolean).join(' → ');
    const unknown = [sshByPassword ? 'como a senha foi obtida' : 'como a credencial foi obtida', downloaded ? 'o que o binário baixado faz' : null].filter(Boolean);
    lines['Causa raiz'] = `Causa raiz candidata, pela cadeia dos alertas: **${how}**, ${steps.length ? `seguido de ${uniq(steps).join(', ')}` : 'sem ação de pós-invasão registrada nos logs enviados'}. Mecanismo: ${mech} (${cite(entry)}) [fonte:casos]. Não demonstrado no contexto: ${list(unknown)} — isso exige perícia no servidor.`;
  } else if (lead && viaWeb) {
    const steps = caseAlerts.filter((al) => RANK[al.severity] >= 3 && al.first_ts >= entryEv.ts && !['web-upload-executado', 'web-exploracao-com-sucesso'].includes(al.rule_id));
    const stepText = uniq(steps.map((al) => al.title.toLowerCase())).map((t) => `${t} (${cite(steps.filter((al) => al.title.toLowerCase() === t).map((al) => al.evidence.at(-1)))})`);
    const how = webUpload ? `envio de arquivo sem validação suficiente no formulário ${routeOf(ev(webUpload).http.path)}, com a pasta de uploads executando scripts` : `script executável exposto em ${shellPath}`;
    const chain = [webUpload ? 'envio aceito' : null, 'script executado pelo navegador', `comandos${webUser ? ` como ${webUser}` : ''}`, cronIds.length ? 'agendamento no cron' : null, exfilAls.length ? 'dados baixados pelo próprio site' : null].filter(Boolean).join(' → ');
    lines['Causa raiz'] = `Causa raiz candidata, pela cadeia dos alertas: **${how}**, o que deu a ${entryEv.src_ip} um web shell no servidor, seguido de ${stepText.join(', ') || 'ações registradas no caso'}. Mecanismo: ${chain} (${cite(webUpload, entry)}) [fonte:casos]. Não demonstrado no contexto: o conteúdo do script enviado${iocs.length ? ` e do que foi baixado de ${list(iocs)}` : ''} — isso exige perícia no servidor.`;
  } else if (lead && panelEntry) {
    const steps = caseAlerts.filter((al) => RANK[al.severity] >= 3 && al !== panelAl);
    const stepText = uniq(steps.map((al) => `${lowerFirst(al.title)} (${cite(al.evidence.at(-1))})`));
    lines['Causa raiz'] = `Causa raiz candidata, pela cadeia dos alertas: **senha ${appLogin ? 'de uma conta do site' : 'do painel do site'} adivinhada por força bruta**, sem limite de tentativas no login${stepText.length ? `, seguida de ${stepText.join(', ')}` : ''}. Mecanismo: tentativas repetidas → login aceito ${appLogin ? 'no mesmo endpoint' : 'no painel'}${byRule('web-plugin-enviado').length ? ' → plugin enviado pelo painel' : ''}${byRule('web-shell-plugin').length || byRule('web-shell-post').length ? ' → POST direto no script do plugin' : ''} (${cite(panelAl.evidence[0], panelEntry)}) [fonte:casos]. Não demonstrado no contexto: como a senha foi obtida e o conteúdo do que foi enviado ao site — isso exige perícia no servidor.`;
  } else if (lead) {
    const steps = caseAlerts.filter((al) => RANK[al.severity] >= 3);
    lines['Causa raiz'] = `Causa raiz não demonstrada: o caso ${lead.id} reúne ${uniq(steps.map((al) => `${al.title.toLowerCase()} (${cite(al.evidence.at(-1))})`)).join(', ') || 'alertas da Guarda'}, mas a porta de entrada — o login ou a requisição que deu o primeiro acesso — não está nos logs enviados [fonte:casos] [fonte:lacunas]. Teste: incluir no lote o auth.log e o access log do mesmo período.`;
  } else if (invaders.length || susSessions.length || suspects.length) {
    const what = [invaders.length ? `acesso obtido por ${list(invaders.slice(0, 3).map((a) => a.ip))} (${cite(invaders[0].evidence[0])})` : null, suspects.length ? `login de ${list(suspects.slice(0, 3).map((a) => a.ip))} depois de tentativas (${cite(suspects[0].ssh.accepted[0]?.event_id ?? suspects[0].evidence[0])})` : null, susSessions.length ? `comandos suspeitos em ${n(susSessions.length)} sessão(ões) de login (${cite(susSessions[0].start_event)})` : null].filter(Boolean);
    lines['Causa raiz'] = `Causa raiz não demonstrada: há ${list(what)}, mas nenhuma regra alta da Guarda fechou a cadeia [fonte:atores] [fonte:sessoes_de_login]. Teste: confirmar com o dono da conta; se o acesso não foi dele, a credencial vazou.`;
  } else if (as.verdict === 'tentativa_sem_sucesso') {
    lines['Causa raiz'] = 'Não houve incidente com acesso: o lote mostra tentativas automatizadas contra serviços expostos, todas sem sucesso [fonte:funil]. A causa de fundo é a exposição dos serviços (SSH e site) à internet, o que é normal — o risco está em configurações que facilitem o acesso.';
  } else if (as.verdict === 'problema_operacional') {
    lines['Causa raiz'] = `Causa raiz candidata operacional: a rajada de erros (${cite(firstErr(ctx.bursts[0]))}) [fonte:rajadas_operacionais]. Confirme com o histórico de deploys e reinícios do período.`;
  } else {
    lines['Causa raiz'] = 'Sem incidente a explicar neste lote [fonte:triagem].';
  }

  // ─────────────────────────────── ativos ────────────────────────────────────
  if (lead) {
    const out = [];
    for (const h of lead.entities.hosts) out.push(`- Host **${h}** [fonte:casos].`);
    if (viaWeb) out.push(`- Site: o script **${shellPath}** rodou como programa no servidor (${cite(entry)}).`);
    const logins = ids.filter((id) => ACCEPTED.has(ev(id).type)).map((id) => ({ id, e: ev(id) }));
    for (const u of uniq(logins.map((x) => x.e.user))) {
      const { id, e } = logins.find((x) => x.e.user === u);
      out.push(`- Conta **${u}** usada para entrar a partir de ${e.src_ip} (${cite(id)}).`);
    }
    for (const id of ids.filter((i) => ['privesc.uid0_account', 'persistence.account'].includes(ev(i).type))) {
      const e = ev(id);
      const name = e.target_user ?? /useradd[^\n]*\s(\S+)\s*$/.exec(e.cmd ?? '')?.[1] ?? /name=([^,]+)/.exec(e.message)?.[1];
      if (name && !out.some((l) => l.includes(`Conta **${name}** criada`))) out.push(`- Conta **${name}** criada${e.type === 'privesc.uid0_account' ? ' com UID 0 (poder de root)' : ''} (${cite(id)}).`);
    }
    for (const u of svcAccounts) out.push(`- Conta de serviço **${u}** (a que roda o site) executou os comandos do invasor${cronIds.length ? ' e o agendamento no cron' : ''} (${cite(ids.find((id) => ev(id).user === u))}).`);
    for (const id of ids.filter((i) => ev(i).cmd)) {
      const c = ev(id).cmd;
      const file = /-O\s+(\S+)/.exec(c)?.[1] ?? /(\/var\/log\/\S+)/.exec(c)?.[1] ?? null;
      if (file) out.push(`- Arquivo ${code(file, 60)} ${/\/var\/log\//.test(file) ? 'adulterado' : 'gravado'} (${cite(id)}).`);
      const tar = /\btar\s+-?[a-z]*c[a-z]*\s+(\S+)\s+(\S+)/i.exec(c);
      if (tar) out.push(`- Arquivo ${code(tar[1], 70)} criado com o conteúdo de ${code(tar[2], 60)} (${cite(id)}).`);
    }
    for (const id of credIds) {
      const file = /(\S*(?:\.env|wp-config\.php|credentials|id_(?:rsa|ecdsa|ed25519)|shadow|\.pgpass|\.my\.cnf|database\.yml)\S*)/.exec(ev(id).cmd ?? '')?.[1] ?? ev(id).cmd;
      out.push(`- Credenciais expostas: o invasor leu ${code(file, 60)} (${cite(id)}); trate as senhas e chaves desse arquivo como vazadas.`);
    }
    for (const al of exfilAls) out.push(`- Dados levados: ${al.reason} (${cite(al.evidence.at(-1))}).`);
    out.push(exfilAls.length ? '- Não demonstrado no contexto: o conteúdo exato do que foi baixado; a pasta (ou a rota da API) de origem diz quais dados saíram.' : '- Não demonstrado no contexto: acesso a dados de clientes, exfiltração ou indisponibilidade do site.');
    lines['Ativos impactados'] = uniq(out).join('\n');
  }

  // ─────────────────────────────── recomendacoes ─────────────────────────────
  {
    const out = ['- [conter agora] Antes de mexer em qualquer coisa, copiar /var/log e os arquivos suspeitos para fora do servidor (preservar evidência).'];
    if (lead) {
      if (viaWeb) out.push(`- [conter agora] Tirar do ar o script ${code(shellPath, 70)}: mover para fora da pasta pública, guardando uma cópia para perícia (${cite(entry)}).`);
      if (extIps.length) out.push(`- [conter agora] Bloquear ${list(extIps)} no firewall e no WAF (${cite(ids.find((id) => extIps.includes(ev(id).src_ip)) ?? lead.evidence[0])}).`);
      if (intIps.length) out.push(`- [erradicar] Examinar ${intIps.length > 1 ? 'as máquinas internas' : 'a máquina interna'} ${list(intIps)} antes de bloquear: ${intIps.length > 1 ? 'participaram' : 'participou'} do caso e pode${intIps.length > 1 ? 'm' : ''} ser o ponto de partida do invasor — ou um serviço legítimo (${cite(ids.find((id) => intIps.includes(ev(id).src_ip)) ?? lead.evidence[0])}).`);
      if (iocs.length) out.push(`- [conter agora] Bloquear a saída do servidor para ${list(iocs)}: é de lá que vem a ferramenta do invasor (${cite(ids.find((id) => iocs.some((x) => ev(id).cmd?.toLowerCase().includes(x))))}).`);
      if (lockable.length) out.push(`- [conter agora] Travar ${lockable.length > 1 ? 'as contas' : 'a conta'} ${lockable.join(', ')} (\`usermod -L\`) e encerrar as sessões abertas (${cite(sshEntry ?? lead.evidence[0])}).`);
      if (rootAccess) out.push(`- [conter agora] Fechar o login direto de root pelo SSH (\`PermitRootLogin no\` no /etc/ssh/sshd_config e \`systemctl reload ssh\`) e trocar a senha do root — travar o root deixaria o servidor sem acesso de emergência (${cite(ids.find((id) => ev(id).type === 'auth.ssh.root_accepted'))}).`);
      for (const u of svcAccounts) {
        const cr = cronIds.find((id) => ev(id).user === u) ?? ids.find((id) => kindOf(id) === 'persistence.cron');
        out.push(`- [erradicar] ${cr ? `Apagar do crontab de ${u} a linha maliciosa (\`crontab -e -u ${u}\`), sem travar a conta` : `Não travar ${u}`}: é ela que roda o site (${cite(cr ?? ids.find((id) => ev(id).user === u))}).`);
      }
      if (credIds.length) out.push(`- [recuperar] Trocar as senhas e chaves que o invasor leu (banco de dados, APIs), a começar pelo arquivo citado em Ativos impactados (${cite(credIds[0])}).`);
      if (exfilAls.length) out.push(`- [comunicar] Se o que saiu tiver dados pessoais, é incidente de segurança com dados pessoais: avaliar a comunicação à ANPD e aos titulares (LGPD, art. 48; Resolução CD/ANPD nº 15/2024, prazo de 3 dias úteis) (${cite(exfilAls[0].evidence.at(-1))}).`);
      const seen = new Set();
      for (const al of caseAlerts) {
        for (const r of al.response ?? []) {
          if (seen.has(r)) continue;
          seen.add(r);
          // as linhas genericas acima ja cobrem bloquear IP e travar conta
          if (/^Bloquear (o IP|a conta)|^Encerrar as sess|^Investigar o IP/i.test(r)) continue;
          if (/PasswordAuthentication/.test(r) && [...seen].some((x) => x !== r && /PasswordAuthentication/.test(x))) continue;
          // "confirmar com o dono da conta" nao vale para a conta do servidor web
          if (/dono da conta/i.test(r) && svcAccounts.length && !humanAccounts.length) continue;
          // "tirar do ar o script" (acima) ja cobre remover o web shell
          if (viaWeb && /^Remover o arquivo após copiá-lo/i.test(r)) continue;
          const tag = /^(Bloquear|Encerrar|Isolar|Travar)/i.test(r) ? 'conter agora' : /^(Preservar|Remover|Copiar|Procurar|Verificar|Investigar)/i.test(r) ? 'erradicar' : /^(Desativar|Trocar|Configurar|Reativar|Garantir|Exigir|Conferir|Corrigir)/i.test(r) ? 'recuperar' : 'monitorar';
          out.push(`- [${tag}] ${r} (${cite(al.evidence.at(-1))}).`);
        }
      }
      out.push('- [monitorar] Manter a Guarda ativa sobre os logs do servidor e acompanhar novos acessos dos IPs e contas do caso [fonte:casos].');
    } else if (invaders.length || susSessions.length || suspects.length) {
      for (const a of suspects.slice(0, 3)) out.push(`- [conter agora] Confirmar com o dono da conta ${a.ssh.accepted[0]?.user ?? 'usada'} se o login vindo de ${a.ip} foi dele; se não foi, trocar a senha, encerrar as sessões e bloquear o IP (${cite(a.ssh.accepted[0]?.event_id ?? a.evidence[0])}).`);
      for (const s of susSessions.slice(0, 3)) out.push(`- [conter agora] Confirmar com o dono da conta ${s.user} se a sessão vinda de ${s.ip ?? '?'} foi dele; se não foi, travar a conta (\`usermod -L ${s.user}\`) e bloquear o IP (${cite(s.start_event)}).`);
      for (const a of invaders.filter((x) => !susSessions.some((s) => s.ip === x.ip)).slice(0, 3)) out.push(`- [conter agora] Bloquear ${a.ip}${a.private ? ' depois de examinar a máquina (é da rede interna)' : ''}: tentou e obteve acesso (${cite(a.evidence[0])}).`);
      out.push('- [erradicar] Revisar o que essas sessões rodaram (histórico de comandos, arquivos novos em /tmp e no cron) [fonte:sessoes_de_login].');
      out.push('- [recuperar] Exigir login SSH só por chave e ativar bloqueio automático de quem insiste (fail2ban) [fonte:atores].');
    } else if (ctx.actors.some((a) => a.role === 'atacante')) {
      out.push('- [recuperar] Exigir login SSH só por chave e ativar bloqueio automático de quem insiste (fail2ban) [fonte:atores].');
      out.push('- [monitorar] Acompanhar os IPs mais insistentes [fonte:alertas].');
    } else {
      out.push('- [monitorar] Nenhuma ação urgente; manter a coleta e a Guarda ativas [fonte:triagem].');
    }
    // ordem de execucao
    const order = ['conter agora', 'erradicar', 'comunicar', 'recuperar', 'monitorar'];
    lines['Recomendações'] = uniq(out).sort((a, b) => order.indexOf(/\[(.+?)\]/.exec(a)[1]) - order.indexOf(/\[(.+?)\]/.exec(b)[1])).join('\n');
  }

  // ─────────────────────────────── confianca ─────────────────────────────────
  {
    let pct = 50;
    let why = 'associação consistente, cadeia aberta';
    if (lead && sshEntry && !viaWeb && caseLogins.some((s) => s.commands.length) && !caseLogins.some((s) => s.ambiguous)) {
      pct = 85;
      why = 'cadeia fechada: tentativas, login aceito e comandos atribuídos à mesma sessão';
    } else if (lead && viaWeb && webUpload && shellCmds) {
      pct = 85;
      why = 'cadeia fechada: envio do arquivo, execução do script e comandos pelo mesmo web shell';
    } else if (lead) {
      pct = 70;
      why = entry || panelEntry ? 'caso aberto pela Guarda, mas sem todos os elos da cadeia demonstrados' : 'caso aberto pela Guarda, sem a porta de entrada nos logs enviados';
    } else if (as.verdict === 'tentativa_sem_sucesso' || as.verdict === 'sem_sinal') {
      pct = 80;
      why = 'ausência de acesso verificada nos logs de autenticação do lote';
    }
    const structural = ctx.gaps.filter((g) => /Nenhum log de autenticacao|Nenhum access log|sem sessao de login|ambigu/i.test(g));
    if (structural.length && pct > 70) {
      pct = 70;
      why += '; limitada a 70% por lacuna de fonte';
    }
    const out = [`Confiança: ${pct}% — ${why} [fonte:lacunas].`];
    out.push(...(ctx.gaps.length ? ctx.gaps.map((g) => `- Lacuna: ${g}`) : ['- Nenhuma lacuna estrutural detectada.']));
    out.push('- Relatório gerado por regras: descreve a cadeia de evidências, não intenção nem contexto de negócio. Com uma chave de IA, o Analista e o Revisor narram o caso e examinam as hipóteses em profundidade.');
    lines['Confiança e lacunas'] = out.join('\n');
  }

  // ─────────────────────────────── evidencias ────────────────────────────────
  // por ultimo: o inventario e exatamente o que as outras secoes citaram
  {
    const items = [...cited].filter((id) => ev(id)).sort();
    const out = items.slice(0, 30).map((id) => {
      const e = ev(id);
      return `- ${id} — ${typeLabel(e.type)} em ${when(e.ts)}: ${code(e.message, 140)} (${e.raw_ref.file}:${e.raw_ref.line_no})`;
    });
    if (items.length > 30) out.push(`- … mais ${items.length - 30} linhas citadas acima, todas clicáveis na tela.`);
    out.push('- Contagens e agregados: [fonte:funil] (volume do lote), [fonte:atores] (papel de cada IP), [fonte:casos] e [fonte:alertas] (regras da Guarda), [fonte:sessoes_de_login] (comandos por login).');
    lines['Evidências'] = out.join('\n');
  }

  const markdown = REPORT_HEADERS.map((h) => `## ${h}\n${lines[h]?.trim() || '(sem evidência suficiente no contexto)'}`).join('\n\n');
  return { markdown, cited: [...cited] };
}

export { VERDICT_LABEL };
