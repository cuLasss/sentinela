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
 * O que ele NAO faz: interpretar intencao, ponderar nuance, escrever como um
 * analista. Isso e o papel do Analista e do Revisor quando ha uma chave. Aqui
 * o compromisso e outro: nunca deixar o operador sem resposta.
 */

import { REPORT_HEADERS } from '../ai/prompt-analise.js';
import { STAGE_LABEL, typeLabel } from '../security/normalize.js';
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

export function buildRuleReport(ctx) {
  const ev = (id) => ctx.events[id];
  // a rajada e citada pelo primeiro ERRO, nao pela vizinhanca que veio antes dele
  const firstErr = (b) => b?.kept.find((id) => ev(id)?.level === 'err') ?? b?.kept[0];
  const lead = ctx.cases[0] ?? null;
  const caseAlerts = lead ? lead.alerts.map((id) => ctx.alerts.find((al) => al.id === id)).filter(Boolean) : [];
  const caseLogins = lead ? ctx.logins.filter((s) => lead.entities.logins.includes(s.id)) : [];
  const actorsOf = (ips) => ctx.actors.filter((a) => ips.includes(a.ip));
  const cited = new Set();
  const cite = (...ids) => {
    const list = [...new Set(ids.flat().filter(Boolean))];
    list.forEach((id) => cited.add(id));
    return list.length ? list.join(', ') : '';
  };

  // ── eventos do caso em ordem, com as falhas comprimidas numa linha so ──
  const ids = lead ? [...new Set([...lead.evidence, ...caseLogins.flatMap((s) => [s.start_event, ...s.commands, s.end_event])])].filter((id) => ev(id)) : [];
  ids.sort((x, y) => ev(x).ts.localeCompare(ev(y).ts) || x.localeCompare(y));

  // falhas de senha e varreduras do mesmo IP viram UMA linha (com o intervalo
  // inteiro), na posicao da primeira; o resto entra evento a evento
  const timeline = [];
  const runs = new Map();
  for (const id of ids) {
    const e = ev(id);
    const kind = FAILS.has(e.type) || e.type === 'auth.ssh.invalid_user' ? 'falhas' : e.type === 'web.scan' ? 'varredura' : null;
    if (kind) {
      const key = `${kind}|${e.src_ip}`;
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
  const firstAccess = ids.find((id) => ACCEPTED.has(ev(id).type));

  const lines = {};

  // ─────────────────────────────── resumo ────────────────────────────────────
  const as = ctx.assessment;
  const resumo = [`Severidade do incidente: ${SEV_PT[as.severity] ?? as.severity}`, `Veredito: ${VERDICT_TEXT[as.verdict]}`, ''];
  if (lead) {
    const acc = firstAccess ? ev(firstAccess) : null;
    const invaderActor = acc ? ctx.actors.find((a) => a.ip === acc.src_ip) : null;
    const parts = [];
    if (acc && invaderActor) {
      parts.push(`O IP ${acc.src_ip} fez ${n(invaderActor.ssh.failed)} tentativas de senha no SSH e entrou na conta ${acc.user} em ${when(acc.ts)} (${cite(firstAccess)}) [fonte:atores].`);
    } else {
      parts.push(`A Guarda abriu o caso ${lead.id} — ${lead.title} — unindo ${lead.alerts.length} alertas (${cite(lead.evidence.slice(0, 2))}) [fonte:casos].`);
    }
    const after = acc ? acc.ts : '';
    const before = acc ? caseAlerts.filter((al) => al.last_ts < acc.ts && RANK[al.severity] >= 3) : [];
    if (before.length) parts.push(`Antes disso: ${before.map((al) => al.title.charAt(0).toLowerCase() + al.title.slice(1)).join('; ')} (${cite(before.map((al) => al.evidence[0]))}).`);
    const post = caseAlerts.filter((al) => ['execucao', 'escalada', 'persistencia', 'evasao'].includes(al.stage) && al.rule_id !== 'conta-criada-usada' && al.first_ts >= after);
    if (post.length) parts.push(`Depois do acesso: ${post.map((al) => al.title.charAt(0).toLowerCase() + al.title.slice(1)).join('; ')} (${cite(post.map((al) => al.evidence.at(-1)))}).`);
    const back = caseAlerts.find((al) => al.rule_id === 'conta-criada-usada');
    if (back) parts.push(`A porta dos fundos foi usada: ${back.reason} (${cite(back.evidence.at(-1))}).`);
    parts.push(`O caso cobre as fases ${lead.stages.map((s) => STAGE_LABEL[s] ?? s).join(' → ')} [fonte:casos]. Prioridade agora: conter (bloquear ${lead.entities.ips.join(' e ')}, travar as contas envolvidas) e preservar evidência antes de limpar.`);
    resumo.push(parts.join(' '));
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
    timeline.forEach((t, i) => {
      const first = i === 0 ? '**PRIMEIRO SINAL** — ' : '';
      const lastMark = i === timeline.length - 1 ? '**DESFECHO** — ' : '';
      if (t.kind === 'falhas') {
        const a = ctx.actors.find((x) => x.ip === t.ip);
        out.push(`- ${first}${lastMark}${when(t.from)} → ${hms(t.to)} — ${a ? n(a.ssh.failed) : t.ids.length} falhas de senha SSH vindas de ${t.ip}${a ? `, ${n(a.ssh.users_tried)} usuários testados` : ''} · Acesso inicial T1110 (${cite(t.ids[0], t.ids.at(-1))}) [fonte:atores]`);
        return;
      }
      if (t.kind === 'varredura') {
        const paths = [...new Set(t.ids.map((id) => ev(id).http?.path).filter(Boolean))];
        out.push(`- ${first}${lastMark}${when(t.from)} → ${hms(t.to)} — varredura de ${paths.length} caminhos sensíveis no site vinda de ${t.ip} (${paths.slice(0, 4).map((x) => code(x, 30)).join(', ')}${paths.length > 4 ? ', …' : ''}) · Reconhecimento T1595.003 (${cite(t.ids[0], t.ids.at(-1))})`);
        return;
      }
      const e = t.e;
      const access = t.id === firstAccess ? '**ACESSO** — ' : '';
      const what = e.cmd ? `${typeLabel(e.type)}: ${code(e.cmd)}` : e.http ? `${typeLabel(e.type)}: ${e.http.method} ${code(e.http.path, 60)} → ${e.http.status}` : `${typeLabel(e.type)}${e.user ? ` (${e.user}${e.src_ip ? ` de ${e.src_ip}` : ''})` : e.src_ip ? ` (${e.src_ip})` : ''}`;
      const stage = e.stage ? ` · ${STAGE_LABEL[e.stage]}${e.mitre?.length ? ` ${e.mitre[0]}` : ''}` : '';
      out.push(`- ${first}${access}${lastMark}${when(e.ts)} — ${what}${stage} (${cite(t.id)})`);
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
        if (fromIp.length > 1) out.push(`- **Mesmo IP**: ${ip} aparece em ${fromIp.length} alertas do caso — ${fromIp.map((al) => al.title.toLowerCase()).join('; ')} (${cite(fromIp.map((al) => al.evidence[0]))}) [fonte:alertas].`);
      }
      for (const s of caseLogins) {
        if (s.commands.length) out.push(`- **Mesma sessão**: os ${s.commands_total} comandos via sudo foram atribuídos à sessão ${s.id}, aberta pelo login de ${s.ip} (${cite(s.start_event)}) e encerrada em ${s.end_ts ? hms(s.end_ts) : 'aberta no fim do lote'}${s.end_event ? ` (${cite(s.end_event)})` : ''} — pelo PID do sshd, usuário e janela de tempo${s.ambiguous ? '; ATENÇÃO: atribuição ambígua, havia outra sessão do mesmo usuário aberta' : ''} [fonte:sessoes_de_login].`);
      }
      const back = caseAlerts.find((al) => al.rule_id === 'conta-criada-usada');
      if (back) out.push(`- **Mesma conta**: ${back.reason} (${cite(back.evidence[0], back.evidence.at(-1))}) — é isso que liga o segundo IP ao caso [fonte:casos].`);
      const fb = caseAlerts.find((al) => al.rule_id === 'ssh-forca-bruta-com-acesso');
      if (fb) out.push(`- **Mesmo fato se repetindo**: as falhas de senha são a mesma assinatura repetida, não incidentes distintos [fonte:assinaturas].`);
    }
    const noise = (ctx.alerts_by_rule ?? []).filter((r) => !r.in_cases && r.category !== 'operacional');
    if (noise.length) out.push(`- **Fora do caso**: ${noise.map((r) => `${n(r.alerts)} alerta(s) de "${r.title.toLowerCase()}" de ${n(r.entities)} origem(ns)`).join('; ')} — sem IP, sessão ou conta em comum com o caso; é a radiação de fundo de um servidor exposto [fonte:alertas] [fonte:ruido_de_fundo].`);
    const op = (ctx.alerts_by_rule ?? []).filter((r) => r.category === 'operacional');
    if (op.length && ctx.bursts[0]) out.push(`- **Operacional, separado**: a rajada de ${n(ctx.bursts[0].errors)} erros de ${when(ctx.bursts[0].opened_at)} não compartilha IP nem conta com o caso (${cite(firstErr(ctx.bursts[0]))}) [fonte:rajadas_operacionais].`);
    lines['Correlação entre eventos'] = out.join('\n');
  }

  // ─────────────────────────────── hipoteses ─────────────────────────────────
  {
    const out = [];
    const pwd = (ctx.alerts ?? []).filter((al) => al.rule_id === 'ssh-login-senha-externo');
    const accEv = firstAccess ? ev(firstAccess) : null;
    // 1. causa / falha
    if (pwd.length || (accEv && accEv.message?.includes('Accepted password'))) {
      out.push(`- **Causa / falha** — login por senha exposto à internet. A favor: o acesso foi por SENHA a partir de IP público (${cite(firstAccess ?? pwd[0]?.evidence[0])}) e houve ${pwd.length} login(s) por senha vindos de fora [fonte:alertas]. Contra: não demonstrado no contexto se a senha era fraca, repetida ou vazada. Teste: conferir \`PasswordAuthentication\` em /etc/ssh/sshd_config e a política de senha da conta afetada.`);
    } else {
      out.push('- **Causa / falha** — examinada: o contexto não mostra configuração fraca que explique os eventos (nenhum login por senha vindo da internet) [fonte:alertas]. Teste: revisar a configuração do sshd e do servidor web mesmo assim.');
    }
    // 2. invasor
    if (lead) {
      const mitre = lead.mitre.filter((m) => /^T\d/.test(m)).slice(0, 8).join(', ');
      out.push(`- **Ação de invasor** — cadeia ${lead.stages.map((s) => STAGE_LABEL[s] ?? s).join(' → ')}${mitre ? ` (técnicas ${mitre})` : ''}. A favor: ${caseAlerts.filter((al) => RANK[al.severity] >= 3).map((al) => `${al.title.toLowerCase()} (${cite(al.evidence.at(-1))})`).join('; ')}. Contra: ${caseLogins.some((s) => s.ambiguous) ? 'a atribuição de parte dos comandos é ambígua' : 'nenhuma evidência contrária no contexto; os comandos estão atribuídos a uma única sessão'}. Teste: calcular o sha256 dos arquivos baixados e listar contas com UID 0 no /etc/passwd.`);
    } else if (ctx.actors.some((a) => a.role === 'atacante')) {
      out.push(`- **Ação de invasor** — tentativa sem sucesso: ${n(ctx.funnel.actors_by_role.atacante)} IP(s) com ataque sistemático [fonte:funil]. Contra: nenhum login aceito nem comando suspeito ligado a eles [fonte:sessoes_de_login]. Teste: confirmar que os IPs mais insistentes estão bloqueados.`);
    } else {
      out.push('- **Ação de invasor** — examinada e sem sustentação: nenhum ataque sistemático, acesso ou comando suspeito no lote [fonte:triagem].');
    }
    // 3. operacional / benigno
    const legit = ctx.logins.filter((s) => s.ip_role === 'legitimo');
    const crawl = ctx.background?.crawler;
    const benign = [];
    if (legit.length) benign.push(`${legit.length} sessão(ões) de login legítimas por chave a partir de rede interna (${cite(legit.slice(0, 2).map((s) => s.start_event))}) [fonte:sessoes_de_login]`);
    if (ctx.bursts[0]) benign.push(`uma rajada de ${n(ctx.bursts[0].errors)} erros em ${when(ctx.bursts[0].opened_at)} (${cite(firstErr(ctx.bursts[0]))}) [fonte:rajadas_operacionais]`);
    if (crawl?.actors) benign.push(`${n(crawl.actors)} robôs de busca com ${n(crawl.requests)} requisições sem sinal de ataque [fonte:ruido_de_fundo]`);
    out.push(`- **Operacional / benigno** — ${benign.length ? `existe atividade benigna no lote: ${benign.join('; ')}.` : 'não há atividade operacional relevante no lote.'} ${lead ? `Descartada como explicação do caso: o acesso veio de IP externo, por senha, depois de tentativas sistemáticas, e foi seguido de comandos de pós-invasão [fonte:casos].` : 'É a explicação mais simples para o que não está em caso.'} Teste: confirmar com a equipe os deploys e acessos administrativos do período.`);
    lines['Hipóteses'] = out.join('\n');
  }

  // ─────────────────────────────── causa raiz ────────────────────────────────
  if (lead) {
    const accTs = firstAccess ? ev(firstAccess).ts : '';
    // primeiro item vazio: o slice(1) abaixo pula a propria forca bruta
    const steps = ['', ...caseAlerts.filter((al) => RANK[al.severity] >= 3 && al.first_ts > accTs && al.rule_id !== 'ssh-forca-bruta-com-acesso').map((al) => `${al.title.toLowerCase()} (${cite(al.evidence.at(-1))})`)];
    lines['Causa raiz'] = `Causa raiz candidata, pela cadeia dos alertas: **acesso indevido por força bruta de senha no SSH, possibilitado por login por senha exposto à internet**, seguido de ${steps.slice(1).join(', ') || 'ações registradas no caso'}. Mecanismo: tentativas repetidas → login aceito → comandos na mesma sessão (${cite(firstAccess)}) [fonte:casos]. Não demonstrado no contexto: como a senha foi obtida e o que o binário baixado faz — isso exige perícia no servidor.`;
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
    const logins = ids.filter((id) => ACCEPTED.has(ev(id).type)).map((id) => ({ id, e: ev(id) }));
    for (const u of [...new Set(logins.map((x) => x.e.user))]) {
      const { id, e } = logins.find((x) => x.e.user === u);
      out.push(`- Conta **${u}** usada para entrar a partir de ${e.src_ip} (${cite(id)}).`);
    }
    for (const id of ids.filter((i) => ['privesc.uid0_account', 'persistence.account'].includes(ev(i).type))) {
      const e = ev(id);
      const name = /useradd[^\n]*\s(\S+)\s*$/.exec(e.cmd ?? '')?.[1] ?? /name=([^,]+)/.exec(e.message)?.[1];
      if (name && !out.some((l) => l.includes(`Conta **${name}** criada`))) out.push(`- Conta **${name}** criada${e.type === 'privesc.uid0_account' ? ' com UID 0 (poder de root)' : ''} (${cite(id)}).`);
    }
    for (const id of ids.filter((i) => ev(i).cmd)) {
      const c = ev(id).cmd;
      const file = /-O\s+(\S+)/.exec(c)?.[1] ?? (/(\/var\/log\/\S+)/.exec(c)?.[1]) ?? null;
      if (file) out.push(`- Arquivo ${code(file, 60)} ${/\/var\/log\//.test(file) ? 'adulterado' : 'gravado'} (${cite(id)}).`);
    }
    out.push('- Não demonstrado no contexto: acesso a dados de clientes, exfiltração ou indisponibilidade do site.');
    lines['Ativos impactados'] = [...new Set(out)].join('\n');
  }

  // ─────────────────────────────── recomendacoes ─────────────────────────────
  {
    const out = ['- [conter agora] Antes de mexer em qualquer coisa, copiar /var/log e os arquivos suspeitos para fora do servidor (preservar evidência).'];
    if (lead) {
      out.push(`- [conter agora] Bloquear ${lead.entities.ips.join(' e ')} no firewall e no WAF (${cite(lead.evidence[0])}).`);
      const accounts = lead.entities.users;
      if (accounts.length) out.push(`- [conter agora] Travar as contas ${accounts.join(', ')} (\`usermod -L\`) e encerrar as sessões abertas (${cite(firstAccess)}).`);
      const seen = new Set();
      for (const al of caseAlerts) {
        for (const r of al.response ?? []) {
          if (seen.has(r)) continue;
          seen.add(r);
          // as linhas genericas acima ja cobrem bloquear IP e travar conta
          if (/^Bloquear (o IP|a conta)|^Encerrar as sess|^Investigar o IP/i.test(r)) continue;
          if (/PasswordAuthentication/.test(r) && [...seen].some((x) => x !== r && /PasswordAuthentication/.test(x))) continue;
          const tag = /^(Bloquear|Encerrar|Isolar|Travar)/i.test(r) ? 'conter agora' : /^(Preservar|Remover|Copiar|Procurar|Verificar|Investigar)/i.test(r) ? 'erradicar' : /^(Desativar|Trocar|Configurar|Reativar|Garantir|Exigir|Conferir)/i.test(r) ? 'recuperar' : 'monitorar';
          out.push(`- [${tag}] ${r} (${cite(al.evidence.at(-1))}).`);
        }
      }
      out.push('- [monitorar] Manter a Guarda ativa sobre os logs do servidor e acompanhar novos logins dos IPs e contas do caso [fonte:casos].');
    } else if (ctx.actors.some((a) => a.role === 'atacante')) {
      out.push('- [recuperar] Exigir login SSH só por chave e ativar bloqueio automático de quem insiste (fail2ban) [fonte:atores].');
      out.push('- [monitorar] Acompanhar os IPs mais insistentes [fonte:alertas].');
    } else {
      out.push('- [monitorar] Nenhuma ação urgente; manter a coleta e a Guarda ativas [fonte:triagem].');
    }
    // ordem de execucao
    const order = ['conter agora', 'erradicar', 'recuperar', 'monitorar'];
    lines['Recomendações'] = [...new Set(out)].sort((a, b) => order.indexOf(/\[(.+?)\]/.exec(a)[1]) - order.indexOf(/\[(.+?)\]/.exec(b)[1])).join('\n');
  }

  // ─────────────────────────────── confianca ─────────────────────────────────
  {
    let pct = 50;
    let why = 'associação consistente, cadeia aberta';
    if (lead && firstAccess && caseLogins.some((s) => s.commands.length) && !caseLogins.some((s) => s.ambiguous)) {
      pct = 85;
      why = 'cadeia fechada: tentativas, login aceito e comandos atribuídos à mesma sessão';
    } else if (lead) {
      pct = 70;
      why = 'caso aberto pela Guarda, mas sem todos os elos da cadeia demonstrados';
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
    const list = [...cited].filter((id) => ev(id)).sort();
    const out = list.slice(0, 30).map((id) => {
      const e = ev(id);
      return `- ${id} — ${typeLabel(e.type)} em ${when(e.ts)}: ${code(e.message, 140)} (${e.raw_ref.file}:${e.raw_ref.line_no})`;
    });
    if (list.length > 30) out.push(`- … mais ${list.length - 30} linhas citadas acima, todas clicáveis na tela.`);
    out.push('- Contagens e agregados: [fonte:funil] (volume do lote), [fonte:atores] (papel de cada IP), [fonte:casos] e [fonte:alertas] (regras da Guarda), [fonte:sessoes_de_login] (comandos por login).');
    lines['Evidências'] = out.join('\n');
  }

  const markdown = REPORT_HEADERS.map((h) => `## ${h}\n${lines[h]?.trim() || '(sem evidência suficiente no contexto)'}`).join('\n\n');
  return { markdown, cited: [...cited] };
}

export { VERDICT_LABEL };
