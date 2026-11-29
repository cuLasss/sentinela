import { useMemo, useState } from 'react';
import { Icon } from './ui.jsx';

/**
 * CONTER AGORA — os comandos exatos, montados a partir do caso.
 *
 * Quem nao tem equipe de seguranca sabe o que fazer ("bloqueie o IP") mas nao
 * sabe COMO. Aqui vai o comando pronto, com botao de copiar, na ordem certa:
 * preservar prova, cortar o acesso, tirar a porta dos fundos.
 *
 * Seguranca: parte do log e escrita pelo atacante. So entra em comando o valor
 * que passa em validacao estrita (IP, nome de conta Linux, nome de arquivo sem
 * aspas nem espaco); o resto vira "confira manualmente". Copiar e colar nunca
 * pode virar injecao de comando.
 */

const SERVICE = /^(?:www-data|nginx|apache|httpd|nobody|daemon|php-fpm|tomcat\d*|node|caddy)$/;
const IPV4 = /^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const IPV6 = /^[0-9a-f:]{2,39}$/i;
const PRIVATE = /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1$|f[cd][0-9a-f]{2}:|fe80:)/i;
const LINUX_USER = /^[a-z_][a-z0-9_.-]{0,31}\$?$/;
const SAFE_FILE = /^[\w.-]{1,120}$/;
const SCRIPT = /\.(php\d?|phtml|phar|jspx?|aspx?|cgi)$/i;
const isIp = (x) => IPV4.test(x) || (IPV6.test(x) && x.includes(':'));

// paginas do proprio site: tirar do ar derruba o site (o invasor pode ter alterado o
// arquivo, mas a saida e conferir, nao mover)
const CORE_PAGE = /^(?:index|default|home|login|wp-[\w-]+|xmlrpc|admin-ajax|update|upload|config|configuration|settings)\.php\d?$/i;
// so vai para a quarentena o script que mora onde o site guarda arquivo enviado
// (ou plugin/tema novo); fora disso e arquivo do proprio site: conferir, nao mover
const QUARANTINE_DIR = /\/(?:uploads?|arquivos|anexos|files|user-?content|media|storage|images?|tmp|wp-content\/(?:plugins|themes|uploads))\//i;
const CORE_DIR = /\/wp-(?:admin|includes)\//i;
// so bloqueia no firewall quem a analise trata como atacante; o resto do caso
// (conta ligada por sessao ambigua, IP legitimo) vai para "confirmar"
const BLOCK_ROLES = new Set(['invasor', 'atacante']);
// IP que carrega boa parte do trafego do site e o proxy, o balanceador ou a CDN:
// bloquear derruba o site para todo mundo
const SHARED_SHARE = 0.6; // proxy de verdade carrega quase tudo; atacante insistente num log pequeno chega a ~40%

export function containmentSteps(c, alerts, events, ov = null) {
  const ev = (id) => events?.[id];
  const evidence = alerts.flatMap((a) => a.evidence.map(ev)).filter(Boolean);
  const steps = [{ title: 'Guardar as provas antes de mexer em qualquer coisa', cmds: ['sudo tar czf /root/evidencias-$(date +%F-%H%M).tgz /var/log'] }];

  const webTotal = ov?.funnel?.web_requests ?? 0;
  const shareOf = (ip) => {
    const a = (ov?.actors ?? []).find((x) => x.ip === ip);
    return webTotal >= 100 && a?.web?.requests ? a.web.requests / webTotal : 0;
  };
  const candidates = c.entities.ips.filter((ip) => isIp(ip) && !PRIVATE.test(ip));
  const shared = candidates.filter((ip) => shareOf(ip) >= SHARED_SHARE);
  const roleOf = (ip) => (ov?.actors ?? []).find((x) => x.ip === ip)?.role ?? null;
  // sem a lista de atores (ou IP fora dela), vale o caso inteiro, como antes
  const toBlock = (ip) => {
    const r = roleOf(ip);
    return !ov?.actors || r === null || BLOCK_ROLES.has(r);
  };
  const ips = candidates.filter((ip) => !shared.includes(ip) && toBlock(ip));
  // IP ligado ao caso so pela conta ou por sessao de atribuicao ambigua (o admin que
  // entrou depois do invasor, na mesma conta): o backend o separa do caso
  const ambiguous = (c.entities.ambiguous_ips ?? []).filter((ip) => isIp(ip) && !PRIVATE.test(ip) && !candidates.includes(ip));
  // entre os que vao ser bloqueados, quem carrega fatia grande do trafego pode ser
  // um de varios proxies (atras de 3 proxies, cada um tem ~33%): avisa no passo
  const heavy = candidates.filter((ip) => !shared.includes(ip) && toBlock(ip) && shareOf(ip) >= 0.15);
  const confirmFirst = [...candidates.filter((ip) => !shared.includes(ip) && !toBlock(ip)), ...ambiguous];
  // caso com prova (critico, ou com o IP de acesso comprovado) fala em invasor; sem
  // prova, o login pode ter sido do proprio dono da conta: confirmar antes de bloquear
  const proven = c.severity === 'critica' || (c.entities.access_ips?.length ?? 0) > 0;
  const firewallNote = 'Confira com sudo ufw status: com o ufw desligado, a regra fica guardada mas não vale (antes de ligar, libere o SSH: sudo ufw allow OpenSSH).';
  // "insert 1" poe o bloqueio na frente de qualquer liberacao; num ufw ainda sem
  // regra nenhuma ele falha ("Invalid position"), e o deny comum resolve
  if (ips.length)
    steps.push({
      title: proven ? (ips.length > 1 ? 'Bloquear os IPs do invasor' : 'Bloquear o IP do invasor') : ips.length > 1 ? 'Bloquear os IPs suspeitos, depois de confirmar' : 'Bloquear o IP suspeito, depois de confirmar',
      cmds: ips.map((ip) => `sudo ufw insert 1 deny from ${ip} || sudo ufw deny from ${ip}`),
      note: [
        proven ? '' : 'Sem prova de invasão: confirme com o dono da conta que o acesso não foi dele (um IP de casa ou do escritório também erra senha).',
        heavy.length ? `${heavy.map((ip) => `${ip} responde por ${Math.round(shareOf(ip) * 100)}% das requisições do site`).join('; ')}: se for o seu proxy, balanceador ou CDN, não bloqueie aqui (derruba o site); bloqueie o IP real, do cabeçalho X-Forwarded-For, no proxy.` : '',
        firewallNote,
      ]
        .filter(Boolean)
        .join(' '),
    });
  if (confirmFirst.length)
    steps.push({
      title: confirmFirst.length > 1 ? `Confirmar antes de bloquear: ${confirmFirst.join(', ')}` : `Confirmar antes de bloquear: ${confirmFirst[0]}`,
      cmds: [],
      note: 'Estão no caso sem prova de que são o invasor: pode ser você, alguém do time entrando depois dele na mesma conta, ou um acesso legítimo. Pergunte a quem usa a conta (ou confira o IP) antes de bloquear.',
    });
  for (const ip of shared)
    steps.push({
      title: `Não bloqueie ${ip} no firewall`,
      cmds: [],
      note: `Ele responde por ${Math.round(shareOf(ip) * 100)}% das requisições do site: deve ser o proxy, o balanceador ou a CDN, e bloquear derruba o site para todo mundo. Descubra o IP real do visitante (cabeçalho X-Forwarded-For, no proxy) e bloqueie lá.`,
    });

  // cortar a saida so com execucao provada: o endereco que aparece numa URL foi
  // escrito por quem fez a requisicao, nao prova que o servidor o contatou
  const out = (c.entities.iocs ?? []).filter((x) => IPV4.test(x) && !PRIVATE.test(x));
  if (out.length && proven) steps.push({ title: 'Cortar a saída para o servidor de onde vem a ferramenta', cmds: out.map((ip) => `sudo ufw insert 1 deny out to ${ip} || sudo ufw deny out to ${ip}`) });

  // chave SSH plantada: a porta dos fundos que sobrevive a troca de senha
  if (evidence.some((e) => e.type === 'persistence.ssh_key' || e.cmd_type === 'persistence.ssh_key'))
    steps.push({
      title: 'Tirar a chave SSH que o invasor plantou',
      cmds: ['sudo cat -n /root/.ssh/authorized_keys', `sudo sh -c 'for f in /home/*/.ssh/authorized_keys; do echo "== $f"; cat -n "$f"; done'`],
      note: 'Apague as linhas de chave que você não reconhece (a do invasor costuma ser a última) e só depois troque as senhas.',
    });

  const scripts = [...new Set(evidence.filter((e) => e.http?.path && e.http.status < 400).map((e) => e.http.path.split('?')[0]).filter((p) => SCRIPT.test(p)))];
  for (const p of scripts.slice(0, 2)) {
    const name = p.split('/').pop();
    if (CORE_PAGE.test(name) || CORE_DIR.test(p) || !QUARANTINE_DIR.test(p)) {
      steps.push({
        title: `Conferir ${p} (sem tirar do ar)`,
        cmds: [],
        note: 'É uma página do próprio site: tirar do ar derruba o site. Compare o arquivo com o original (do backup ou do pacote do sistema) e veja se alguém o alterou; só troque pelo original se estiver diferente.',
      });
    } else if (SAFE_FILE.test(name)) {
      steps.push({
        title: `Tirar do ar o script ${p}`,
        cmds: [`sudo find / -xdev -type f -name '${name}' 2>/dev/null`, 'sudo install -d -m 700 /root/quarentena && sudo mv CAMINHO_ENCONTRADO /root/quarentena/'],
        note: 'Troque CAMINHO_ENCONTRADO pelo resultado do primeiro comando. Depois, configure o servidor web para não executar scripts na pasta de uploads.',
      });
    } else steps.push({ title: `Tirar do ar o script ${p}`, cmds: [], note: 'Nome de arquivo incomum: localize e isole manualmente (não vamos montar comando com ele).' });
  }

  const cronUsers = [...new Set(evidence.filter((e) => e.via === 'cron' && e.user).map((e) => e.user))];
  for (const u of cronUsers) {
    if (LINUX_USER.test(u)) steps.push({ title: `Apagar o agendamento malicioso do cron de ${u}`, cmds: [`sudo crontab -l -u ${u}`, `sudo crontab -e -u ${u}`], note: 'Apague só a linha que baixa e executa algo de fora; as outras podem ser do próprio site.' });
  }

  const created = new Set(evidence.filter((e) => e.type === 'privesc.uid0_account' || e.type === 'persistence.account').map((e) => e.target_user).filter(Boolean));
  const uid0 = new Set(evidence.filter((e) => e.type === 'privesc.uid0_account' || e.type === 'privesc.uid0_session').map((e) => e.target_user ?? e.user).filter(Boolean));
  for (const u of c.entities.users.filter((x) => !SERVICE.test(x))) {
    if (!LINUX_USER.test(u)) continue;
    // o root nunca: travado, o servidor fica sem acesso de emergencia e o cron do
    // root para. O caminho e trocar a senha e fechar o login direto de root
    if (u === 'root') {
      steps.push({
        title: 'Proteger o root (sem travar a conta)',
        cmds: ['sudo passwd root', "sudo sed -i 's/^#\\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config && sudo sshd -t && sudo systemctl reload ssh"],
        note: 'Não trave o root: o servidor ficaria sem acesso de emergência e o cron do root pararia. Troque a senha e feche o login direto de root pelo SSH (entre com o seu usuário e use sudo).',
      });
      continue;
    }
    // conta com UID 0 e o proprio root para o sistema: "loginctl terminate-user"
    // (e pkill -u) resolvem pelo UID e derrubariam todas as sessoes de root,
    // inclusive a de quem esta consertando. Trava pelo nome e apaga a linha dela
    if (uid0.has(u)) {
      steps.push({
        title: `Desativar a conta ${u} (UID 0, um root disfarçado)`,
        cmds: [`sudo usermod -L -e 1 ${u}`, 'sudo vipw', 'sudo vipw -s'],
        note: `Não use loginctl nem pkill com ${u}: com UID 0, o sistema a confunde com o root e derruba as suas próprias sessões. Trave pelo nome e, no vipw e no vipw -s, apague só a linha que começa com "${u}:".`,
      });
      continue;
    }
    steps.push({
      title: created.has(u) ? `Desativar a conta ${u}, criada pelo invasor` : proven ? `Travar a conta ${u} e derrubar as sessões dela` : `Se o acesso não foi do dono: travar a conta ${u}`,
      cmds: [`sudo usermod -L -e 1 ${u}`, `sudo loginctl terminate-user ${u}`],
    });
  }
  return steps;
}

function CopyCmd({ cmd }) {
  const [ok, setOk] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(cmd);
      setOk(true);
      setTimeout(() => setOk(false), 1_500);
    } catch {
      /* sem permissao de area de transferencia: o comando continua visivel para copiar a mao */
    }
  };
  return (
    <div className="cmd">
      <code>{cmd}</code>
      <button type="button" className="btn btn-sm" onClick={copy} aria-label={`Copiar o comando: ${cmd}`}>
        <Icon name={ok ? 'check' : 'copy'} size={14} /> {ok ? 'Copiado' : 'Copiar'}
      </button>
    </div>
  );
}

export default function Containment({ c, alerts, events, ov = null }) {
  const [open, setOpen] = useState(false);
  const steps = useMemo(() => containmentSteps(c, alerts, events, ov), [c, alerts, events, ov]);
  if (steps.length < 2) return null;
  return (
    <>
      <button type="button" className="btn btn-ghost btn-sm" style={{ justifySelf: 'start' }} aria-expanded={open} onClick={() => setOpen((v) => !v)}>
        <Icon name="terminal" size={16} /> Conter agora
      </button>
      {open && (
        <div className="contain card">
          <ol>
            {steps.map((s) => (
              <li key={s.title}>
                <b>{s.title}</b>
                {s.cmds.map((cmd) => (
                  <CopyCmd key={cmd} cmd={cmd} />
                ))}
                {s.note && <span className="small muted">{s.note}</span>}
              </li>
            ))}
          </ol>
          <p className="small muted">Revise antes de rodar. Os comandos usam só valores validados do caso (IPs, contas, nomes de arquivo); o que não passa na validação fica para conferir à mão.</p>
        </div>
      )}
    </>
  );
}
