/**
 * PERGUNTAS SUGERIDAS — geradas do contexto real, nao de uma lista fixa.
 *
 * Cada sugestao so aparece se o dado que ela investiga EXISTE, e ja carrega o
 * numero ou o nome concreto (IP, conta, sessao). Assim a pergunta ensina ao
 * operador o que o sistema sabe, e a ordem segue a de um investigador: entrou?
 * o que fez? por onde? o que eu faco agora? pode ser alarme falso?
 */

const n = (v) => Number(v ?? 0).toLocaleString('pt-BR');
const hms = (ts) => (ts ? ts.slice(11, 19) : '');

export function sugerirPerguntas(ctx, { max = 6 } = {}) {
  if (!ctx) return [];
  const out = [];
  const invasor = ctx.actors?.find((a) => a.role === 'invasor');
  const atacantes = ctx.actors?.filter((a) => a.role === 'atacante') ?? [];
  const sessao = ctx.logins?.find((s) => s.suspicious > 0);
  const crawlers = ctx.background?.crawler?.actors ?? 0;
  const ruido = ctx.background?.ruido?.actors ?? 0;

  if (invasor) {
    const acc = invasor.ssh.accepted[0];
    out.push({
      etiqueta: 'acesso',
      texto: `O IP ${invasor.ip} fez ${n(invasor.ssh.failed)} tentativas e entrou${acc ? ` como "${acc.user}" às ${hms(acc.ts)}` : ''}. Como ele conseguiu — senha fraca, senha vazada ou outra coisa? Cite as linhas.`,
    });
  }
  const suspeito = !invasor ? ctx.actors?.find((a) => a.role === 'suspeito') : null;
  if (suspeito) {
    const acc = suspeito.ssh.accepted[0];
    out.push({
      etiqueta: 'acesso suspeito',
      texto: `O IP ${suspeito.ip} entrou${acc ? ` como "${acc.user}" às ${hms(acc.ts)}` : ''} depois de ${n(suspeito.ssh.failed)} senha(s) errada(s). Isso parece o dono da conta errando a senha ou alguém que adivinhou? O que confirmaria cada hipótese?`,
    });
  }
  if (sessao) {
    out.push({
      etiqueta: 'pós-invasão',
      texto: `O que foi executado na sessão ${sessao.id} (${sessao.user} de ${sessao.ip}) e o que cada comando significa? Separe reconhecimento, persistência e apagamento de rastro.`,
    });
  }
  if (invasor || sessao) {
    out.push({
      etiqueta: 'contenção',
      texto: 'O que eu faço AGORA para conter o incidente sem destruir evidência? Liste em ordem, com o comando ou ajuste de cada passo.',
    });
  }
  if (ctx.injections?.length) {
    out.push({
      etiqueta: 'prompt injection',
      texto: `Encontramos ${n(ctx.injections.length)} texto(s) no log tentando dar ordens a uma IA. De onde vieram, o que pediam e isso mudou alguma conclusão?`,
    });
  }
  if (!invasor && atacantes.length) {
    out.push({
      etiqueta: 'risco',
      texto: `${n(atacantes.length)} IP(s) atacaram de forma sistemática sem conseguir entrar. Algum chegou perto? O que bloquear primeiro?`,
    });
  }
  if (crawlers || ruido) {
    out.push({
      etiqueta: 'falso positivo',
      texto: `Quais eventos são só ruído${crawlers ? ` (como os ${n(crawlers)} robôs de busca)` : ''} e não devem gerar alarme? Por que não são ataque?`,
    });
  }
  if (ctx.bursts?.length) {
    const b = ctx.bursts[0];
    out.push({
      etiqueta: 'operacional',
      texto: `A rajada de ${n(b.errors)} erros em ${b.host ?? 'um host'} (${b.programs?.join(', ')}) tem relação com o ataque ou é um problema operacional separado?`,
    });
  }
  if (!out.length) {
    out.push({ etiqueta: 'resumo', texto: 'Existe algum sinal de ataque neste lote? Se não, o que o log mostra de mais relevante?' });
  }
  out.push({ etiqueta: 'lacunas', texto: 'O que este lote NÃO permite afirmar, e quais logs eu deveria coletar para fechar a investigação?' });
  return out.slice(0, max);
}
