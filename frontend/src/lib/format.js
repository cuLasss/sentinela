/** Formatacao e vocabulario da tela — um lugar so para cada rotulo. */

const nf = new Intl.NumberFormat('pt-BR');
export const n = (v) => nf.format(Number(v ?? 0));
export const hms = (ts) => (ts ? ts.slice(11, 19) : '');
export const dm = (ts) => (ts ? `${ts.slice(8, 10)}/${ts.slice(5, 7)}` : '');
export const when = (ts) => (ts ? `${dm(ts)} ${hms(ts)}` : '');

export function bytes(b) {
  const v = Number(b ?? 0);
  if (v < 1024) return `${v} B`;
  if (v < 1024 ** 2) return `${(v / 1024).toFixed(0)} KB`;
  if (v < 1024 ** 3) return `${(v / 1024 ** 2).toFixed(v < 10 * 1024 ** 2 ? 1 : 0)} MB`;
  return `${(v / 1024 ** 3).toFixed(1)} GB`;
}

export function duration(ms) {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min ${s % 60} s`;
  const h = ms / 3_600_000;
  return h < 24 ? `${h.toFixed(1).replace('.', ',')} h` : `${(h / 24).toFixed(1).replace('.', ',')} dias`;
}

export const span = (a, b) => (a && b ? duration(Date.parse(b) - Date.parse(a)) : '');

export const SEVERITY = {
  critica: 'Crítica',
  alta: 'Alta',
  media: 'Média',
  baixa: 'Baixa',
  info: 'Info',
};
export const SEV_RANK = { critica: 4, alta: 3, media: 2, baixa: 1, info: 0 };

export const ROLE = {
  invasor: 'Invasor',
  suspeito: 'Acesso suspeito',
  atacante: 'Atacante sem sucesso',
  ruido: 'Ruído de fundo',
  crawler: 'Robô de busca',
  legitimo: 'Legítimo',
  normal: 'Tráfego comum',
};
export const ROLE_HELP = {
  invasor: 'tentou e conseguiu acesso',
  suspeito: 'entrou depois de tentativas, sem prova de invasão (pode ser o dono da conta errando a senha: confirme com ele)',
  atacante: 'atacou de forma sistemática, sem acesso',
  ruido: 'poucas tentativas soltas: o barulho comum da internet',
  crawler: 'robô de busca conhecido, sem sinal de ataque',
  legitimo: 'acesso aceito sem histórico de tentativa',
  normal: 'só navegação comum',
};

export const STAGES = [
  { id: 'reconhecimento', label: 'Reconhecimento', help: 'mapear o alvo' },
  { id: 'acesso_inicial', label: 'Acesso inicial', help: 'entrar no sistema' },
  { id: 'execucao', label: 'Execução', help: 'rodar código próprio' },
  { id: 'descoberta', label: 'Descoberta', help: 'conhecer o ambiente' },
  { id: 'escalada', label: 'Escalada de privilégio', help: 'virar root' },
  { id: 'persistencia', label: 'Persistência', help: 'garantir a volta' },
  { id: 'evasao', label: 'Evasão de defesa', help: 'apagar rastros' },
  { id: 'exfiltracao', label: 'Coleta e exfiltração', help: 'levar os dados' },
];
export const STAGE_LABEL = Object.fromEntries(STAGES.map((s) => [s.id, s.label]));

export const VERDICT = {
  incidente_confirmado: { label: 'Incidente confirmado', icon: 'alert' },
  atividade_suspeita: { label: 'Atividade suspeita', icon: 'eye' },
  tentativa_sem_sucesso: { label: 'Tentativas sem sucesso', icon: 'shield' },
  problema_operacional: { label: 'Problema operacional', icon: 'server' },
  sem_sinal: { label: 'Sem sinal de incidente', icon: 'check' },
};

const ENTITY = { src_ip: 'IP', host: 'host', user: 'usuário', target_user: 'conta criada', conta: 'conta', 'raw_ref.file': 'arquivo' };
/** "src_ip=1.2.3.4 host=web-01" vira "IP 1.2.3.4 · host web-01". */
export const entityLabel = (group) =>
  Object.entries(group ?? {})
    .map(([k, v]) => `${ENTITY[k] ?? k} ${v}`)
    .join(' · ');

export const UA = { navegador: 'navegador', crawler: 'robô de busca', scanner: 'scanner', ferramenta: 'ferramenta', vazio: 'sem agente', outro: 'outro' };

export function mitreUrl(t) {
  if (!t) return null;
  if (t.startsWith('AML.')) return `https://atlas.mitre.org/techniques/${t}`;
  return `https://attack.mitre.org/techniques/${t.replace('.', '/')}/`;
}

/** Cor da timeline pela fase: o que e pos-acesso e critico; reconhecimento, medio. */
export function stageSeverity(ev) {
  if (!ev) return 'info';
  if (ev.type === 'auth.ssh.accepted' || ev.type === 'auth.ssh.root_accepted') return 'critica';
  if (['execucao', 'escalada', 'persistencia', 'evasao', 'descoberta', 'exfiltracao'].includes(ev.stage)) return ev.level === 'info' ? 'alta' : 'critica';
  if (ev.stage === 'acesso_inicial') return 'alta';
  if (ev.stage === 'reconhecimento') return 'media';
  return 'info';
}

export const slug = (s) =>
  String(s)
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/(^-|-$)/g, '');
