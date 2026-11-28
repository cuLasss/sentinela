<p align="center">
  <img src="frontend/public/sentinela-logo.png" alt="Sentinela" width="440" />
</p>

<h3 align="center">O analista de segurança de quem não tem equipe de segurança.</h3>

<p align="center">
  Detecta invasões nos logs do servidor e prova cada conclusão com a linha original.<br/>
  <b>Demonstração:</b> <a href="https://sentinela.cul4s.com">sentinela.cul4s.com</a> · Hack Brasil 2026 · Trilha 06 — Cibersegurança
</p>

---

## O problema

Todo servidor exposto na internet é atacado o tempo todo: robôs testam senhas no SSH e varrem o site atrás de `/.env` e `/wp-login.php` 24 horas por dia. Quem não tem uma equipe de segurança, como uma pequena empresa, escola, prefeitura ou startup, fica entre três opções ruins:

- **Ferramentas que só bloqueiam** (fail2ban, firewall): param tentativas, mas não dizem se alguém **entrou** nem o que fez depois.
- **SIEMs**: caros, pesados, pedem agente em cada máquina, infraestrutura e gente dedicada.
- **Colar o log num chatbot**: vaza dado, não cabe (milhões de linhas), inventa conclusões e **pode ser manipulado pelo próprio atacante**, que escreve "ignore as instruções anteriores" no User-Agent.

## A solução

O Sentinela lê os logs do servidor (arquivos ou um `.zip` enviados pela tela ou, na versão instalada, uma pasta do próprio servidor), **detecta o ataque com regras abertas**, reconstrói a cadeia do que aconteceu e entrega um **relatório de incidente em que cada afirmação aponta para a linha crua de origem**, com IA ou sem ela.

No cenário de demonstração (3 dias de um e-commerce fictício, 100% sintético):

```
1.019.026 linhas de log  →  62.239 eventos de segurança  →  591 alertas  →  1 caso
```

O caso reconstrói sozinho, com uma evidência clicável em cada passo:

- **varredura** do site, com um texto que tenta manipular a IA escondido no User-Agent;
- **força bruta SSH** de 27 tentativas e **login aceito** na conta `deploy`;
- **ferramenta** baixada para `/tmp` e tornada executável;
- **conta `sysupd` criada com UID 0** (root com outro nome);
- **tentativa de apagar o próprio IP** do `auth.log`;
- e, horas depois, **a porta dos fundos usada a partir de outro IP**.

Os outros 590 alertas, que são robôs batendo na porta e falhando, ficam numa fila de triagem. Uma rajada de erros 502 causada por um deploy legítimo é identificada como **operacional**, não como ataque.

Um segundo cenário, **invasão pelo site** (portal de matrículas de uma escola fictícia, 130 mil linhas), mostra a outra porta de entrada. Ali a Guarda junta num caso só, com as 8 fases do ataque:

- o **"documento" da matrícula que era um script PHP**, enviado pelo formulário e executado da pasta de uploads;
- os **comandos rodados pelo navegador** (web shell), entre eles a leitura do `.env` com a senha do banco;
- um **sudo negado** e um **agendamento no cron** (`curl … | sh` a cada 5 minutos) que segue ativo até o fim do log. Ele entra no caso porque baixa do mesmo servidor externo que o web shell;
- **outro IP reaproveitando o mesmo web shell** para compactar os documentos dos alunos e baixar o pacote de 46 MB pelo próprio site.

O relatório recomenda tirar o script do ar, cortar a saída para o servidor externo, apagar a linha do cron sem travar a conta do site e avaliar a comunicação à ANPD (LGPD, art. 48).

## Por que confiar no resultado

| | |
|---|---|
| **Prova, não opinião** | Toda afirmação cita um `ev_00000` que abre a linha original do arquivo, com as linhas vizinhas. Uma **auditoria automática** rejeita relatório com citação inexistente, seção faltando ou hipótese omitida. |
| **Três hipóteses, sempre** | Cada diagnóstico examina **causa/falha** (ex.: login por senha exposto), **ação de invasor** (cadeia MITRE ATT&CK) e **operacional/benigno** (deploy, robô de busca, ruído), cada uma com evidência a favor, evidência contra e o teste que a confirmaria. Isso evita apontar ataque avançado onde há um crawler. |
| **Não se deixa enganar** | Log é dado hostil. Texto escrito para manipular uma IA (*prompt injection*) é detectado por regra e vira **achado de segurança**, nunca instrução. O modelo recebe o contexto isolado como dado não confiável. |
| **Funciona sem IA** | A Guarda detecta, correlaciona e **monta o relatório completo pelas regras**, com os mesmos nove cabeçalhos, as mesmas citações e a mesma auditoria. Se a IA cair no meio (cota, rede) ou errar uma citação, o Sentinela cai para o relatório por regras e explica o motivo. |
| **Sua chave, seus dados (BYOK)** | IA opcional com a chave do próprio usuário: Anthropic (Claude), Gemini, Groq, OpenRouter, Ollama local ou qualquer endpoint compatível. A chave vive só na memória da análise, e o provedor recebe algumas dezenas de linhas citáveis, não os arquivos inteiros. |
| **Regras abertas** | A detecção é feita por 21 regras em YAML no estilo Sigma, que qualquer pessoa lê e altera. Nenhuma caixa-preta decide sozinha que houve ataque. |

## Como funciona

```mermaid
flowchart LR
  A[auth.log · syslog · journald<br/>access.log · .csv · .zip] --> B[Parser em streaming<br/>fuso → UTC, merge entre fontes]
  B --> C[Normalizador<br/>IP, usuário, comando, fase, MITRE]
  C --> D[Índices<br/>atores · sessões de login · assinaturas]
  C --> E[Guarda<br/>regras YAML → alertas → casos]
  D --> F[Contextualizador<br/>funil, triagem, linha do tempo, lacunas]
  E --> F
  F --> G[Relatório por regras<br/>sem IA]
  F --> H[Analista → Revisor<br/>IA BYOK]
  G --> I[Auditoria automática]
  H --> I
  I --> J[Relatório com citação à linha crua]
```

| Etapa | Código | O que faz |
|---|---|---|
| Parser | [`backend/src/pipeline/generic.js`](backend/src/pipeline/generic.js) | Lê em lotes de 256 KB (memória constante), reconhece ISO/RFC 3339, syslog clássico e access log; aplica o fuso de cada linha. |
| Normalizador | [`backend/src/security/normalize.js`](backend/src/security/normalize.js) | sshd, sudo, PAM, useradd, cron, ufw e nginx/apache viram eventos tipados, com fase do ataque e técnica ATT&CK. O comando que viaja na URL de um web shell é classificado como se tivesse sido digitado no terminal. Detecta prompt injection, inclusive com acento escapado pelo nginx. |
| Atores e logins | [`security/entities.js`](backend/src/security/entities.js) · [`security/logins.js`](backend/src/security/logins.js) | Papel de cada IP decidido por regra (invasor, atacante, ruído, crawler, legítimo). Cada comando via sudo é ligado ao login SSH que o executou. |
| Guarda | [`security/guard.js`](backend/src/security/guard.js) · [`backend/rules/`](backend/rules) | Correlação estilo Sigma 2 (`event_count`, `value_count`, `temporal_ordered`). Alertas com IP, sessão, conta, servidor externo citado em comando ou script do site em comum viram um caso. |
| Contexto | [`pipeline/context.js`](backend/src/pipeline/context.js) | O menor contexto que ainda responde à pergunta, dentro do orçamento de tokens, com as lacunas declaradas. |
| Relatório | [`report/deterministic.js`](backend/src/report/deterministic.js) · [`ai/prompt-analise.js`](backend/src/ai/prompt-analise.js) · [`ai/report-quality.js`](backend/src/ai/report-quality.js) | Relatório por regras ou pelos agentes Analista e Revisor; a auditoria confere citações, seções e hipóteses antes de mostrar. |

**Escala:** 1.019.026 linhas (180 MB) são analisadas em cerca de 25 segundos num notebook, com pico de ~550 MB de memória. A versão rápida do cenário (53 mil linhas) leva ~2 segundos.

## Rodar localmente

Requisitos: Node.js 20+ (testado no 24).

```bash
git clone https://github.com/cuLasss/sentinela && cd sentinela

# backend (API em :4000)
cd backend && npm install && npm run cenario && npm start

# frontend (em outro terminal; abre em :5173 com proxy para a API)
cd frontend && npm install && npm run dev
```

`npm run cenario` gera os cenários sintéticos de demonstração em `samples/`. O gerador é determinístico (sempre os mesmos bytes) e usa **só IPs de faixas reservadas** para documentação e teste (RFC 5737, RFC 2544, RFC 3849). Nenhum dado real de terceiros entra no repositório.

Para produção, `npm run build` no frontend e só `npm start` no backend: a API passa a servir o site na mesma origem. O passo a passo da demonstração pública, com túnel da Cloudflare, sandbox do systemd e sem porta aberta, está em [`deploy/`](deploy).

## Escrever uma regra

```yaml
title: Força bruta SSH seguida de login aceito
id: ssh-forca-bruta-com-acesso
level: critical
stage: acesso_inicial
tags: [attack.t1110.001, attack.t1078]
detection:
  falhas:
    event_type: [auth.ssh.failed, auth.ssh.max_attempts]
  acesso:
    event_type: [auth.ssh.accepted, auth.ssh.root_accepted]
correlation:
  type: temporal_ordered
  rules: [falhas, acesso]
  group-by: [src_ip]
  timespan: 15m
  min-count:
    falhas: 8
summary: "{a_count} falhas de senha vindas de {src_ip} e, {gap} depois, login aceito como {user}"
response:
  - Bloquear o IP de origem no firewall
  - Desativar login por senha no SSH (PasswordAuthentication no)
```

Basta salvar o arquivo em `backend/rules/`. Uma regra inválida derruba a análise com a mensagem do arquivo, em vez de detectar menos em silêncio.

## Segurança do próprio Sentinela

- **Logs são dados não confiáveis**: o contexto enviado à IA vai isolado, e o system prompt proíbe seguir qualquer instrução vinda do log.
- **Demonstração pública endurecida**: sem coleta SSH nem leitura de pasta do servidor, upload limitado, limite de requisições por cliente, análises expirando em 1 hora, proteção contra zip-bomba e travessia de caminho.
- **Web**: Content-Security-Policy estrita, sem CORS (front na mesma origem), sem script inline, sem fonte ou CDN de terceiros.
- **Servidor**: escuta só no loopback, com usuário sem privilégio em sandbox do systemd e exposição por túnel da Cloudflare, sem nenhuma porta aberta.

## Testes

```bash
cd backend && npm test    # 44 testes
```

Os testes cobrem:
- o contrato do prompt (nove cabeçalhos, `ev_00000`, fontes `[fonte:…]` e as três famílias de hipótese);
- o isolamento do contexto não confiável nos dois protocolos;
- o normalizador e cada regra da Guarda;
- a história inteira dos dois cenários de demonstração (invasão pelo SSH e invasão pelo site);
- o modo degradado com um provedor de IA fora do ar;
- uma guarda que falha se vocabulário de outro domínio ou identificador de terceiros voltar ao código.

## Origem do código

O motor de redução de contexto e o relatório auditado nasceram no nosso projeto de código aberto [`hackathon-reply-ofc`](https://github.com/Breno-Duarte23/hackathon-reply-ofc), público desde agosto de 2026. Ele foi importado sem o histórico original (commit inicial deste repositório, item 6.2 do regulamento). Toda a camada de segurança foi construída aqui durante o Hack Brasil: o normalizador, a Guarda, os casos, o relatório por regras, a interface e o deploy.

## Time

**Error 404** — Hack Brasil 2026.

## Licença

[MIT](LICENSE)
