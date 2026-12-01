<p align="center">
  <img src="frontend/public/sentinela-logo.png" alt="Sentinela" width="440" />
</p>

<h3 align="center">O analista de segurança que acha a causa raiz nos seus logs.</h3>

<p align="center">
  Detecta invasões nos logs do servidor e aponta a linha original de cada conclusão.<br/>
  <b>Demonstração:</b> <a href="https://sentinela.cul4s.com">sentinela.cul4s.com</a> · <b>Vídeo (3 min):</b> <a href="https://youtu.be/onPbs03BIjs">youtu.be/onPbs03BIjs</a><br/>Hack Brasil 2026 · Trilha 06 — Cibersegurança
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
- **força bruta SSH**: 25 senhas erradas, depois o **login aceito** na conta `deploy` (e mais 2 erradas depois);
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

## Ao vivo: de olho no servidor, com aviso no celular

O Sentinela não serve só para depois do estrago. Instalado no servidor, ele segue o `auth.log`, o `syslog` e o access log do nginx/apache (ou o journald, onde não há `auth.log`) em tempo real. Cada linha passa pela mesma Guarda, e ele **avisa no celular quando a história muda**: caso aberto, invasão comprovada, ataque avançando de fase, dados saindo. É um aviso por história, não por linha: no cenário do portal são 221 alertas e 9 avisos. Basta um comando: ele só lê os logs, não abre porta para a internet (escuta só em 127.0.0.1) e a tela e a API pedem a chave de acesso que o instalador gera, porque quem já está dentro da máquina, como um `www-data` invadido, também é "local".

Cada aviso diz em português o que aconteceu, o que fazer agora e qual linha do log está por trás dele:

> **🚨 Invasão pelo site (upload de web shell)**
> Alguém enviou um arquivo pelo formulário `/matricula/documentos` e o servidor o executou como programa: é um web shell, controle do servidor pelo navegador.
> **Faça agora:** 1. Tire do ar `/uploads/matriculas/2026/comprovante_7731.php` · 2. Bloqueie 203.0.113.88 no firewall · 3. Corte a saída para 198.51.100.9
> **Prova:** `ev_01126`

Os canais disponíveis são Telegram, ntfy (app gratuito), Discord, Slack ou qualquer webhook.

**Resumo da semana.** Toda segunda às 9h chega, nos mesmos canais, o resumo do período: linhas analisadas, tentativas de login no SSH (sem contar duas vezes a mesma), varreduras no site, de quantos IPs, as contas e caminhos mais visados, os avisos da semana e quanto o próprio Sentinela gastou da máquina. Semana em silêncio também é notícia: prova que ele está vivo. `SENTINELA_RESUMO=semanal|diario|0`.

```bash
git clone https://github.com/cuLasss/sentinela && sudo bash sentinela/deploy/instalar.sh --vigia
```

O comando não usa `curl | bash`, de propósito: o próprio Sentinela trata `curl … | sh` como sinal de invasão. Você lê o script antes de rodar. Ao ligar, o vigia lê o fim dos logs para ter contexto (a força bruta que começou antes) sem avisar de coisa velha; daí em diante avisa só o que for novo. Os detalhes estão em [`deploy/`](deploy).

**Laboratório ao vivo.** Na demonstração não é preciso instalar nada. O cenário sintético chega linha a linha num relógio acelerado e o motor processa cada linha na hora. Quando a Guarda vê algo, o relógio entra em câmera lenta sozinho. A tela mostra três colunas:
- o servidor, com as linhas chegando;
- o que o Sentinela vê, com o caso se montando;
- o celular do dono, recebendo os avisos.

No laboratório, em velocidade automática, a latência é medida da linha chegar ao motor até o aviso sair e fica em dezenas de milissegundos (pulando para o fim, a rodada corre de uma vez e o primeiro aviso leva mais). Instalado, somam-se a leitura do log (o vigia lê a cada segundo) e a entrega do canal escolhido. Um diário mostra o que a Guarda decidiu **não** avisar, e por quê. No fim, o celular recebe o resumo do período simulado, e a rodada pode ser **compartilhada por link**: o resultado vai inteiro dentro do link, assinado pelo servidor (HMAC-SHA256). Nada fica guardado, e um link alterado não abre.

**Transparência.** A página de apresentação mostra, ao vivo, quanto o Sentinela gasta da máquina da demonstração: CPU e memória do processo medidas a cada 5 segundos, o teto que o systemd impõe ao serviço e a vazão medida das análises (`GET /api/status`, só números agregados).

## Por que confiar no resultado

| | |
|---|---|
| **Cada conclusão com a linha citada** | Toda afirmação cita um `ev_00000` que abre a linha original do arquivo, com as linhas vizinhas. Uma **auditoria automática** rejeita relatório com citação inexistente, seção faltando ou hipótese omitida. |
| **Três hipóteses, sempre** | Cada diagnóstico examina **causa/falha** (ex.: login por senha exposto), **ação de invasor** (cadeia MITRE ATT&CK) e **operacional/benigno** (deploy, robô de busca, ruído), cada uma com evidência a favor, evidência contra e o teste que a confirmaria. Isso evita apontar ataque avançado onde há um crawler. |
| **A IA não muda o veredito** | Quem detecta são as regras; a IA, se ligada, só escreve o relatório. E log é dado hostil: o modelo recebe o contexto isolado e marcado como dado não confiável, com a ordem de nunca seguir o que vem dele. Os recados para a IA que o Sentinela reconhece (*prompt injection* em português, inglês e espanhol) viram **achado de segurança**; um recado novo pode passar sem alerta, mas não muda o veredito. |
| **Funciona sem IA** | A Guarda detecta, correlaciona e **monta o relatório completo pelas regras**, com os mesmos nove cabeçalhos, as mesmas citações e a mesma auditoria. Se a IA cair no meio (cota, rede) ou errar uma citação, o Sentinela cai para o relatório por regras e explica o motivo. |
| **Sua chave, seus dados (BYOK)** | IA opcional com a chave do próprio usuário: Anthropic (Claude), Gemini, Groq, OpenRouter, Ollama local ou qualquer endpoint compatível. A chave vive só na memória da análise, e o provedor recebe o contexto reduzido do caso (nos cenários de demonstração, cerca de 150 linhas citáveis e os números agregados, uns 12 mil tokens), não os arquivos inteiros. |
| **Regras abertas** | A detecção é feita por 45 regras em YAML no estilo Sigma, que qualquer pessoa lê e altera. "Incidente confirmado" só sai de um caso aberto por elas, com prova (acesso do invasor comprovado, conta com UID 0, shell reverso); o papel de cada IP (invasor, acesso suspeito, atacante) segue os mesmos limiares das regras, em código aberto. |

## Como funciona

```mermaid
flowchart LR
  A[auth.log · syslog · journald<br/>access.log · .csv · .zip] --> B[Parser em streaming<br/>fuso → UTC, merge entre fontes]
  L[Ao vivo: seguidor de logs<br/>tail -F, rotação, journald] --> C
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
  E --> N[Aviso por história<br/>Telegram · ntfy · webhook]
```

| Etapa | Código | O que faz |
|---|---|---|
| Parser | [`backend/src/pipeline/generic.js`](backend/src/pipeline/generic.js) | Lê em lotes de 256 KB (memória constante), reconhece ISO/RFC 3339, syslog clássico e RFC 5424, journald em JSON e access log; aplica o fuso quando a linha o traz; a linha sem fuso (syslog clássico) é lida no fuso que os outros arquivos do envio trazem, como o `-0300` do access.log, quando todos concordam, e senão como UTC, com a lacuna declarada. No modo vigia, no fuso da própria máquina. |
| Normalizador | [`backend/src/security/normalize.js`](backend/src/security/normalize.js) | sshd, sudo, PAM, useradd, cron, ufw e nginx/apache viram eventos tipados, com fase do ataque e técnica ATT&CK. O comando que viaja na URL de um web shell é classificado como se tivesse sido digitado no terminal. Detecta prompt injection, inclusive com acento escapado pelo nginx. |
| Atores e logins | [`security/entities.js`](backend/src/security/entities.js) · [`security/logins.js`](backend/src/security/logins.js) | Papel de cada IP decidido por regra (invasor, atacante, ruído, crawler, legítimo). Cada comando via sudo é ligado ao login SSH que o executou. |
| Guarda | [`security/guard.js`](backend/src/security/guard.js) · [`backend/rules/`](backend/rules) | Correlação estilo Sigma 2 (`event_count`, `value_count`, `temporal_ordered`). Alertas com IP, sessão, conta, servidor externo citado em comando ou script do site em comum viram um caso. |
| Contexto | [`pipeline/context.js`](backend/src/pipeline/context.js) | O menor contexto que ainda responde à pergunta, dentro do orçamento de tokens, com as lacunas declaradas. |
| Relatório | [`report/deterministic.js`](backend/src/report/deterministic.js) · [`ai/prompt-analise.js`](backend/src/ai/prompt-analise.js) · [`ai/report-quality.js`](backend/src/ai/report-quality.js) | Relatório por regras ou pelos agentes Analista e Revisor; a auditoria confere citações, seções e hipóteses antes de mostrar. |
| Motor | [`pipeline/engine.js`](backend/src/pipeline/engine.js) | Um motor só para o upload, o laboratório e o vigia: alimentado evento a evento, com "fotos" do resultado que não destroem o estado. |
| Ao vivo | [`live/`](backend/src/live) | Laboratório (relógio acelerado com câmera lenta automática), modo vigia (seguidor de logs com rotação e journald) e aviso por história. |

**Escala:** 1.019.026 linhas (230 MB) são analisadas em 16 a 20 segundos (medido na VM ARM da demonstração; o recorde é de 65 mil linhas por segundo), com pico de ~550 MB de memória. A versão rápida do cenário (53 mil linhas) leva ~2 segundos.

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
- **Demonstração pública endurecida**: sem coleta SSH nem leitura de pasta do servidor, upload limitado, limite de requisições e de análises por visitante, análises expirando em 30 minutos sem uso, proteção contra zip-bomba e travessia de caminho.
- **Nada guardado**: sem conta, cookie ou analytics; o arquivo enviado fica na pasta temporária privada do serviço e sai com a análise; a chave de IA só na memória; o link de resultado carrega o resultado assinado, sem banco.
- **Web**: Content-Security-Policy estrita, HSTS, sem CORS (front na mesma origem), sem script inline, sem fonte ou CDN de terceiros.
- **Servidor**: escuta só no loopback, com usuário sem privilégio em sandbox do systemd (sistema de arquivos somente leitura para o processo, inclusive o próprio código) e exposição por túnel da Cloudflare, sem nenhuma porta aberta para a internet.
- **Instalado, com chave**: no modo vigia, a tela e a API pedem a chave de acesso (`SENTINELA_CHAVE`, gerada pelo instalador; cookie HttpOnly e SameSite=Strict). Um usuário da própria máquina, como o `www-data` de um site invadido, não lê o `auth.log` pelo Sentinela nem descobre se foi detectado.
- **Achou uma falha?** [`SECURITY.md`](SECURITY.md) e `/.well-known/security.txt`: reporte em particular pelo GitHub.

## Validação com log de fora

Os cenários de demonstração são sintéticos e saem do nosso gerador, então também rodamos o Sentinela em logs que **não** vieram dele: o dataset público de pesquisa [Loghub](https://github.com/logpai/loghub), com 2.000 linhas reais de SSH de um servidor exposto à internet e 2.000 de syslog de um Linux antigo. Os arquivos não entram neste repositório; o script imprime só números agregados, sem IP, conta ou nome de máquina:

```bash
node backend/scripts/validar.mjs OpenSSH_2k.log
node backend/scripts/validar.mjs Linux_2k.log
```

| Log | Linhas | Eventos de segurança | IPs atacando | Alertas | Casos | Veredito |
|---|---|---|---|---|---|---|
| OpenSSH_2k | 2.000 | 1.134 | 14 (+12 de ruído) | 10: força bruta 5, spray de senha 4, login por senha 1 | 0 | tentativa sem sucesso |
| Linux_2k | 2.000 | 561 | 22 (+5 de ruído) | 2: força bruta | 0 | tentativa sem sucesso |

- O único login aceito do OpenSSH_2k veio de um IP sem nenhuma senha errada: o Sentinela o classificou como legítimo, sem inventar invasão no meio de 520 senhas erradas.
- Uma revisão adversarial achou outro buraco: um nome de usuário com espaço duplo, que o padrão antigo do sshd descartava em silêncio. Lido agora (o usuário pode ter espaço; o IP de verdade é o último da linha), ele leva mais um IP a 20 senhas erradas em 2 minutos: mais uma força bruta de verdade, e nenhuma invasão inventada.
- A validação achou um buraco: o syslog antigo do Red Hat registra a senha errada como `sshd(pam_unix)`, e esse é o único registro dela. O normalizador não reconhecia o formato (0 eventos de segurança e veredito errado). Corrigido, com teste.

## Testes

```bash
cd backend && npm test    # 163 testes
```

Os testes cobrem:
- o contrato do prompt (nove cabeçalhos, `ev_00000`, fontes `[fonte:…]` e as três famílias de hipótese);
- o isolamento do contexto não confiável nos dois protocolos;
- o normalizador e cada regra da Guarda;
- a história inteira dos dois cenários de demonstração (invasão pelo SSH e invasão pelo site);
- o laboratório ao vivo (termina igual ao upload, com os avisos da história) e o modo vigia de ponta a ponta (histórico lido em silêncio, aviso do que é novo, rotação do log);
- falsos positivos conhecidos: log só com tentativas não vira "incidente confirmado" e site que responde 200 para tudo não vira web shell;
- o link de resultado (abre o que foi assinado, recusa qualquer letra trocada) e o resumo da semana (tentativas sem contar duas vezes, IPs, contas, caminhos, próximo envio);
- "testar a auditoria": o relatório verdadeiro passa e a cópia com uma citação inventada é rejeitada;
- o syslog antigo do Red Hat (`sshd(pam_unix)`), achado pela validação com log de fora;
- logs escritos à mão fora do roteiro, cada um com o caso negativo ao lado: falha repetida do rsyslog ("message repeated 5 times" conta 5), login por chave seguido de pós-exploração (o IP vira invasor; o admin fazendo `apt upgrade` não), força bruta distribuída por 24 IPs com acerto (e o admin que errou a própria senha uma vez, numa conta fora do alvo do spray, não), Log4Shell no caminho e no User-Agent (sem chamar de "sucesso" o 200 da página) e recado para a IA em português, inglês e espanhol;
- logs adversariais escritos por revisores independentes, cada achado virou teste: IP forjado no nome de usuário, admin errando a própria senha em ritmo de gente, força bruta lenta, senha usada de outro IP dias depois, invasão de WordPress (força bruta no login, plugin enviado, web shell só por POST), linha do sshd forjada com `logger` no journald, root liberado no `sshd_config` e usado, recados para a IA em frase comum, molde de chat e base64, login de API arrombado por tentativa e erro (vários 401 e depois um 200, seguido de download em massa), web shell que só conta com prova de execução (robô pedindo `?cmd=id` e recebendo a página de sempre não é invasão), endereço `::ffff:` no sshd e escritório atrás de NAT;
- a chave de acesso do modo instalado;
- robustez da demonstração pública: upload cortado no meio não derruba o servidor, zip que mente o tamanho não passa do teto de extração e linha de log feita para travar as expressões regulares é lida em milissegundos;
- o modo degradado com um provedor de IA fora do ar;
- uma guarda que falha se vocabulário de outro domínio ou identificador de terceiros voltar ao código.

## Origem do código

O motor de redução de contexto e o relatório auditado nasceram no nosso projeto de código aberto [`hackathon-reply-ofc`](https://github.com/Breno-Duarte23/hackathon-reply-ofc), público desde agosto de 2026, no repositório do Breno André Duarte, integrante deste time. Ele foi importado sem o histórico original (commit inicial deste repositório, item 6.2 do regulamento).

- **Veio de lá:** o motor que lê milhões de linhas em streaming, a classificação básica dos eventos do sshd, a auditoria das citações e o isolamento do log no prompt da IA.
- **Foi construído aqui, durante o Hack Brasil (82% das linhas atuais):** o normalizador de segurança, as 45 regras da Guarda, a correlação em casos, o relatório por regras, o laboratório, o modo vigia, o "Conter agora", a interface e o deploy.

## Time

**Error 404** — Hack Brasil 2026, Trilha 06 (Cibersegurança).

Lucas Martin da Silva · Breno André Duarte · Ronaldo Crojan

## Licença

[MIT](LICENSE)
