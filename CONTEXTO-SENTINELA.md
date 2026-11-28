# Contexto de handoff — Sentinela (Hack Brasil 2026)

Este arquivo orienta a sessão de IA que vai construir o pivô. **Não é documento de submissão** — serve de bússola interna. Apague antes de publicar, se preferir.

## O que é esta base

Importação **limpa** do motor público `github.com/Breno-Duarte23/hackathon-reply-ofc` (projeto que ficou em 2º lugar num hackathon anterior, código aberto desde 22/08/2026). É um app funcional: Node/Express (backend) + React/Vite (frontend), pipeline `Coletor → Analisador → Contextualizador → Agentes`, com relatório que cita a linha crua de cada afirmação e BYOK multi-provedor.

A base original (com histórico e docs) continua em `../repos/hackathon-reply-ofc` **só para referência de arquitetura** — não copie os docs dela para cá.

## Regras do regulamento que moldam o trabalho (itens 6.1 / 6.2 / 12.2)

- O repositório de submissão precisa ser **novo**, criado **depois da abertura (04/11/2026)**. Repo antigo ou fork → desclassifica.
- Reuso de código anterior só é permitido porque o motor era **código aberto público antes do evento** — e tem que entrar **sem o histórico original**, num commit que **indica a origem** (já feito: ver mensagem do commit inicial e a seção "Origem do código" do README).
- **Todo o código novo do evento** (o pivô de cibersegurança) tem que estar neste repo. O histórico de commits de novembro é a prova do trabalho real — faça commits que contem a história.
- **Nada de dado de terceiros.** Os logs reais do projeto anterior eram de um cliente industrial e foram removidos. Toda amostra daqui pra frente é **sintética**.

## O que já foi feito nesta base (limpeza)

- Removido o histórico git (`.git`), os entregáveis do evento antigo (RELATORIO-TECNICO.*, SDD.md, docs/, screenshots), o `fixture.json` com dados reais, o caso real em `backend/memoria/`, e todos os scripts operacionais `test/*.mjs` que miravam o servidor real.
- Removidos os testes que embutiam dado real (`reduce.test.js`, `memory.test.js`, `context-evidence.test.js`). Sobraram os de lógica: `prompt-contract`, `report-engine`, `report-export`, `report-quality`, `syntax`.
- Raspados os identificadores do cliente (IP, nome da planta, domínios, nome dos pacotes npm). Varredura pelos identificadores do projeto anterior = **zero**.
- Adicionado `samples/ssh-bruteforce.log` (demo sintética) e um README limpo com framing de segurança.

## O que FALTA — o pivô (ordem de prioridade para o MVP)

1. **De-industrializar o framing.** Ainda há ~29 arquivos com vocabulário industrial (`pallet`, `moby`, `trace`, `PMS`, `ISR`, `PLC`, `handshake`, `scrap`, `TDS`, e o rótulo de formato `format === 'reply'`). Grep para achar:
   ```bash
   grep -rilE "pallet|moby|\btrace\b|\breply\b|\bPMS\b|\bISR\b|\bPLC\b|siemens|rfid|handshake|scrap|TDS" backend/src frontend/src shared
   ```
   Os piores pontos de conteúdo (reescrever para segurança): `backend/src/trace/analysis.js` (constante `TDS_SUMMARY`, resumo de protocolo industrial injetado no prompt) e `frontend/src/lib/relatorio-demo.js` + `chat-demo.js` (relatório/chat de demonstração com números do incidente industrial). A sessionização por "ciclo de pallet" vira sessionização por **sessão/rajada** de segurança (o `createBurstSessionizer` em `sessionize.js` já existe).
2. **Camada "Guarda" (detecção).** Hoje o app reage ao log que você dá; falta a camada de **regras** que *abre o caso sozinha*. Formato YAML simples, estilo Sigma. Primeira regra fim-a-fim sobre `samples/ssh-bruteforce.log`: *N falhas de SSH do mesmo IP em janela curta → `Accepted password` do mesmo IP → alerta de brute force bem-sucedido*. `backend/src/reduce/classify.js` já modela `sshd`/`Failed password`/`invalid user` — aproveitar.
3. **Disciplina das 3 hipóteses** nos prompts do Analista/Revisor (`backend/src/ai/prompt-trace.js`): causa/falha · ação de invasor (kill chain) · problema operacional.
4. **Reskin de console de SOC** no frontend (cara de segurança) — sem reescrever o front; tema, vocabulário e as telas-chave (`Report.jsx`, `Funnel.jsx`, `Graph.jsx`, `trilha.css`).
5. **Cenário de demo ponta a ponta** com o `samples/ssh-bruteforce.log`: upload → Guarda abre caso → timeline → relatório com causa-raiz citando as linhas → chat BYOK. (Bônus: 2º cenário de probe/exploit web.)

## Diferenciais a preservar (foi o que ganhou o 2º lugar)

App real pronto · relatório com **citação à linha crua** · **BYOK** multi-provedor · **modo degradado** sem chave · coleta via SSH sem agente.

## Testes

`cd backend && npm test` roda `node --check src/server.js` + `test/*.test.js`. O `prompt-contract.test.js` trava frases/formatos do prompt — se reescrever os prompts, atualize o teste junto (os 7 cabeçalhos do relatório, `ev_00000`, as tags `[fonte:...]`).

## Entrega (regulamento, item 7.2 — obrigatórios)

Nome + frase + descrição · trilha · **link do repo GitHub público** · **link da demo funcionando (app no ar, HTTPS)** · **link de vídeo ≤ 3 min, acessível sem login, mostrando o produto funcionando** (PT ou EN; não exige rosto nem gravação presencial — screencast narrado serve) · aceite do regulamento. **Prazo: 30/11/2026 23:59 (Brasília).**

Regras extras: repo **público até ≥ 15/12** (6.7); **licença permissiva** (MIT) — licença que impeça ler/rodar desclassifica (6.6). O "cada integrante na câmera" é só da etapa opcional de créditos de patrocinador, não da submissão.
