<p align="center">
  <img src="frontend/public/sentinela-logo.png" alt="Sentinela" width="480" />
</p>

# Sentinela

**Copiloto de investigação de incidentes sobre logs.** Observa logs (upload, pasta monitorada ou coleta via SSH sem agente), reduz milhões de linhas a um contexto auditável, e gera um relatório em que **cada afirmação aponta para a linha crua de origem** — o que aconteceu, em que ordem, com quais evidências, qual a causa-raiz mais sustentada e o que fazer agora.

Projeto para o **Hack Brasil 2026 — Trilha 06 (Cibersegurança)**.

> Em minutos, não em horas de `grep`. O operador continua dono da decisão; o Sentinela organiza a evidência.

## Princípios

- **Citação à linha crua.** A fonte de verdade é o evento parseado + a linha original (`ev_00000`, clicável). O LLM **narra e cita**, nunca é a fonte.
- **BYOK (Bring Your Own Key).** O operador usa a própria chave de IA (Anthropic ou endpoint OpenAI-compatível: Gemini, Groq, OpenRouter, Ollama). O produto não vende tokens.
- **Modo degradado.** Sem chave de IA, a timeline, as regras e a correlação continuam funcionando.
- **Logs são dados não confiáveis.** O modelo nunca executa instruções encontradas dentro de um log (defesa contra prompt injection em User-Agent, path, etc.).
- **Três hipóteses em todo caso** — causa/falha · ação de invasor · problema operacional — para não tratar um crawler benigno como um ataque.

## Como rodar

```bash
# Backend
cd backend && npm install && cp .env.example .env.local && npm start   # :4000

# Frontend
cd frontend && npm install && npm run dev                              # :5173
```

Amostra de demonstração **sintética** em [`samples/ssh-bruteforce.log`](./samples/ssh-bruteforce.log) (burst de brute force SSH → login aceito → ações pós-comprometimento). Nenhum dado de produção vai para o repositório.

## Stack

Node 20+ / Express · React 18 / Vite · coleta via SSH sem agente (`ssh2`) · upload em streaming (`busboy`) · adaptadores Anthropic e OpenAI-compatível.

## Origem do código

Este repositório deriva do nosso projeto de código aberto, público desde agosto/2026, em
**github.com/Breno-Duarte23/hackathon-reply-ofc** — importado **sem o histórico original**, conforme o item 6.2 do regulamento. O trabalho de cibersegurança do Hack Brasil é construído sobre essa base, neste repositório. Dados de terceiros do projeto anterior foram removidos.

## Licença

A definir com a organização do evento.
