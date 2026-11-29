# Backend do Sentinela

Node.js 20+ / Express. Lê logs em streaming, detecta com a Guarda, correlaciona em casos e gera o relatório auditado (por regras ou por IA com a chave do usuário).

```bash
npm install
npm run cenario   # gera os cenários sintéticos de demonstração em ../samples
npm start         # API em http://127.0.0.1:4000 (serve ../frontend/dist se existir)
npm test          # 128 testes
```

## Mapa

| Pasta | Conteúdo |
|---|---|
| `src/pipeline/` | Parser em lotes e merge por horário entre fontes (`generic.js`), o motor único do upload e do ao vivo (`engine.js`), orquestração da análise (`analysis.js`), contextualizador (`context.js`), rajadas operacionais e assinaturas (`sessionize.js`) |
| `src/live/` | Laboratório ao vivo (`lab.js`), modo vigia (`vigia.js`, `follow.js`) e aviso por história (`notify.js`) |
| `src/security/` | Normalizador de eventos de segurança, índice de atores, sessões de login e a Guarda (`guard.js`) |
| `rules/` | As regras da Guarda em YAML (estilo Sigma, correlação Sigma 2) |
| `src/report/` | Relatório por regras (`deterministic.js`) e exportação Word/PDF (`export.js`) |
| `src/ai/` | Prompts do Analista e do Revisor, auditoria do relatório, adaptadores Anthropic e OpenAI-compatível (BYOK) |
| `src/collect/`, `src/ssh/`, `src/reduce/` | Coleta ao vivo via SSH sem agente (versão instalada; desligada na demonstração pública) |
| `scripts/gerar-cenario.mjs` | Gerador determinístico dos cenários "servidor web comprometido" (invasão pelo SSH) e, com `--web`, "invasão pelo site" (portal de matrículas) |

## API principal

| Método e rota | Para quê |
|---|---|
| `GET /api/config` · `GET /api/scenarios` · `GET /api/rules` | Configuração pública, cenários de demonstração e regras (com o YAML) |
| `POST /api/analysis/demo` | Analisa um cenário sintético — o pipeline inteiro roda a cada pedido |
| `POST /api/analysis` | Upload multipart em streaming (`.log`, `.txt`, `.csv`, `.json`, `.gz`, `.zip` e logs do sistema sem extensão, como `secure` e `syslog`; o que não for lido aparece nas lacunas) |
| `GET /api/analysis/:id` | Estado e progresso ao vivo (linhas, eventos de segurança, alertas) |
| `GET /api/analysis/:id/overview` | O caso inteiro: triagem, funil, casos, alertas, atores, sessões, linha do tempo |
| `GET /api/analysis/:id/raw?event=ev_00012` | A linha original do arquivo, com vizinhança |
| `POST /api/analysis/:id/key` | Conecta a IA do usuário (a chave fica só em memória) |
| `POST /api/analysis/:id/report` | Relatório em SSE: regras (sem chave) ou Analista → Revisor, sempre auditado |
| `POST /api/analysis/:id/chat` | Pergunta livre sobre o caso, em SSE |
| `POST /api/lab` · `GET /api/lab/:id/stream` · `POST /api/lab/:id/controle` | Laboratório ao vivo: começa a simulação, assiste por SSE (linhas, contadores, caso, avisos, diário) e controla (pausar, velocidade, pular, encerrar — quem sai da tela libera a máquina na hora) |
| `POST /api/lab/:id/compartilhar` · `POST /api/resultado` | Link do resultado de uma rodada: o resultado viaja dentro do link, assinado (HMAC-SHA256); o servidor não guarda nada e recusa link alterado |
| `GET /api/vigia` · `POST /api/vigia/teste` | Modo vigia (só instalação privada): estado das fontes seguidas e aviso de teste aos canais |
| `GET /api/vigia/resumo` · `POST /api/vigia/resumo` | O resumo da semana até agora (tentativas, varreduras, IPs, contas e caminhos mais visados, consumo do Sentinela) e envio na hora, sem zerar a semana |
| `GET /api/status` | Transparência: CPU e memória do processo medidas a cada 5 s, teto do serviço (cgroup) e o que já passou por aqui. Só números agregados |
| `GET /api/analysis/:id/report.md` · `.docx` · `.print` | Exportação |

## Variáveis

Veja [`.env.example`](.env.example). As principais: `SENTINELA_PUBLIC_DEMO=1` (desliga coleta SSH e leitura de pasta, limita upload), `SENTINELA_LOCAL_ROOTS` (habilita análise de pasta do servidor, só com lista de permissão) e `HOST` (o padrão é só loopback).
