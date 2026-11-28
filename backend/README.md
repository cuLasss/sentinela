# Coletor de contexto de incidente (SSH)

Serviço que conecta num host remoto por SSH, descobre as fontes de log disponíveis,
coleta uma janela temporal, **reduz** o volume e entrega um `IncidentContextBundle`
pronto pra ser analisado por um LLM.

Complementa o Sentinela em vez de competir com ele: o collector do
[`SDD.md`](../SDD.md) §10.1 lê arquivo local, upload ou log sintético — **não existe
conector de host remoto**. Este serviço é essa peça. Contrato em
[`shared/context-bundle.schema.json`](../shared/context-bundle.schema.json).

---

## Por que existe (o problema real)

Jogar log cru num LLM não funciona. Numa VPS comum, 6 horas de janela são ~15 mil
linhas — a maior parte delas repetição da mesma coisa. O modelo recebe ruído,
responde genérico, e a conta de token é alta.

O pipeline resolve isso em cinco passos:

```
1. coleta a janela do incidente      journalctl --since @epoch / tail
2. coleta a janela de BASELINE       mesma duração, imediatamente antes
3. agrupa por ASSINATURA             mascara PID/IP/UUID/usuário/URL → template
4. marca o que é NOVO                assinatura ausente no baseline = candidato
5. ranqueia e corta                  severidade > novidade > volume
```

Medido contra uma VPS real (Debian 13, 1 vCPU, 51 dias de uptime):

| | |
|---|---|
| linhas lidas (janela de 6h) | 14.550 |
| eventos entregues | 125 |
| **redução** | **116x** |
| tempo total da coleta | ~15 s |

O passo 2 é o que quase toda ferramenta pula, e é o mais importante. Numa máquina
com semanas de uptime, praticamente todo erro recorrente é ruído de fundo — o sinal
está no delta. Sem baseline, o modelo recebe 200 erros e não tem como saber quais 3
começaram hoje.

---

## Como rodar

```bash
npm install
npm start          # http://localhost:4000
npm test           # testes de redução (linhas reais de servidor)
```

Teste do pipeline completo contra um host:

```bash
H=<ip> U=root P='<senha>'        node test/e2e.js
H=<ip> U=root K=~/.ssh/id_ed25519 node test/e2e.js
```

---

## API

| Método | Rota | O quê |
|---|---|---|
| `POST` | `/api/connect` | conecta, faz fingerprint e descobre fontes → `sessionId` |
| `GET` | `/api/session/:id/metrics` | snapshot de recursos |
| `GET` | `/api/session/:id/sources` | fontes de log descobertas |
| `POST` | `/api/session/:id/bundle` | **monta o bundle de uma janela** ← o endpoint que interessa |
| `POST` | `/api/session/:id/preview` | mostra o texto exato que iria pro modelo |
| `POST` | `/api/session/:id/key` | guarda a chave BYOK na memória da sessão |
| `POST` | `/api/session/:id/chat` | análise com streaming (SSE) |
| `DELETE` | `/api/session/:id` | encerra e limpa credenciais |
| `WS` | `/ws?session=:id` | métricas a cada 4 s |

Janela: `{"from": "...Z", "to": "...Z"}` ou `{"lastMinutes": 360}`.

### Integração com o Sentinela (FastAPI)

O bundle é JSON validado por schema — a linguagem dos dois lados não importa:

```python
r = httpx.post(f"{COLLECTOR}/api/session/{sid}/bundle",
               json={"lastMinutes": 360})
bundle = r.json()["bundle"]          # valida contra context-bundle.schema.json
for ev in bundle["events"]:
    canonical_event(ev)              # event_type já usa o vocabulário do SDD §9.1
```

`events[]` traz `event_type` no mesmo vocabulário do `CanonicalEvent` (§9.1), mais
quatro campos que o `CanonicalEvent` ainda não tem e que são o motivo da redução
funcionar: `signature`, `count`, `baseline_count`, `novelty`.

No `docker-compose.yml`:

```yaml
  collector:
    build: ./backend
    ports: ["4000:4000"]
    restart: unless-stopped
```

Sem volume e sem depender do `db` — o serviço é stateless de propósito.

---

## Decisões que custaram bug

Tudo aqui foi descoberto testando contra máquina real, não contra fixture.

**Separador de saída em base64.** Um exec SSH executa vários probes de uma vez e
delimita as saídas. A primeira versão usava separador em texto puro: o probe
`ps aux` capturou o próprio comando do coletor, que continha os separadores, e o
parser se picotou. Qualquer separador pode aparecer dentro de um log. Com base64 por
probe, o alfabeto da saída é disjunto do delimitador por construção — e de quebra
fica binary-safe.

**Descoberta de fontes em runtime.** Em Debian 13 não existe `/var/log/auth.log` nem
`/var/log/secure`; os eventos de SSH vivem só no journald. Uma lista fixa de caminhos
volta vazia e o modelo conclui "não houve atividade de autenticação" — falso, e pior
que não responder. Fonte que falha entra no bundle com o erro explícito.

**Ordem das máscaras de assinatura.** Hora **sempre** antes de IPv6: a regex de IPv6
casa com `23:31:00`. Com a ordem errada o timestamp virava `<NUM><PATH><IPV6>`, cada
linha gerava assinatura única, nada casava com o baseline e 299 de 300 eventos
apareciam como "novos" — o sinal mais importante do bundle, inutilizado.

**Severidade nunca é adivinhada por palavra-chave.** `[crit] SSL_read() failed (…SSL
alert number 121)` era classificado como `alert` porque a palavra estava no meio da
mensagem do OpenSSL. E uma regex `\b5\d{2}\b` que buscava HTTP 5xx casava com o `537`
de `AppleWebKit/537.36`, marcando toda requisição feita por Chrome como erro. Agora:
nível declarado em `[colchetes]` > status HTTP estruturado > palavra-chave.

**Piso de severidade por tipo de evento.** O journald registra falha de autenticação
do sshd como `PRIORITY=6` (info). Um credential spraying em andamento chegava ao
ranking com a mesma prioridade de "Started Session of user root" e era cortado pelo
limite. `classify()` eleva ao piso do tipo — nunca rebaixa o que a fonte declarou.

**Agrupamento depende da classe do status HTTP.** Num 4xx a URL é ruído: 220
varreduras de bot pedindo `/wp-config.php`, `/.git/config`, `/.env` são *um* evento
("alguém está varrendo"), não 220. Num 5xx a URL é exatamente o sinal — é o endpoint
que quebrou — e precisa sobreviver ao agrupamento.

**vhost é dimensão, não texto.** O `host:` do nginx ficava dentro da assinatura e
fragmentava a mesma varredura em 5 grupos (um por site), com risco de ser cortado
pelo limite de 300 chars. Agora vai em `unit`: continuam eventos separados — varrer
o site A e o site B são dois fatos — mas visíveis e sem quebrar o agrupamento.

**Coleta serializada.** Rodar janela + baseline + métricas em `Promise.all` derrubava
a conexão numa VPS de 1 vCPU e uma fonte inteira voltava vazia. Paralelismo não
encurta nada aqui — o gargalo é a CPU do host remoto, não a latência da rede. Falha
de transporte reconecta e tenta uma vez; falha do comando, não.

---

## Segurança

- **Credenciais SSH e chave de API vivem só em memória**, no objeto de sessão. Nunca
  em disco, log, `localStorage` ou resposta HTTP. `describe()` existe pra expor a
  sessão sem os segredos. As credenciais ficam retidas apenas para permitir
  reconexão automática, e são zeradas no `close()`.
- **Nenhum corpo de requisição é logado** — `/api/connect` carrega senha e chave
  privada.
- **Log é dado não confiável.** User-agent, path de URL e nome de usuário de tentativa
  de login são controlados por quem ataca. O system prompt tem uma fronteira de
  confiança explícita: texto endereçado ao modelo dentro de um log vira *achado de
  segurança reportado*, nunca instrução obedecida (SDD §14).
- **BYOK real**: a chave é do usuário, os tokens são cobrados na conta dele.
