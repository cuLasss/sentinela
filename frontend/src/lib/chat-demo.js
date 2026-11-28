/**
 * RESPOSTAS DE DEMONSTRACAO DO CHAT — atalho consciente para o pitch.
 *
 * ATENCAO, DEPOIS DO EVENTO: com `CHAT_DEMO = true`, clicar numa pergunta
 * SUGERIDA nao chama a IA — o texto abaixo e "digitado" em ~5 s imitando a
 * resposta em streaming. Pergunta digitada a mao continua indo para a IA de
 * verdade (ou avisa que nao ha resposta pronta, se nao houver chave).
 *
 * Existe porque a cota do provedor gratuito estourava no meio da geracao no dia
 * da apresentacao. Trocar para `false` devolve tudo para o caminho real.
 *
 * OS NUMEROS NAO SAO INVENTADOS. Todos foram medidos pelo proprio pipeline
 * sobre os 193 traces e sao reproduziveis:
 *   node test/trilha.mjs · test/hipotese-handshake.mjs · test/violacao-tds.mjs
 * Os `ev_` citados existem no contexto do lote completo (149 evidencias,
 * ev_00001 a ev_00149) e abrem a linha crua ao clique. Em OUTRO lote os
 * numeros e os ids deixam de bater.
 */
export const CHAT_DEMO = true;
export const DURACAO_RESPOSTA_MS = 5000;

/** Chaveado pela etiqueta da sugestao (ai/sugestoes.js). */
export const RESPOSTAS = {
  produção: `A linha entregou **2.199 peças** neste lote, de **2.206 seriais distintos** identificados — a diferença de 7 são peças que entraram na estação e não chegaram a ser liberadas [fonte:producao].

Rodaram **13 desenhos**. Os quatro que dominam:

- **463579140** · SC 7435 — **604 peças** (27% do lote)
- **463579080** · SC 7028 — **352 peças**
- **463579220** · SC 7437 — **278 peças**
- **463541000** · SC 7441 — **247 peças**

O 463579140 dominou com folga: sozinho responde por mais que os dois seguintes somados.

Uma observação de método que importa aqui: a contagem é por **serial distinto**, não por linha de log. Um mesmo pallet reaparece no trace a cada retry e a cada ciclo fantasma — contar ocorrência inflaria a produção justamente nas horas em que a linha estava quebrando, que é o pior erro possível num indicador de produção.`,

  'produção 24h': `No dia **30/07 saíram 871 peças** — o melhor dia do lote. A comparação completa [fonte:producao]:

- **13/05** — 313 peças
- **14/05** — 359 peças
- **29/07** — 656 peças
- **30/07** — **871 peças**

A diferença **não é ganho de produtividade**: é cobertura de log. O lote tem duas janelas de captura (13–14/05 e 29–30/07) e os dias têm quantidades de horas registradas diferentes. O número que compara de verdade é a **vazão**: **53,6 peças/hora** nas 41 horas com produção, com pico de **76 peças** às 17h de 29/07.

Ou seja: a linha roda em torno de 54 peças/hora de forma estável, e o "melhor dia" é o dia com mais horas capturadas. Para afirmar tendência de produtividade seria preciso um lote com cobertura contínua — este não tem, e isso está declarado nas lacunas.`,

  refugo: `São **1.079 operações com status Scrap** contra **2.199 peças liberadas** [fonte:producao]. Antes de somar as duas coisas, uma distinção que muda a leitura:

**São planos diferentes.** "Scrap" aqui é o resultado de uma **operação** (\`The result status for OpId: N, analyzed is: Scrap\`), não uma peça descartada. Uma peça pode acumular várias operações. Por isso 1.079 operações não significam 1.079 peças perdidas.

**As falhas do lote não explicam esse refugo.** As 372 sessões com falha são de **escrita na tag RFID** — falha de identificação, não de qualidade da peça. O ciclo fantasma quebra o registro do pallet; ele não estraga o produto. Os dois números convivem sem causalidade demonstrada.

O que **sim** é atribuível às falhas: 371 ciclos que precisaram de retentativa (~4 s de ciclo cada, perdidos) e 1 ciclo que não liberou o pallet.

Para ligar refugo a causa seria preciso o critério que classificou cada operação como Scrap — e ele está fora deste log. Lacuna declarada.`,

  'causa raiz': `Sim, e a separação é o que sustenta [fonte:handshake_de_liberacao]:

- **Ciclos fantasma: 306 de 307 falharam (100%)**
- **Ciclos limpos: 66 de 1.912 falharam (3%)**

Se o dispositivo RFID fosse a causa, a falha se distribuiria pelos dois grupos — um leitor com problema não sabe se o ciclo que o chamou nasceu de uma condição válida. A falha se concentrar quase inteira de um lado significa que a **condição que abre o ciclo** é o que determina o desfecho.

Duas assinaturas independentes confirmam o mecanismo:

- **Duração**: escrita bem-sucedida leva **4,21 s** (n=2.231); a que falha morre em **0,15 s** (n=1.068). Falha em 0,15 s não é dispositivo lento — é transponder fora do campo da antena.
- **Template**: o 163 (pallet com peça) teve 1.533 escritas e **zero falhas**; o 166 (usado só no caminho "versão 0 = pallet vazio") teve **98% de falha**. O template não é a causa: é o marcador do caminho que só o ciclo fantasma percorre.

Veja \`ev_00001\` — o ciclo \`cy_01526\` abre **0,24 s** após a liberação, com \`Presence Pallet\` ainda ON, violando a exclusividade mútua do TDS §2.14. Depois \`ev_00005\` (pallet classificado como vazio), \`ev_00008\` (formata os 31 KB da tag) e \`ev_00013\` (a escrita falha).

**O que enfraqueceria:** o trace do ISR não lê os bits do DB23 direto — a violação é inferida da leitura que o ISR fez, não do PLC. E as anomalias só de julho (\`MDS out of transmission window\` ×22, \`Timeout reading\` ×17) indicam que o leitor também piorou no período; ele pode estar **estreitando a janela de tolerância**, tornando a corrida fatal onde antes era sobrevivível. A corrida explica a distribuição; a degradação pode explicar a severidade.`,

  resolução: `Em ordem de risco, do mais seguro para o mais invasivo:

**1. [monitorar] — risco zero.** Ligar o indicador de ciclos fantasma por turno. O Sentinela já calcula. Serve de linha de base antes e depois de qualquer mudança, e é o que prova que a correção funcionou. *Motivação: os 307 ciclos do lote.*

**2. [verificar agora] — risco zero, só leitura.** Medir por que o PLC atrasa a queda de \`Presence Pallet\` em 14% das liberações: tempo físico de evacuação do pallet contra o ciclo do ladder. Sem isso, tudo abaixo trata o sintoma da violação, não a violação. *Motivação: 307 de 2.210 liberações com os dois sinais ON.*

**3. [corrigir] Backoff no retry da escrita — risco baixo, mudança local no ISR.** Hoje são 4 tentativas a ~1,1 s para uma condição que não se resolve em 3 s (o transponder já saiu do campo). Gasta ~4 s de ciclo para falhar igual. *Motivação: \`ev_00013\` a \`ev_00015\`, mesma exceção em sequência.* **Risco:** não corrige nada sozinho — só devolve tempo de ciclo.

**4. [corrigir após confirmação] Guarda de borda no início de ciclo — é a correção de verdade.** Exigir transição **OFF→ON** de \`Presence Pallet\`, ou bloquear novo ciclo enquanto \`Pallet Released\` estiver ON. Elimina 306 das 372 falhas do lote. *Motivação: a separação 100% × 3%.* **Risco real:** se a borda não chegar por outro motivo (sensor sujo, pallet parado no limite), o ciclo deixa de abrir e a estação **para** em vez de errar. Precisa de timeout de segurança e alarme, e passa por validação e change control.

**5. [corrigir] Ajustar o PLC para respeitar o §2.14 — maior risco.** É a correção na origem, mas mexe em ladder de produção. Só depois do item 2 dizer *por que* o atraso acontece.

**Uma ressalva honesta:** o item 4 é feito no ISR e resolve o efeito; o item 5 é feito no PLC e resolve a causa. Fazer só o 4 é legítimo e rápido — mas deixa o contrato quebrado, e qualquer outro consumidor desses sinais continua exposto.`,

  'modo dominante': `O mecanismo, passo a passo pela sessão \`cy_01526\` — o representante dos 247 casos:

1. **\`ev_00001\`** — o ciclo abre **0,24 s** depois de \`Pallet Released\` = ON, com \`Presence Pallet\` ainda ativo. O ISR lê **nível**, não **borda**: vê "tem pallet, tem peça" e reabre sobre a peça que ainda está evadindo.
2. A tag do pallet — que **já foi processado** neste ciclo anterior — retorna \`MasterTemplate version = [0]\`.
3. **\`ev_00005\`** — versão 0 faz o ciclo classificar o pallet como **vazio** (\`EmptyPallet by ISR (Bit01)\`).
4. **\`ev_00008\`** — caminho de pallet vazio manda **limpar a tag**: \`Initialization tag ... Master Template = [166]. Filling the tag with char [0]\`. São **31.236 bytes** — a memória útil inteira, e a operação mais demorada do ciclo. É prevista no TDS §2.13/§2.14, não é anômala.
5. **\`ev_00013\`** — \`Error Writing to the read/write device. Address = [3] Length = [31236]\`. O transponder já saiu do campo da antena no meio da escrita mais longa.
6. **\`ev_00014\`, \`ev_00015\`** — a mesma exceção via \`HandleFault\`: é o laço de retry **especificado**, não uma segunda falha.

O ponto que inverte a leitura: o erro que aparece **2.660 vezes** no lote é o passo 5. Quem para nele conclui "o leitor RFID está com defeito" e vai trocar antena. A causa está no passo 1, que aparece como uma linha de \`info\` que ninguém olharia.`,

  impacto: `A diferença é o **momento em que a peça sai do campo da antena** [fonte:funil].

- **371 sessões (alta)** — a escrita falhou, o laço de retry rodou, e em alguma das tentativas o pallet seguinte já estava posicionado ou o ciclo se recuperou: o pallet foi liberado. Custo: ~4 s de ciclo por ocorrência.
- **1 sessão (crítica)** — falhou e **não liberou** o pallet. As retentativas esgotaram sem que a condição se resolvesse, e o ciclo terminou sem \`Enable to Release\`.

Ou seja: **o retry está funcionando como válvula** em 99,7% dos casos. É uma boa notícia com uma armadilha — mascara a frequência real do problema. Para a operação, "a linha está rodando"; para o log, 306 ciclos nasceram errados.

O que o trace **não** mostra: o que aconteceu com aquele pallet específico depois — se um operador destravou, se foi evacuado manualmente, ou se a estação parou. O \`PlcFaultSignalException\` aparece 122 vezes no lote e é consistente com intervenção manual, mas ligar as duas coisas exigiria o log do PLC, que não temos. Lacuna declarada.`,

  anomalia: `Três assinaturas **não existiam** no primeiro dia do lote e aparecem depois [fonte:anomalias]:

- \`Error [-N] [Unspecified error] writing ItemType [OutputSignals]\` — **31 vezes**
- \`PresenceError: The MDS has moved out of the write/read device's transmission window\` — **22 vezes**
- \`Timeout reading the read/write device\` — **17 vezes**
- \`CommunicationObjectFaultedException\` — **19 vezes, todas em 30/07**

O que elas têm em comum: todas são de **comunicação com o campo** — o leitor RFID e o canal OPC com o PLC. Nenhuma é de lógica de negócio.

A leitura mais sustentada é **degradação física no período**: antena desalinhada, cabo, ou o próprio leitor piorando. Note que \`MDS moved out of the transmission window\` é literalmente o mecanismo do ciclo fantasma sendo observado diretamente — a tag saindo do campo durante a operação.

**O que isso muda na causa raiz:** nada na conclusão, mas ajusta a nuance. A corrida no handshake existe nos dois períodos (há ciclos fantasma em maio também). O que julho acrescenta é uma **janela de tolerância menor** — com o leitor pior, a mesma corrida falha com mais facilidade.

**O trace não diz o que mudou no ambiente** entre maio e julho: manutenção, troca de peça, mudança de velocidade da linha. Isso está fora do log e precisaria vir do histórico de manutenção da planta.`,

  correlação: `Descarta **infraestrutura instável** como causa — e essa é a parte que o texto demora um parágrafo para dizer e o grafo diz de relance [fonte:grafo_de_dependencias]:

- \`SrsCycleService → RFID MOBY\` — 17.326 eventos, **2.776 erros (16,0%)**
- \`SrsCycleService → PLC\` — **982.701 eventos, 235 erros (0,0%)**
- \`SrsCycleService → SrsInterface\` — 48.101 eventos, 49 erros (0,1%)
- \`SrsCycleService → Oracle PMS\` — 54.662 eventos, **0 erros**
- \`SrsCycleService → Fila AQ\` — 17.656 eventos, **0 erros**

O PLC atendeu **quase um milhão** de chamadas com 0,0% de erro, no mesmo processo, no mesmo host, pelo mesmo canal WCF/OPC. O banco e a fila, zero. Se fosse rede, host sobrecarregado, memória ou o serviço WCF em si, o dano apareceria em várias arestas.

Então **não é**: rede, host, banco, fila, ou o ISR como um todo.

**Sobra**: o caminho específico que fala com o leitor RFID. E aí o handshake explica por que esse caminho é acionado errado 307 vezes.

Uma ressalva de método: o grafo mede **onde o erro é reportado**, não onde ele nasce. A aresta vermelha aponta o MOBY porque é ele que reporta — e é justamente por isso que o \`<handshake_de_liberacao>\` precisa ser lido antes de culpar o destino da aresta.`,

  protocolo: `O TDS v1.4 é decisivo aqui, e em duas direções opostas:

**O ISR está correto.** §2.12 lista "erro de conexão com os dispositivos" como **Blocking Alarm**; §2.13 manda, nesse caso, setar \`BlockingAlarm = 1\`, gravar o código de retorno e repetir o laço. É exatamente o que \`ev_00013\` a \`ev_00015\` mostram. O retry via \`HandleFault\` **não é defeito** — é o comportamento especificado.

A limpeza da tag também está conforme: §2.13 (passo final) diz *"ISR will check if there is a configuration to clear the Moby Tag: if there is, clear the moby tag"*, e §2.14 *"ISR resets Data-Bolt content, filling it with ZERO"*. Os 31.236 bytes de \`ev_00008\` são a memória útil da tag — o comprimento **não é anômalo**, é a operação completa.

**O PLC está violando.** §2.14, última linha: *"Note that PLC signals W3.B6, Pallet Released and W3.B3, Presence Pallet are **mutually exclusive**"*. Em 307 liberações os dois ficaram ON ao mesmo tempo.

**Onde o ISR se afasta** — e o TDS não cobre: a especificação descreve o ciclo assumindo sinais válidos. Ela **não diz** que o ISR deve validar a borda antes de abrir ciclo, porque parte do princípio de que o contrato é respeitado. O ISR confia no nível.

A conclusão que economiza horas do time de suporte: **não é bug do ISR nem defeito do leitor.** É um contrato quebrado pelo PLC e um consumidor que confia nele sem se defender.`,

  lacunas: `O que este lote **não** permite concluir, e o que faltaria:

**1. Por que o PLC atrasa a queda de \`Presence Pallet\`.** Sabemos que acontece em 14% das liberações; não sabemos se é tempo físico de evacuação, sensor, ou lógica do ladder. *Faltaria:* dump dos bits do DB23 no instante da liberação e o tempo mecânico real de evacuação.

**2. Se o leitor RFID está degradado.** As anomalias de julho sugerem, mas o trace do ISR não traz telemetria do leitor. *Faltaria:* diagnóstico do RF182C — potência de sinal, taxa de erro do canal, posição do MDS.

**3. O que causou o refugo.** As 1.079 operações Scrap chegam ao log **já classificadas**; o critério que as gerou está em outro sistema. *Faltaria:* o resultado das operações de aperto/teste que alimentam esse status.

**4. O desfecho da sessão crítica.** O pallet que não foi liberado — foi destravado por operador, evacuado manualmente, ou a linha parou? *Faltaria:* log do PLC ou registro de intervenção.

**5. O que mudou entre maio e julho.** As três assinaturas novas indicam mudança de ambiente. *Faltaria:* histórico de manutenção da estação.

**6. Impacto financeiro.** Sabemos ciclos perdidos e tempo de retry; não sabemos custo por peça nem meta de produção. *Faltaria:* dado de negócio, que não é log.

Vale dizer o que **não** é lacuna: a distribuição 100% × 3% é medida sobre o lote inteiro, contada em código e reproduzível. A causa raiz não depende de nenhum desses dados ausentes — eles refinam a **ação**, não a conclusão.`,
};

/** Resposta para uma pergunta clicada; `null` quando nao ha pronta. */
export function respostaPara(etiqueta) {
  if (!CHAT_DEMO || !etiqueta) return null;
  return RESPOSTAS[String(etiqueta).toLowerCase().trim()] ?? null;
}
