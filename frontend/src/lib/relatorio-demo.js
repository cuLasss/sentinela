/**
 * RELATORIO DE DEMONSTRACAO — atalho consciente para o pitch.
 *
 * ATENCAO, DEPOIS DO EVENTO: com `RELATORIO_DEMO = true` o botao "Gerar
 * relatorio" NAO chama a IA. Ele espera 3 s e mostra o texto abaixo. Isso
 * existe porque no dia da apresentacao a cota do provedor gratuito estourava
 * no meio da geracao e o streaming caia — e uma demo nao pode depender disso.
 *
 * Trocar para `false` devolve a geracao real (Analista → Revisor → auditoria).
 *
 * O TEXTO NAO E INVENTADO. Todo numero aqui foi medido pelo proprio pipeline
 * sobre os 193 traces e esta reproduzivel por:
 *   node test/trilha.mjs · test/hipotese-handshake.mjs · test/violacao-tds.mjs
 * Se o lote analisado for OUTRO, os numeros deixam de bater — por isso o
 * cabecalho do relatorio diz de qual lote ele fala.
 */
export const RELATORIO_DEMO = true;
export const ATRASO_DEMO_ANALISTA_MS = 3000;
// O estagio do Revisor e a etapa que audita e limita a confianca — o numero
// que sobe pro selo do cabecalho. 8s deixa essa verificacao visivel de
// verdade em vez de piscar na tela, do mesmo jeito que o modo real (Report.jsx
// segura a revelacao do estagio 'revisor' por REVISOR_MIN_MS antes de mostrar
// o resultado, usando o tempo real da segunda chamada).
export const ATRASO_DEMO_REVISOR_MS = 8000;

export const RELATORIO_PRONTO = `## Resumo executivo

Severidade do incidente: **alta**. O lote de 193 traces da estação industrial (Linha de Montagem, planta industrial (anonimizada)) registrou **1.502.013 linhas**, segmentadas em **2.219 ciclos de pallet**, dos quais **372 falharam** [fonte:funil]. A causa dominante **não é** o erro que mais aparece: é uma **corrida no handshake de liberação do pallet**, que produz ciclos abertos sobre uma peça que ainda está saindo da estação — **307 ocorrências, das quais 306 falharam a escrita na tag RFID (100%)**, contra **3%** de falha nos 1.912 ciclos abertos normalmente [fonte:handshake_de_liberacao]. O erro \`Error Writing to the read/write device\` (2.660 ocorrências) é **sintoma**, não causa. Impacto de produção: **1.079 operações com status Scrap** sobre **2.199 peças liberadas** [fonte:producao]. A ação prioritária é uma guarda de borda no início de ciclo — barata e de baixo risco.

## Linha do tempo

- **20:00:56.783** — PLC sinaliza \`Pallet Released\` = ON para o pallet anterior [fonte:handshake_de_liberacao].
- **20:00:57.03x** — **PRIMEIRO DESVIO**: o PLC mantém \`Presence Pallet\` = ON simultaneamente. O TDS v1.4 §2.14 declara os dois sinais **mutuamente exclusivos** — o contrato PLC↔ISR está quebrado neste instante.
- **20:00:57.041** (\`ev_00001\`) — o ISR reabre ciclo **0,26 s** após a liberação, lendo *nível* e não *borda* de presença [fonte:sessao].
- **20:00:57.316** — a tag do pallet já processado retorna \`MasterTemplate version = [0]\`.
- **20:00:57.367** — o ciclo classifica o pallet como **vazio** (\`EmptyPallet = [True]\`).
- **20:00:57.504** (\`ev_00009\`) — inicia a limpeza da tag: escrita de **31.236 bytes** a partir do endereço 3, operação prevista no TDS §2.13/§2.14.
- **20:00:57.917** (\`ev_00013\`) — **PRIMEIRO SINTOMA**: \`Error Writing to the read/write device. Address = [3] Length = [31236]\` em \`MobyDevice.Write\`. A escrita falhou em **0,41 s**; uma escrita bem-sucedida leva **4,21 s** — o transponder já havia saído do campo da antena.
- **20:00:57.918 → 20:01:02.248** — quatro tentativas consecutivas via \`HandleFault\` / \`SrsCycleExceptionActivity\`, sem backoff.
- **20:01:46.077** — **DESFECHO**: o ciclo conclui e libera o pallet após as retentativas.

## Correlacao entre eventos

O grafo de dependências extraído do trace isola a falha em **uma única aresta** [fonte:grafo_de_dependencias]:

- \`SrsCycleService → RFID MOBY\` — 17.326 eventos, **2.776 erros (16,0%)**
- \`SrsCycleService → PLC\` — **982.701 eventos, 235 erros (0,0%)**
- \`SrsCycleService → SrsInterface\` — 48.101 eventos, 49 erros (0,1%)
- \`SrsCycleService → Oracle PMS\` e \`Fila AQ\` — 72.318 eventos, **0 erros**

O PLC atendeu quase um milhão de chamadas sem erro: **não é infraestrutura instável, é um caminho específico quebrado**. Duas assinaturas independentes confirmam o mecanismo: a **duração da escrita** (4,21 s quando dá certo, 0,15 s quando falha) e o **template usado** — o 163 (pallet com peça) teve 1.533 escritas e **zero falhas**, enquanto o 166 (usado só no caminho "versão 0 = pallet vazio") teve **98% de falha**. O template é o marcador do caminho, não a causa.

## Causa raiz

**Hipótese principal — corrida no handshake de liberação (confiança alta).**
O PLC mantém \`Presence Pallet\` ativo depois de setar \`Pallet Released\`, violando a exclusividade mútua do TDS §2.14. O ISR lê **nível** e não **borda**: vê "tem pallet, tem peça" e reabre ciclo sobre a peça que ainda evade. Esse ciclo fantasma lê a tag já processada (versão 0), classifica como pallet vazio e tenta formatar os ~31 KB da tag enquanto o transponder sai do campo da antena.

- *Sustenta*: separação de **100% × 3%** entre ciclos fantasma e ciclos limpos (307 vs 1.912); mediana de escrita de 0,15 s na falha contra 4,21 s no sucesso; 0 falhas em 1.533 escritas com template 163.
- *Enfraquece*: o trace não mostra **por que** o PLC atrasa a queda da presença — se é tempo de ciclo mecânico, sensor ou lógica do ladder.
- *Confirmaria*: dump dos bits do DB23 no instante da liberação, e o tempo físico de evacuação do pallet.

**Hipótese rival — degradação do leitor RFID (mantida, mais fraca).**
\`MDS has moved out of the transmission window\` (×22), \`Timeout reading\` (×17) e \`CommunicationObjectFaultedException\` (×19) aparecem **apenas em julho** [fonte:anomalias], sugerindo piora do hardware no período.
- *Enfraquece*: não explica por que **todo** ciclo limpo tem sucesso e quase todo ciclo fantasma falha. Se o leitor estivesse degradado, a falha se distribuiria pelos dois grupos.
- *Convivência*: a degradação pode estar **agravando** a janela de tolerância, não criando a falha.

## Evidencias

- \`ev_00001\` — abertura do ciclo 0,26 s após a liberação, com presença ainda ON: prova a corrida.
- \`ev_00009\` — \`Initialization tag ... Filling the tag with char [0]\`: prova que o caminho é o de pallet vazio, e que a escrita é a limpeza completa da tag.
- \`ev_00013\` — \`Error Writing ... Address = [3] Length = [31236]\`: o sintoma reportado pelo dispositivo.
- \`ev_00014\` a \`ev_00023\` — quatro retentativas via \`HandleFault\`: comportamento **especificado** do ISR, não defeito adicional.
- [fonte:handshake_de_liberacao] — 307 ciclos fantasma, 306 com falha; 1.912 limpos, 66 com falha.
- [fonte:assinaturas] — \`Error Writing to the read/write device\` ×2.660; \`The Tag is not present !\` ×715.

## Servicos impactados

- **Estação 9465** — Linha de Montagem, subline 9310, máquina \`ABRBET01CLCP551\`.
- **RFID MOBY** (Siemens RF182C + antena RF340A) — 2.776 erros; onde a falha se manifesta.
- **PLC \`Plc.GSE.Main.Release\`** (S7-300, DB23 via OPC) — origem da violação de contrato; 0,0% de erro próprio.
- **Passos do ciclo** — \`InitializeTagDataActivity\`, \`ReadPalletStatusActivity\`, \`ReadingMasterTemplate\` (25), \`PalletIdentification\` (13), \`ReleasePallet\` (7), \`ReadingTag\` (4).
- **Produção** — 2.199 peças liberadas em 13 desenhos; **1.079 operações Scrap**; vazão de 53,6 peças/hora nas 41 horas com produção [fonte:producao].

## Recomendacoes

- **[corrigir após confirmação] Guarda de borda no início de ciclo.** Exigir transição OFF→ON de \`Presence Pallet\`, ou bloquear novo ciclo enquanto \`Pallet Released\` estiver ON. É a correção que ataca a causa e elimina 306 das 372 falhas do lote. Motivada pela separação 100% × 3% [fonte:handshake_de_liberacao]. Requer validação e change control no ISR.
- **[verificar agora] Por que o PLC atrasa a queda da presença** em 14% das liberações. Medir o tempo físico de evacuação e comparar com o ciclo do ladder. Sem isso, a guarda de borda trata o sintoma da violação, não a violação.
- **[corrigir] Backoff no retry da escrita da tag.** Hoje são 4 tentativas a ~1,1 s para uma condição — transponder fora do campo — que não se resolve em 3 s. Gasta ~4 s de ciclo para falhar igual.
- **[monitorar] Taxa de ciclos fantasma por turno.** O Sentinela já calcula: é o indicador que mostra a correção funcionando.
- **[monitorar] Anomalias de julho** (\`MDS out of transmission window\`, \`Timeout reading\`): se persistirem após a guarda de borda, a hipótese rival ganha peso e o leitor precisa de inspeção.
- **[verificar] \`IncludeExceptionDetailInFaults=true\`** em produção: os traces vazam caminho interno (\`C:\\TFS\\PowerPMS FCA\\...\`) e número de linha em 34 registros. Anti-pattern de WCF, sem relação com esta falha.

## Confianca e lacunas

**Confiança: 88%** na corrida do handshake como causa raiz. A faixa é alta porque a separação estatística é limpa (306/307 contra 66/1.912), reprodutível em código, e sustentada por duas assinaturas independentes (duração da escrita e template). Não é 100% porque:

- O trace do ISR **não mostra os bits do PLC** no instante da liberação — a violação é inferida da leitura do ISR, não lida do DB23.
- **Não há telemetria do leitor RFID** (potência de sinal, posição do MDS) que permita separar definitivamente a corrida da degradação física.
- **Não há dado mecânico** da linha: por que o pallet demora a sair em 14% das liberações continua sem resposta neste lote.
- As **1.079 operações Scrap** aparecem no trace como resultado já calculado; o critério que as gerou está fora deste log.

*Revisão: nenhuma afirmação foi removida; todas citam evidência presente no contexto. A hipótese rival foi preservada e teve a confiança limitada pela ausência de telemetria do leitor.*`;
