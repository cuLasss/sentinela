/**
 * GRAFO DE DEPENDENCIAS — quem fala com quem, extraido do que o log MOSTRA.
 *
 * Nao e um diagrama desenhado a mao: cada no e cada aresta so existem porque
 * apareceram no trace. A aresta carrega volume e ERROS, entao o grafo responde
 * de relance a pergunta que o texto leva um paragrafo para responder — "onde
 * esta doendo?".
 *
 * Nos:
 *   estacao      a estacao fisica (9465)
 *   servico      o processo que escreveu a linha (SrsCycleService, Moby.Comm…)
 *   dispositivo  PLC e leitor RFID MOBY
 *   banco        Oracle (procedures SRS_*_PACK)
 *   fila         ORA_AQ (SFSProductOutput)
 *   interface    SrsInterfaceService (HMI/integracao)
 *
 * Arestas: servico → alvo, com contagem de eventos e de erros. A direcao e
 * "quem chamou quem" na visao do log: o servico e sempre a origem porque foi
 * ele que registrou a linha.
 *
 * Custo: uma passada por evento com regex sobre metodo e primeira linha da
 * mensagem. Roda junto do sessionizador, sem segunda leitura do lote.
 */

// ordem importa: MOBY antes de PLC porque uma linha de Moby pode citar o PLC
const ALVOS = [
  {
    id: 'moby',
    label: 'RFID MOBY',
    sub: 'Siemens RF182C',
    kind: 'dispositivo',
    re: /Devices\.Tag\.Moby|Devices\.Moby|MobyDevice|MobyService|SimaticRF|read\/write device|MDS |Moby Tag|Moby's Tag/i,
  },
  {
    id: 'plc',
    label: 'PLC',
    sub: 'Siemens S7-300 · OPC',
    kind: 'dispositivo',
    re: /Devices\.Plc|Devices\.Opc|PlcService|OpcDevice|Plc\.GSE|OutputSignal|InputSignal|Plc Fault|Presence Pallet|Pallet Released/i,
  },
  {
    id: 'oracle',
    label: 'Oracle PMS',
    sub: 'SRS_*_PACK',
    kind: 'banco',
    re: /Executing:\s*SRS_\w+|DataLayer\.|P_SELECT_|P_INSERT_|P_UPDATE_/i,
  },
  {
    id: 'fila',
    label: 'Fila AQ',
    sub: 'SFSProductOutput',
    kind: 'fila',
    re: /to queue \[|ORA_AQ:|SFSProductOutput/i,
  },
  {
    id: 'interface',
    label: 'SrsInterface',
    sub: 'HMI · integração',
    kind: 'interface',
    re: /SrsInterface/i,
  },
];

const firstLine = (s) => s.split('\n', 1)[0];

export function createTopology() {
  const nodes = new Map();
  const edges = new Map();

  const node = (id, label, kind, sub = null) => {
    let n = nodes.get(id);
    if (!n) {
      n = { id, label, kind, sub, events: 0, errors: 0 };
      nodes.set(id, n);
    }
    return n;
  };

  const edge = (from, to) => {
    const key = `${from}>${to}`;
    let e = edges.get(key);
    if (!e) {
      e = { from, to, events: 0, errors: 0, sample: null };
      edges.set(key, e);
    }
    return e;
  };

  return {
    feed(ev) {
      const err = ev.level === 'err';
      const texto = `${ev.method ?? ''} ${firstLine(ev.message)}`;

      // origem: o servico que escreveu a linha. Sem `service` (log generico),
      // o grafo nao se aplica e a funcao vira no-op silencioso.
      const svcId = ev.service ? `svc:${ev.service}` : null;
      if (svcId) {
        const s = node(svcId, ev.service.replace(/\.?CommunicationService$/, ''), 'servico',
          ev.service === 'SrsCycleService' ? 'ISR · ciclo do pallet' : 'serviço de comunicação');
        s.events += 1;
        if (err) s.errors += 1;
      }

      // a estacao ancora o grafo
      if (ev.station) {
        const st = node(`est:${ev.station}`, `Estação ${ev.station}`, 'estacao', 'Linha de Montagem');
        st.events += 1;
        if (err) st.errors += 1;
        if (svcId) {
          const e = edge(`est:${ev.station}`, svcId);
          e.events += 1;
          if (err) e.errors += 1;
        }
      }

      if (!svcId) return;

      for (const alvo of ALVOS) {
        if (!alvo.re.test(texto)) continue;
        const n = node(alvo.id, alvo.label, alvo.kind, alvo.sub);
        n.events += 1;
        if (err) n.errors += 1;
        const e = edge(svcId, alvo.id);
        e.events += 1;
        if (err) {
          e.errors += 1;
          // guarda o primeiro erro da aresta: e o que a UI abre no clique
          if (!e.sample) e.sample = { event_ref: ev.raw_ref, message: firstLine(ev.message).slice(0, 160), method: ev.method };
        }
      }
    },

    graph() {
      const ns = [...nodes.values()].sort((a, b) => b.events - a.events);
      const es = [...edges.values()]
        .filter((e) => e.events > 0)
        .sort((a, b) => b.errors - a.errors || b.events - a.events);
      return { nodes: ns, edges: es };
    },
  };
}

/** Bloco de texto do grafo para o contexto da IA — a "correlacao entre sistemas". */
export function renderTopology(g, { maxEdges = 12 } = {}) {
  if (!g?.edges?.length) return null;
  const pct = (e) => (e.events ? `${((e.errors / e.events) * 100).toFixed(1)}%` : '0%');
  const nome = new Map(g.nodes.map((n) => [n.id, n.label]));
  return [
    '<grafo_de_dependencias>',
    'Quem chamou quem, extraido do trace. Formato: origem → destino · N eventos · E erros (taxa).',
    ...g.edges.slice(0, maxEdges).map(
      (e) => `${nome.get(e.from) ?? e.from} → ${nome.get(e.to) ?? e.to} · ${e.events} eventos · ${e.errors} erros (${pct(e)})`,
    ),
    'A aresta com maior taxa de erro e onde a cadeia quebra — mas veja <handshake_de_liberacao> antes de culpar o destino.',
    '</grafo_de_dependencias>',
  ].join('\n');
}
