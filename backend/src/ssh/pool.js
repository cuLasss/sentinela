import { Client } from 'ssh2';
import { randomUUID } from 'node:crypto';

/**
 * Pool de conexoes SSH, uma por sessao do dashboard.
 *
 * Regra de ouro deste arquivo: credencial (senha, chave privada, passphrase)
 * existe SOMENTE em memoria, dentro do objeto de sessao, e nunca sai daqui.
 * Nao vai pra disco, nao vai pra log, nao vai pro bundle que sobe pro modelo,
 * e nao volta pro frontend. `describe()` existe justamente pra dar ao resto do
 * app uma visao da sessao sem os segredos.
 */

const sessions = new Map();
const IDLE_TIMEOUT_MS = 30 * 60 * 1000;

export class SshSession {
  constructor(id, conn, target, creds) {
    this.id = id;
    this.conn = conn;
    this.target = target; // { host, port, username, authMethod } — sem segredo
    // Credenciais guardadas SO em memoria, so pra reconectar. A VPS de teste (1 vCPU,
    // sob varredura constante) derrubou a conexao no meio de uma coleta e uma fonte
    // inteira voltou vazia. Numa demo isso e a diferenca entre funcionar e nao.
    // Continuam fora de disco, de log, do describe() e de qualquer resposta HTTP.
    this._creds = creds;
    this._reconnecting = null;
    this.fingerprint = null; // preenchido apos o primeiro probe; bloco estavel do prompt
    this.sources = null;
    this.createdAt = Date.now();
    this.lastUsed = Date.now();
    this.apiKey = null; // BYOK: chave do usuario, so em memoria
  }

  touch() {
    this.lastUsed = Date.now();
  }

  describe() {
    return {
      id: this.id,
      host: this.target.host,
      port: this.target.port,
      username: this.target.username,
      authMethod: this.target.authMethod,
      connectedAt: new Date(this.createdAt).toISOString(),
      hasApiKey: Boolean(this.apiKey),
      fingerprint: this.fingerprint,
      sources: this.sources,
    };
  }

  /** Reconecta reusando as credenciais da sessao. Chamadas concorrentes compartilham a mesma tentativa. */
  async reconnect() {
    if (this._reconnecting) return this._reconnecting;
    this._reconnecting = rawConnect(this._creds)
      .then((conn) => {
        try {
          this.conn.end();
        } catch {
          /* ja estava morta */
        }
        this.conn = conn;
        conn.on('close', () => {});
        conn.on('error', () => {});
        return conn;
      })
      .finally(() => {
        this._reconnecting = null;
      });
    return this._reconnecting;
  }

  close() {
    try {
      this.conn.end();
    } catch {
      /* conexao ja caiu */
    }
    this.apiKey = null;
    this._creds = null;
    sessions.delete(this.id);
  }
}

/**
 * @param {object} creds
 * @param {string} creds.host
 * @param {number} [creds.port]
 * @param {string} creds.username
 * @param {string} [creds.password]
 * @param {string} [creds.privateKey]  conteudo PEM/OpenSSH colado ou lido do arquivo
 * @param {string} [creds.passphrase]
 */
export function connect(creds) {
  const { host, port = 22, username, password, privateKey, passphrase } = creds;

  if (!host || !username) throw new Error('host e username sao obrigatorios');
  if (!password && !privateKey) throw new Error('informe senha ou chave privada');

  const authMethod = privateKey ? (passphrase ? 'key+passphrase' : 'key') : 'password';

  return rawConnect(creds).then((conn) => {
    const session = new SshSession(randomUUID(), conn, { host, port, username, authMethod }, creds);
    sessions.set(session.id, session);
    // se a conexao cair sozinha, a sessao continua viva: execRaw reconecta sob demanda
    return session;
  });
}

/** Handshake puro, sem registrar sessao. Usado no connect inicial e no reconnect. */
function rawConnect({ host, port = 22, username, password, privateKey, passphrase }) {
  return new Promise((resolve, reject) => {
    const conn = new Client();
    let settled = false;

    const fail = (err) => {
      if (settled) return;
      settled = true;
      try {
        conn.end();
      } catch {
        /* noop */
      }
      reject(normalizeSshError(err));
    };

    conn
      .on('ready', () => {
        if (settled) return;
        settled = true;
        resolve(conn);
      })
      .on('error', fail)
      .connect({
        host,
        port,
        username,
        password,
        privateKey,
        passphrase,
        readyTimeout: 20000,
        keepaliveInterval: 10000,
        keepaliveCountMax: 3,
      });
  });
}

function normalizeSshError(err) {
  const msg = String(err?.message ?? err);
  if (/All configured authentication methods failed/i.test(msg))
    return new Error('Autenticacao recusada: usuario, senha ou chave invalidos.');
  if (/ENOTFOUND|EAI_AGAIN/i.test(msg)) return new Error('Host nao encontrado (DNS).');
  if (/ECONNREFUSED/i.test(msg)) return new Error('Conexao recusada — porta SSH fechada?');
  if (/ETIMEDOUT|Timed out/i.test(msg)) return new Error('Timeout ao conectar — firewall ou host fora do ar.');
  if (/Cannot parse privateKey|OpenSSH.*encrypted/i.test(msg))
    return new Error('Chave privada invalida ou passphrase faltando/incorreta.');
  return new Error(`Falha SSH: ${msg}`);
}

export function get(sessionId) {
  const s = sessions.get(sessionId);
  if (!s) throw new Error('Sessao nao encontrada ou expirada. Reconecte.');
  s.touch();
  return s;
}

export function list() {
  return [...sessions.values()].map((s) => s.describe());
}

// varre sessoes ociosas: cada uma segura um socket e credenciais em memoria
setInterval(() => {
  const now = Date.now();
  for (const s of sessions.values()) {
    if (now - s.lastUsed > IDLE_TIMEOUT_MS) s.close();
  }
}, 60_000).unref();
