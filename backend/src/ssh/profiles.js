/**
 * Perfis de servidor salvos — "toda vez que entrar, o servidor ja esta ali".
 *
 * O perfil (apelido, host, porta, usuario, metodo) e salvo sempre. O SEGREDO
 * (senha / chave privada / passphrase) so e guardado com opt-in explicito
 * (`remember: true`), e nunca em texto plano: AES-256-GCM com chave derivada de
 * SENTINELA_SECRET — ou, na falta dele, de um segredo aleatorio gerado uma vez
 * em data/.secret. Sem o segredo o arquivo de perfis e inutil para quem o copiar.
 *
 * Isso mantem a regra do SDD ("credencial nunca em texto plano no disco") e ainda
 * entrega a conveniencia: reconectar vira um clique.
 *
 * data/ esta no .gitignore. Se aparecer um profiles.json num commit, o erro foi
 * no .gitignore, nao aqui.
 */

import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes, randomUUID, createCipheriv, createDecipheriv, scryptSync } from 'node:crypto';

const DIR = process.env.SENTINELA_DATA ?? fileURLToPath(new URL('../../data/', import.meta.url));
const FILE = join(DIR, 'profiles.json');
const SECRET_FILE = join(DIR, '.secret');

let key = null;
function masterKey() {
  if (key) return key;
  mkdirSync(DIR, { recursive: true });
  let secret = process.env.SENTINELA_SECRET;
  if (!secret) {
    if (!existsSync(SECRET_FILE)) writeFileSync(SECRET_FILE, randomBytes(32).toString('hex'), { mode: 0o600 });
    secret = readFileSync(SECRET_FILE, 'utf8').trim();
  }
  key = scryptSync(secret, 'sentinela-profiles-v1', 32);
  return key;
}

function encrypt(obj) {
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', masterKey(), iv);
  const ct = Buffer.concat([c.update(JSON.stringify(obj), 'utf8'), c.final()]);
  return `${iv.toString('base64')}.${c.getAuthTag().toString('base64')}.${ct.toString('base64')}`;
}

function decrypt(blob) {
  const [iv, tag, ct] = blob.split('.').map((s) => Buffer.from(s, 'base64'));
  const d = createDecipheriv('aes-256-gcm', masterKey(), iv);
  d.setAuthTag(tag);
  return JSON.parse(Buffer.concat([d.update(ct), d.final()]).toString('utf8'));
}

async function load() {
  try {
    return JSON.parse(await readFile(FILE, 'utf8')).profiles ?? [];
  } catch {
    return [];
  }
}

async function persist(profiles) {
  await mkdir(DIR, { recursive: true });
  await writeFile(FILE, JSON.stringify({ profiles }, null, 2));
}

/** Visao publica: nunca devolve o segredo, so se existe. */
const pub = (p) => ({
  id: p.id,
  name: p.name,
  host: p.host,
  port: p.port,
  username: p.username,
  authMethod: p.authMethod,
  hasSecret: Boolean(p.secret),
  created_at: p.created_at,
  last_used: p.last_used,
});

export async function list() {
  return (await load()).map(pub).sort((a, b) => (b.last_used ?? '').localeCompare(a.last_used ?? ''));
}

/**
 * Cria ou atualiza (mesmo host+porta+usuario = mesmo perfil).
 * `remember` false apaga um segredo que existisse — o opt-in vale por salvamento.
 */
export async function save({ name, host, port = 22, username, password, privateKey, passphrase, remember = false }) {
  if (!host || !username) throw new Error('host e usuario sao obrigatorios');
  const profiles = await load();
  const now = new Date().toISOString();
  let p = profiles.find((x) => x.host === host && Number(x.port) === Number(port) && x.username === username);
  if (!p) {
    p = { id: randomUUID().slice(0, 8), created_at: now };
    profiles.push(p);
  }
  Object.assign(p, {
    name: name?.trim() || `${username}@${host}`,
    host,
    port: Number(port) || 22,
    username,
    authMethod: privateKey ? (passphrase ? 'key+passphrase' : 'key') : password ? 'password' : p.authMethod ?? 'password',
    last_used: now,
  });
  const secret = privateKey ? { privateKey, passphrase } : password ? { password } : null;
  if (remember && secret) p.secret = encrypt(secret);
  else if (!remember) p.secret = null;
  await persist(profiles);
  return pub(p);
}

export async function remove(id) {
  const profiles = await load();
  const kept = profiles.filter((p) => p.id !== id);
  await persist(kept);
  return kept.length !== profiles.length;
}

/**
 * Resolve o corpo de /api/connect em credenciais:
 *   { profileId }                       → perfil com segredo salvo
 *   { profileId, password }             → perfil sem segredo + senha digitada
 *   { host, username, password|key... } → credenciais soltas (como sempre)
 */
export async function resolve(body) {
  if (!body.profileId) return body;
  const p = (await load()).find((x) => x.id === body.profileId);
  if (!p) throw new Error('Perfil nao encontrado');
  const typed = body.privateKey ? { privateKey: body.privateKey, passphrase: body.passphrase } : body.password ? { password: body.password } : null;
  let secret = typed;
  if (!secret && p.secret) {
    try {
      secret = decrypt(p.secret);
    } catch {
      throw new Error('Nao consegui decifrar o segredo salvo (SENTINELA_SECRET mudou?). Informe a senha de novo.');
    }
  }
  if (!secret) throw new Error(`O perfil "${p.name}" nao tem senha salva. Informe a senha para conectar.`);
  return { host: p.host, port: p.port, username: p.username, ...secret, _profileId: p.id };
}

/** Depois de conectar com sucesso: marca uso e, se pedido, salva/lembra. */
export async function afterConnect(body, creds) {
  if (body.remember || body.saveProfile) {
    return save({
      name: body.profileName,
      host: creds.host,
      port: creds.port,
      username: creds.username,
      password: creds.password,
      privateKey: creds.privateKey,
      passphrase: creds.passphrase,
      remember: Boolean(body.remember),
    });
  }
  if (creds._profileId) {
    const profiles = await load();
    const p = profiles.find((x) => x.id === creds._profileId);
    if (p) {
      p.last_used = new Date().toISOString();
      await persist(profiles);
    }
  }
  return null;
}
