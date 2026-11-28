import { useEffect, useState } from 'react';
import { listProfiles, deleteProfile } from '../lib/api.js';
import Brand from './Brand.jsx';

/**
 * Tela de conexao SSH. Perfis salvos no topo: clicar preenche; se o perfil tem
 * senha guardada (cifrada no backend, opt-in), conectar e um clique. A senha
 * digitada nunca fica no navegador — vai pro backend e, se "lembrar" estiver
 * marcado, e cifrada la (SDD §4.2).
 */
export default function ConnectForm({ onConnect, busy, error }) {
  const [f, setF] = useState({ host: '', port: 22, username: 'root' });
  const [auth, setAuth] = useState('password');
  const [password, setPassword] = useState('');
  const [privateKey, setPrivateKey] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const [keyName, setKeyName] = useState('');
  const [profiles, setProfiles] = useState([]);
  const [profile, setProfile] = useState(null); // perfil escolhido na lista
  const [save, setSave] = useState(true);
  const [remember, setRemember] = useState(false);
  const [profileName, setProfileName] = useState('');

  useEffect(() => {
    listProfiles().then((r) => setProfiles(r.profiles)).catch(() => {});
  }, []);

  const set = (k) => (e) => {
    setProfile(null); // editou a mao: deixa de ser "o perfil X"
    setF({ ...f, [k]: e.target.value });
  };

  function pick(p) {
    setProfile(p);
    setF({ host: p.host, port: p.port, username: p.username });
    setAuth(p.authMethod?.startsWith('key') ? 'key' : 'password');
    setProfileName(p.name);
    setPassword('');
  }

  async function forget(p, e) {
    e.stopPropagation();
    await deleteProfile(p.id).catch(() => {});
    setProfiles((list) => list.filter((x) => x.id !== p.id));
    if (profile?.id === p.id) setProfile(null);
  }

  async function readKey(e) {
    const file = e.target.files?.[0];
    if (!file) return;
    setKeyName(file.name);
    setPrivateKey(await file.text());
  }

  function submit(e) {
    e.preventDefault();
    const typed = auth === 'password' ? { password } : { privateKey, passphrase: passphrase || undefined };
    const hasTyped = auth === 'password' ? Boolean(password) : Boolean(privateKey);
    if (profile) {
      // perfil salvo: o backend usa o segredo guardado, ou o digitado se houver
      onConnect({ profileId: profile.id, ...(hasTyped ? typed : {}), remember: hasTyped && remember, saveProfile: hasTyped && save, profileName });
      return;
    }
    onConnect({
      host: f.host.trim(),
      port: Number(f.port) || 22,
      username: f.username.trim(),
      ...typed,
      saveProfile: save,
      remember: save && remember,
      profileName: profileName.trim() || undefined,
    });
  }

  const typedOk = auth === 'password' ? Boolean(password) : Boolean(privateKey);
  const ready = f.host.trim() && f.username.trim() && (typedOk || profile?.hasSecret);

  return (
    <div className="gate">
      <form className="gate-in" onSubmit={submit}>
        <Brand variant="gate" tagline="coletor de incidente" />
        <h1>Conectar ao servidor</h1>
        <p className="lede">Identifica a máquina, lê os logs de uma janela e reduz para a sua IA.</p>

        {error && <div className="note err" style={{ marginBottom: 14 }}>{error}</div>}

        {profiles.length > 0 && (
          <div className="field">
            <span className="lbl">servidores salvos</span>
            <div className="profiles">
              {profiles.map((p) => (
                <div key={p.id} className={`profile ${profile?.id === p.id ? 'on' : ''}`} onClick={() => pick(p)} role="button" tabIndex={0}>
                  <div>
                    <b>{p.name}</b>
                    <span className="fine mono">{p.username}@{p.host}:{p.port}</span>
                  </div>
                  <span className={`tag ${p.hasSecret ? 'new' : ''}`} title={p.hasSecret ? 'senha guardada cifrada no servidor' : 'pede a senha ao conectar'}>
                    {p.hasSecret ? 'um clique' : 'pede senha'}
                  </span>
                  <button type="button" className="btn-sm" onClick={(e) => forget(p, e)} title="esquecer este servidor">×</button>
                </div>
              ))}
            </div>
          </div>
        )}

        <div className="field">
          <span className="lbl">host</span>
          <input value={f.host} onChange={set('host')} placeholder="10.0.0.10" autoFocus spellCheck={false} />
        </div>

        <div className="row">
          <div className="field">
            <span className="lbl">usuário</span>
            <input value={f.username} onChange={set('username')} spellCheck={false} />
          </div>
          <div className="field" style={{ flex: '0 0 82px' }}>
            <span className="lbl">porta</span>
            <input value={f.port} onChange={set('port')} inputMode="numeric" className="num" />
          </div>
        </div>

        <div className="field">
          <span className="lbl">autenticação</span>
          <div className="seg fill">
            {[['password', 'Senha'], ['key', 'Chave'], ['keyfile', 'Arquivo']].map(([v, l]) => (
              <button type="button" key={v} className={auth === v ? 'on' : ''} onClick={() => setAuth(v)}>
                {l}
              </button>
            ))}
          </div>
        </div>

        {auth === 'password' && (
          <div className="field">
            <span className="lbl">senha</span>
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
          </div>
        )}

        {auth === 'key' && (
          <div className="field">
            <span className="lbl">chave privada</span>
            <textarea
              rows={4}
              className="mono"
              style={{ fontSize: 11 }}
              value={privateKey}
              onChange={(e) => setPrivateKey(e.target.value)}
              placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
            />
          </div>
        )}

        {auth === 'keyfile' && (
          <div className="field">
            <span className="lbl">arquivo de chave</span>
            <label className="file">
              <b>Escolher</b>
              <span className={keyName ? 'set' : ''}>{keyName || 'id_ed25519, .pem…'}</span>
              <input type="file" onChange={readKey} />
            </label>
          </div>
        )}

        {auth !== 'password' && (
          <div className="field">
            <span className="lbl">passphrase</span>
            <input
              type="password"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              placeholder="se a chave tiver"
            />
          </div>
        )}

        <div className="field remember">
          <label className="chk"><input type="checkbox" checked={save} onChange={(e) => setSave(e.target.checked)} /> lembrar este servidor</label>
          {save && (
            <>
              <input value={profileName} onChange={(e) => setProfileName(e.target.value)} placeholder="apelido (ex.: ambiente do cliente)" />
              <label className="chk" title="cifrada no servidor do Sentinela com AES-256-GCM; nunca em texto plano">
                <input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} /> guardar a senha/chave (cifrada)
              </label>
            </>
          )}
        </div>

        <button className="btn-primary" style={{ width: '100%', marginTop: 4 }} disabled={!ready || busy}>
          {busy ? 'conectando e inspecionando…' : profile?.hasSecret && !typedOk ? `Conectar em ${profile.name}` : 'Conectar'}
        </button>

        <div className="pipe">
          <span>coleta</span><i>→</i>
          <span>agrupa</span><i>→</i>
          <span>baseline</span><i>→</i>
          <span>reduz</span>
        </div>
      </form>
    </div>
  );
}
