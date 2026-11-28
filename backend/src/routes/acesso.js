/**
 * CHAVE DE ACESSO — o Sentinela instalado.
 *
 * Ele so escuta em 127.0.0.1, mas "so local" nao basta: quem ja esta dentro da
 * maquina (o www-data de um web shell, por exemplo) tambem e local, e a API le
 * o auth.log que esse usuario nao deveria ler — e conta se ele foi detectado.
 * Com SENTINELA_CHAVE definida (o instalador --vigia gera uma), toda a API pede
 * a chave: a tela pergunta uma vez e guarda um cookie HttpOnly e SameSite=Strict
 * (nem script da pagina nem outro site o leem). O cookie nao e a chave: e um
 * HMAC dela, que nao serve para entrar em outro lugar.
 *
 * A demonstracao publica nao usa chave: nela nao ha log de ninguem.
 */

import { createHmac, timingSafeEqual } from 'node:crypto';

const COOKIE = 'sentinela_acesso';
// o que a tela precisa antes de entrar: a configuracao (que diz se ha chave) e o proprio "entrar"
const OPEN = new Set(['/api/config', '/api/entrar', '/api/health']);
const MIN = 16;

const same = (a, b) => {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && timingSafeEqual(x, y);
};

export function accessGuard({ chave = null } = {}) {
  if (!chave) {
    return {
      required: false,
      loggedIn: () => true,
      middleware: (req, _res, next) => {
        req.acesso = { exige: false, liberado: true };
        next();
      },
      mount: () => {},
    };
  }
  if (String(chave).length < MIN) throw new Error(`SENTINELA_CHAVE curta demais: use pelo menos ${MIN} caracteres`);
  const sessao = createHmac('sha256', chave).update('sentinela:sessao:v1').digest('hex');
  const cookieOf = (req) => {
    for (const part of String(req.headers.cookie ?? '').split(/;\s*/)) {
      const i = part.indexOf('=');
      if (i > 0 && part.slice(0, i) === COOKIE) return part.slice(i + 1);
    }
    return '';
  };
  const loggedIn = (req) => same(cookieOf(req), sessao);

  return {
    required: true,
    loggedIn,
    middleware(req, res, next) {
      const ok = loggedIn(req);
      req.acesso = { exige: true, liberado: ok };
      if (ok || !req.path.startsWith('/api/') || OPEN.has(req.path)) return next();
      res.status(401).json({ ok: false, error: 'Entre com a chave de acesso deste Sentinela.', entrar: true });
    },
    mount(app) {
      app.post('/api/entrar', (req, res) => {
        if (!same(String(req.body?.chave ?? '').trim(), chave)) return res.status(403).json({ ok: false, error: 'Chave errada. Ela está em /etc/sentinela/sentinela.env (SENTINELA_CHAVE).' });
        res.setHeader('Set-Cookie', `${COOKIE}=${sessao}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${30 * 86_400}`);
        res.json({ ok: true });
      });
      app.post('/api/sair', (_req, res) => {
        res.setHeader('Set-Cookie', `${COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`);
        res.json({ ok: true });
      });
    },
  };
}
