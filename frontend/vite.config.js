import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Git Bash no Windows converte variaveis que comecam com "/" em caminho do MSYS:
// VITE_BASE=/ virou "C:/Program Files/Git/" e o index.html publicado pedia
// /Program Files/Git/assets/... (deploy de 22/08). Desfaz a conversao aqui para
// o build nao depender de quem lembrou do MSYS_NO_PATHCONV=1.
// Sem regex com barra invertida de proposito: o arquivo e gerado por heredoc.
const BARRA_INVERTIDA = String.fromCharCode(92);
const semMsys = (v) => {
  let s = String(v).split(BARRA_INVERTIDA).join('/');
  const marcador = 'program files/git';
  const at = s.toLowerCase().indexOf(marcador);
  if (at === 3 && s[1] === ':' && s[2] === '/') s = s.slice(at + marcador.length);
  return s || '/';
};
if (process.env.VITE_BASE != null) process.env.VITE_BASE = semMsys(process.env.VITE_BASE);
if (process.env.VITE_API_BASE != null) {
  const b = semMsys(process.env.VITE_API_BASE);
  process.env.VITE_API_BASE = b.length > 1 && b.endsWith('/') ? b.slice(0, -1) : b;
}

export default defineConfig({
  plugins: [react()],
  // raiz de app.exemplo.local (VITE_BASE=/) ou sob /reply/ de outro vhost (VITE_BASE=/reply/):
  // os assets saem com esse prefixo, senao o index.html pede /assets/... do site errado
  base: process.env.VITE_BASE ?? '/',
  server: {
    port: 5173,
    proxy: {
      // proxy em dev pra evitar CORS e pra que o SSE/WS saiam da mesma origem
      '/api': { target: 'http://localhost:4000', changeOrigin: true },
      '/ws': { target: 'ws://localhost:4000', ws: true },
    },
  },
});
