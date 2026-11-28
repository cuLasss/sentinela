// Aplica o tema salvo antes do primeiro desenho (sem piscar). Arquivo proprio,
// e nao script inline, para a Content-Security-Policy nao precisar liberar inline.
try {
  var t = localStorage.getItem('sentinela:tema');
  if (!t && window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) t = 'light';
  document.documentElement.dataset.theme = t || 'dark';
} catch (e) {
  /* navegacao privada */
}
