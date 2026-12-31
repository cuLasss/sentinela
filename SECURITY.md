# Segurança

Achou uma falha no Sentinela? Obrigado. Conte em particular, nunca numa issue pública:
**[reportar uma vulnerabilidade](https://github.com/cuLasss/sentinela/security/advisories/new)**
(aviso privado do GitHub). Respondemos em até 72 horas.

## Escopo

- O código deste repositório.
- A demonstração pública, encerrada depois do Hack Brasil 2026.

Na demonstração, por favor: nada de negação de serviço ou varredura em massa, nada de tentar
sair da aplicação para a máquina, e nada de enviar log real de terceiros (ela é pública e
os cenários são sintéticos de propósito).

## Como a demonstração se protege

- **Nenhuma porta aberta para a aplicação.** O processo escuta só em `127.0.0.1`; a internet
  chega por um túnel de saída da Cloudflare (`deploy/cloudflared-sentinela.service`).
- **Processo sem poder.** Usuário de sistema sem shell e sem sudo; o systemd monta o sistema
  de arquivos inteiro como somente leitura para ele (`ProtectSystem=strict`), inclusive o
  próprio código; sem capacidades, sem novos privilégios, `/tmp` privado e teto de memória
  e CPU (`deploy/sentinela.service`).
- **Modo demonstração.** Coleta via SSH, leitura de pasta do servidor e modo vigia ficam
  desligados; envio limitado a 50 MB; limites por visitante em análise, laboratório e IA.
- **Navegador.** CSP só com a própria origem (nenhum script de terceiro, nenhum rastreador),
  `frame-ancestors 'none'`, `nosniff`, HSTS. O app envia `Referrer-Policy: no-referrer`;
  na demonstração pública, a borda da Cloudflare troca por `same-origin`, que também não
  manda o endereço da página para outros sites.
- **Seus dados.** O arquivo enviado vai para a pasta temporária privada do serviço e é
  apagado com a análise (até 30 minutos sem uso). A chave de IA fica só na memória. O link
  de resultado carrega o resultado dentro dele, assinado: o servidor não guarda nada.
- **Logs são dados não confiáveis.** Texto no log que tenta dar ordens à IA vira achado de
  segurança, nunca instrução.
