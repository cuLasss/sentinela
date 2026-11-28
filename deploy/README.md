# Deploy do Sentinela

A demonstração pública roda numa VM Linux com **nenhuma porta aberta para a internet**:

```
navegador ──HTTPS──▶ Cloudflare (TLS, WAF, DDoS) ──túnel de saída──▶ cloudflared ──▶ 127.0.0.1:4000 (Sentinela)
```

- O serviço escuta só no loopback e roda com usuário próprio, sem privilégio, em sandbox do systemd (`sentinela.service`): sistema de arquivos somente-leitura, sem acesso a `/home`, sem dispositivos, teto de 2 GB de RAM e 2 CPUs.
- `SENTINELA_PUBLIC_DEMO=1` desliga o que não cabe num site público: coleta via SSH (o servidor conectaria em máquinas de terceiros), leitura de pasta do servidor e monitoramento. O upload fica limitado a 50 MB, e há limite de requisições por cliente.
- O IP real do visitante chega no cabeçalho `CF-Connecting-IP`, aceito só quando a conexão vem do próprio `cloudflared` (loopback).

## 1. Instalar ou atualizar o Sentinela

Num Ubuntu 24.04 (x86_64 ou ARM64):

```bash
curl -fsSLO https://raw.githubusercontent.com/cuLasss/sentinela/main/deploy/instalar.sh
less instalar.sh            # leia antes de rodar
sudo bash instalar.sh       # ou: sudo bash instalar.sh <commit>
```

O script instala o Node.js 24 LTS pelo repositório assinado da NodeSource, cria o usuário `sentinela`, clona o código em `/opt/sentinela/app`, compila o front, gera os cenários sintéticos de demonstração e sobe o serviço.

## 2. Publicar com o túnel da Cloudflare

1. No painel da Cloudflare: **Networking → Tunnels → Create a Tunnel** (ou **Zero Trust → Networks → Tunnels**), com o nome `sentinela`. Copie o *token* do comando de instalação, mas **não rode** o comando.
2. No servidor, instale o `cloudflared` pelo repositório oficial:
   ```bash
   sudo mkdir -p --mode=0755 /usr/share/keyrings
   curl -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg | sudo tee /usr/share/keyrings/cloudflare-main.gpg >/dev/null
   echo "deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared any main" | sudo tee /etc/apt/sources.list.d/cloudflared.list
   sudo apt-get update && sudo apt-get install -y cloudflared
   ```
3. Ligue o conector com o serviço endurecido deste repositório. O token é digitado sem eco e vai para um arquivo que só o root lê:
   ```bash
   sudo install -m 644 /opt/sentinela/app/deploy/cloudflared-sentinela.service /etc/systemd/system/
   sudo install -d -m 700 /etc/cloudflared
   read -rs -p "Token do túnel: " T && printf 'TUNNEL_TOKEN=%s\n' "$T" | sudo tee /etc/cloudflared/sentinela.env >/dev/null; unset T; echo
   sudo chmod 600 /etc/cloudflared/sentinela.env
   sudo systemctl daemon-reload && sudo systemctl enable --now cloudflared-sentinela
   ```
   Por que não `cloudflared service install <TOKEN>`: esse comando grava o token dentro do arquivo do serviço, que **qualquer usuário do servidor lê**. Com o token, outro programa da máquina poderia se passar pelo conector. Aqui o conector roda como usuário dinâmico, sem privilégio e sem capacidades, e o caminho do binário é o do pacote oficial (`/usr/local/bin/cloudflared`).
4. Na aba **Routes** do túnel: **Add route → Published application**, subdomínio `sentinela`, o seu domínio, serviço `http://localhost:4000`.

Pronto: o site fica em `https://sentinela.<seu-domínio>`, com o certificado e a proteção da Cloudflare.

## Modo vigia (no seu servidor)

O mesmo instalador, com `--vigia`, coloca o Sentinela de olho nos logs **deste** servidor, em tempo real, com aviso no celular:

```bash
git clone https://github.com/cuLasss/sentinela && sudo bash sentinela/deploy/instalar.sh --vigia
```

- **Só leitura:** o usuário do serviço ganha os grupos `adm` e `systemd-journal` (quando existem) para ler `/var/log` e o journald. Nenhum comando é executado no servidor e nenhuma porta é aberta para a internet: o painel fica em 127.0.0.1:4000. Para abrir: `ssh -L 4000:127.0.0.1:4000 <servidor>` e depois http://localhost:4000, com a chave de acesso que o instalador mostra (fica em `/etc/sentinela/sentinela.env`, `SENTINELA_CHAVE`). Sem a chave, nem um usuário da própria máquina lê os logs pelo Sentinela.
- **Fontes:** detectadas sozinhas (`auth.log`/`secure`, `syslog`/`messages`, access log do nginx/apache). Sem `auth.log`, como no Debian 12+, ele segue o journald. Para escolher: `SENTINELA_VIGIA_FONTES=/var/log/auth.log,/var/log/nginx/access.log`.
- **Avisos no celular:** em `/etc/sentinela/sentinela.env` (0640, só o root e o serviço leem), preencha um ou mais canais e rode `sudo systemctl restart sentinela`:
  - Telegram: `SENTINELA_TELEGRAM_TOKEN` (do @BotFather) e `SENTINELA_TELEGRAM_CHAT`;
  - ntfy (app gratuito): `SENTINELA_NTFY_URL=https://ntfy.sh/um-topico-dificil-de-adivinhar`;
  - Discord, Slack ou qualquer webhook: `SENTINELA_WEBHOOK_URL` e `SENTINELA_WEBHOOK_FORMATO=discord|slack|json`.

  O botão **Aviso de teste**, na página inicial do painel, confere de ponta a ponta que o celular recebe.
- **Sem ruído:** ao ligar, o vigia lê o fim dos logs para ter contexto e não avisa de coisa velha. Daí em diante, um aviso por história (caso aberto, invasão comprovada, fase nova, IP novo, dados saindo), nunca um por linha. A cada 12 h o motor recomeça do fim dos logs, com memória limitada, e lembra o que já avisou.

Rodar o instalador sem `--vigia` volta ao modo demonstração e desliga a leitura dos logs.

## Operação

```bash
systemctl status sentinela            # estado
journalctl -u sentinela -f            # log (método e rota; nunca corpo de requisição)
systemctl status cloudflared-sentinela   # túnel (4 conexões registradas = no ar)
sudo bash /opt/sentinela/app/deploy/instalar.sh   # atualizar
```

As análises vivem só na memória e expiram após 1 hora sem uso. Nada do que é enviado é gravado em disco além do arquivo temporário da própria análise, apagado junto com ela.
