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

1. No painel da Cloudflare: **Zero Trust → Networks → Tunnels → Create a tunnel → Cloudflared**, com o nome `sentinela`. Copie o *token* do comando de instalação.
2. No servidor, instale o `cloudflared` pelo repositório oficial e registre o túnel. O token não precisa aparecer em lugar nenhum além do próprio comando:
   ```bash
   sudo mkdir -p --mode=0755 /usr/share/keyrings
   curl -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg | sudo tee /usr/share/keyrings/cloudflare-main.gpg >/dev/null
   echo "deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared any main" | sudo tee /etc/apt/sources.list.d/cloudflared.list
   sudo apt-get update && sudo apt-get install -y cloudflared
   sudo cloudflared service install <TOKEN>
   ```
3. No túnel, em **Public Hostname**: subdomínio `sentinela`, o seu domínio, serviço `HTTP` → `localhost:4000`.

Pronto: o site fica em `https://sentinela.<seu-domínio>`, com o certificado e a proteção da Cloudflare.

## Operação

```bash
systemctl status sentinela            # estado
journalctl -u sentinela -f            # log (método e rota; nunca corpo de requisição)
sudo bash /opt/sentinela/app/deploy/instalar.sh   # atualizar
```

As análises vivem só na memória e expiram após 1 hora sem uso. Nada do que é enviado é gravado em disco além do arquivo temporário da própria análise, apagado junto com ela.
