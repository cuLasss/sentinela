#!/usr/bin/env bash
# Instala ou atualiza o Sentinela num Ubuntu 24.04 (x86_64 ou ARM64).
#
#   sudo bash deploy/instalar.sh            # demonstracao publica (main)
#   sudo bash deploy/instalar.sh <commit>   # versao fixa (ex.: a da submissao)
#   sudo bash deploy/instalar.sh --vigia    # MODO VIGIA: o Sentinela de olho nos logs
#                                           # deste servidor, com aviso no celular
#
# Canais de aviso do modo vigia (opcional, tambem editaveis depois em
# /etc/sentinela/sentinela.env): SENTINELA_TELEGRAM_TOKEN + SENTINELA_TELEGRAM_CHAT,
# SENTINELA_NTFY_URL ou SENTINELA_WEBHOOK_URL (+ SENTINELA_WEBHOOK_FORMATO).
#
# Idempotente: rodar de novo atualiza o codigo, reconstroi e reinicia.
# Nao abre porta nenhuma: o servico escuta so em 127.0.0.1:4000 e a
# exposicao e feita pelo tunel da Cloudflare (ver deploy/README.md).
set -euo pipefail

REPO="${SENTINELA_REPO:-https://github.com/cuLasss/sentinela.git}"
MODE=demo
REF=main
for arg in "$@"; do
  case "$arg" in
    --vigia) MODE=vigia ;;
    *) REF="$arg" ;;
  esac
done
BASE=/opt/sentinela
APP="$BASE/app"
SVC=sentinela

[ "$(id -u)" -eq 0 ] || { echo "rode com sudo"; exit 1; }

echo "==> Node.js 24 LTS (repositorio assinado da NodeSource, sem curl | bash)"
if ! command -v node >/dev/null 2>&1 || ! node -v | grep -q '^v24\.'; then
  apt-get update -qq
  apt-get install -y -qq ca-certificates curl gnupg git
  install -d -m 0755 /etc/apt/keyrings
  curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | gpg --dearmor --yes -o /etc/apt/keyrings/nodesource.gpg
  echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_24.x nodistro main" > /etc/apt/sources.list.d/nodesource.list
  apt-get update -qq
  apt-get install -y -qq nodejs
fi
command -v git >/dev/null 2>&1 || apt-get install -y -qq git
node -v

echo "==> usuario de servico (sem shell, sem sudo)"
id -u "$SVC" >/dev/null 2>&1 || useradd --system --home "$BASE" --shell /usr/sbin/nologin "$SVC"
install -d -o "$SVC" -g "$SVC" -m 0750 "$BASE"

as_svc() { sudo -u "$SVC" -H env PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm_config_update_notifier=false "$@"; }

echo "==> codigo ($REF)"
if [ -d "$APP/.git" ]; then
  as_svc git -C "$APP" fetch --quiet --tags origin
  as_svc git -C "$APP" checkout --quiet --force "origin/$REF" 2>/dev/null || as_svc git -C "$APP" checkout --quiet --force "$REF"
else
  as_svc git clone --quiet "$REPO" "$APP"
  as_svc git -C "$APP" checkout --quiet "$REF"
fi
as_svc git -C "$APP" log -1 --format='    commit %h %s'

echo "==> dependencias e build"
(cd "$APP/backend" && as_svc npm ci --omit=dev --no-audit --no-fund --loglevel=error)
(cd "$APP/frontend" && as_svc npm ci --no-audit --no-fund --loglevel=error && as_svc npm run build --silent)

echo "==> cenarios de demonstracao (sinteticos, deterministicos)"
if [ "$MODE" = vigia ]; then
  # no servidor vigiado so os cenarios pequenos (o laboratorio); o de 1 milhao fica de fora
  (cd "$APP/backend" && as_svc node scripts/gerar-cenario.mjs ../samples/cenario-web01-rapido --pequeno >/dev/null && as_svc node scripts/gerar-cenario.mjs --web >/dev/null)
else
  (cd "$APP/backend" && as_svc npm run cenario --silent)
fi

echo "==> servico systemd"
install -m 0644 "$APP/deploy/sentinela.service" /etc/systemd/system/$SVC.service
DROPIN=/etc/systemd/system/$SVC.service.d
if [ "$MODE" = vigia ]; then
  echo "==> modo vigia: leitura dos logs deste servidor (so leitura, nenhuma porta)"
  READ_GROUPS=""
  for g in adm systemd-journal; do getent group "$g" >/dev/null && READ_GROUPS="$READ_GROUPS $g"; done
  install -d -m 0755 "$DROPIN"
  cat > "$DROPIN/vigia.conf" <<CONF
[Service]
Environment=SENTINELA_PUBLIC_DEMO=0
Environment=SENTINELA_VIGIA=1
Environment=SENTINELA_MAX_UPLOAD_MB=512
SupplementaryGroups=${READ_GROUPS# }
EnvironmentFile=-/etc/sentinela/sentinela.env
CONF
  install -d -m 0750 -o root -g "$SVC" /etc/sentinela
  ENVF=/etc/sentinela/sentinela.env
  if [ ! -f "$ENVF" ]; then
    umask 027
    {
      echo "# Canais de aviso do modo vigia (descomente e preencha um ou mais)."
      echo "# Depois: sudo systemctl restart sentinela"
      for v in SENTINELA_TELEGRAM_TOKEN SENTINELA_TELEGRAM_CHAT SENTINELA_NTFY_URL SENTINELA_NTFY_TOKEN SENTINELA_WEBHOOK_URL SENTINELA_WEBHOOK_FORMATO SENTINELA_PUBLIC_URL SENTINELA_VIGIA_FONTES SENTINELA_RESUMO SENTINELA_RESUMO_DIA SENTINELA_RESUMO_HORA; do
        if [ -n "${!v:-}" ]; then echo "$v=${!v}"; else echo "#$v="; fi
      done
    } > "$ENVF"
    chown root:"$SVC" "$ENVF"
    chmod 0640 "$ENVF"
  fi
  # chave de acesso da tela e da API: quem ja esta na maquina (um www-data
  # invadido, por exemplo) tambem e "local" e nao pode ler os logs pelo Sentinela
  if ! grep -q '^SENTINELA_CHAVE=' "$ENVF"; then
    echo "SENTINELA_CHAVE=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')" >> "$ENVF"
  fi
else
  # sem --vigia o modo e o de demonstracao: nada de ler os logs deste servidor
  rm -f "$DROPIN/vigia.conf"
fi
systemctl daemon-reload
systemctl enable --quiet $SVC
systemctl restart $SVC
for _ in $(seq 1 30); do
  curl -fsS http://127.0.0.1:4000/api/health >/dev/null 2>&1 && break
  sleep 1
done
curl -fsS http://127.0.0.1:4000/api/config && echo
if [ "$MODE" = vigia ]; then
  CHAVE=$(grep -m1 '^SENTINELA_CHAVE=' "$ENVF" | cut -d= -f2-)
  JAR=$(mktemp)
  curl -fsS -c "$JAR" -H 'Content-Type: application/json' -d "{\"chave\":\"$CHAVE\"}" http://127.0.0.1:4000/api/entrar >/dev/null \
    && curl -fsS -b "$JAR" http://127.0.0.1:4000/api/vigia && echo
  rm -f "$JAR"
  echo "==> Sentinela VIGIANDO este servidor em 127.0.0.1:4000 (nenhuma porta aberta para a internet)"
  echo "    painel: ssh -L 4000:127.0.0.1:4000 <este-servidor>  e abra http://localhost:4000"
  echo "    chave de acesso da tela: $CHAVE  (guardada em $ENVF)"
  echo "    avisos no celular: edite $ENVF e rode: sudo systemctl restart sentinela"
else
  echo "==> Sentinela no ar em 127.0.0.1:4000 (exponha pelo tunel da Cloudflare)"
fi
