#!/usr/bin/env bash
# Instala ou atualiza o Sentinela num Ubuntu 24.04 (x86_64 ou ARM64).
#
#   sudo bash deploy/instalar.sh            # main
#   sudo bash deploy/instalar.sh <commit>   # versao fixa (ex.: a da submissao)
#
# Idempotente: rodar de novo atualiza o codigo, reconstroi e reinicia.
# Nao abre porta nenhuma: o servico escuta so em 127.0.0.1:4000 e a
# exposicao e feita pelo tunel da Cloudflare (ver deploy/README.md).
set -euo pipefail

REPO="${SENTINELA_REPO:-https://github.com/cuLasss/sentinela.git}"
REF="${1:-main}"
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
(cd "$APP/backend" && as_svc npm run cenario --silent)

echo "==> servico systemd"
install -m 0644 "$APP/deploy/sentinela.service" /etc/systemd/system/$SVC.service
systemctl daemon-reload
systemctl enable --quiet $SVC
systemctl restart $SVC
for _ in $(seq 1 30); do
  curl -fsS http://127.0.0.1:4000/api/health >/dev/null 2>&1 && break
  sleep 1
done
curl -fsS http://127.0.0.1:4000/api/config && echo
echo "==> Sentinela no ar em 127.0.0.1:4000 (exponha pelo tunel da Cloudflare)"
