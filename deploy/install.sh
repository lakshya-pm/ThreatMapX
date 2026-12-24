#!/usr/bin/env bash
# Sets up ThreatMapX on a fresh Ubuntu server: dashboard, web server, agent, blocking and safe SSH.
#
#   curl -fsSL https://raw.githubusercontent.com/lakshya-pm/ThreatMapX/main/deploy/install.sh | sudo bash -s -- --domain example.com
#
# --domain NAME   Name that points to this server. Gives the site and the dashboard HTTPS.
#                 Without it the dashboard can only be opened through SSH.
# --no-block      Only watch. Blocking stays available in the dashboard.
#
# Running it again is safe. It updates ThreatMapX and keeps your data, password and website.
set -euo pipefail

REPO=${THREATMAPX_REPO:-https://github.com/lakshya-pm/ThreatMapX.git}
REF=${THREATMAPX_REF:-main}
HOME_DIR=/opt/threatmapx
SETTINGS=/etc/threatmapx
RESCUE_PORT=2222

say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
warn() { printf '\033[33m%s\033[0m\n' "$*"; }
die() { printf '\033[31m%s\033[0m\n' "$*" >&2; exit 1; }
admin() { docker compose --project-directory "$HOME_DIR" exec -T threatmapx python -m threatmapx.admin "$@"; }

# sudo hides SSH_CONNECTION, but the login shell above us still has it.
ssh_connection() {
  local pid=$$ found
  while [ "$pid" -gt 1 ]; do
    found=$(tr '\0' '\n' 2>/dev/null <"/proc/$pid/environ" | sed -n 's/^SSH_CONNECTION=//p' | head -n1) || true
    [ -n "$found" ] && { echo "$found"; return; }
    pid=$(awk '/^PPid:/ {print $2}' "/proc/$pid/status")
  done
}

sshd_setting() { mkdir -p /run/sshd; sshd -T 2>/dev/null | awk -v key="$1" '$1 == key {print $2; exit}'; }
key_only() { [ "$(sshd_setting passwordauthentication)" = no ] && [ "$(sshd_setting kbdinteractiveauthentication)" = no ]; }

check_server() {
  [ "$(id -u)" = 0 ] || die "Run this with sudo."
  # shellcheck source=/dev/null
  . /etc/os-release
  if [ "$ID" != ubuntu ] || dpkg --compare-versions "$VERSION_ID" lt 22.04; then
    die "This installer is made for Ubuntu 22.04 or newer. This is $PRETTY_NAME."
  fi
  [ -d /run/systemd/system ] || die "This installer needs systemd."
  if [ ! -d "$HOME_DIR" ] && [ -n "$(ss -Hltn 'sport = :80 or sport = :443 or sport = :8443 or sport = :8000')" ]; then
    die "Another program already uses port 80, 443, 8000 or 8443. This installer is for a fresh server. For a server that already runs a website, see \"Start it\" in the README."
  fi
}

install_packages() {
  say "Installing packages"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  local packages=(ca-certificates curl git nftables python3 unattended-upgrades)
  docker compose version >/dev/null 2>&1 || packages+=(docker.io docker-buildx docker-compose-v2)
  apt-get install -y -qq "${packages[@]}" >/dev/null
  systemctl enable --now docker >/dev/null 2>&1
  # Security updates install themselves, and a kernel update restarts the server at night.
  cat >/etc/apt/apt.conf.d/52threatmapx <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "04:00";
EOF
}

# Building the dashboard needs about 2 GB. The smallest cloud servers have 1 GB.
add_swap() {
  local memory
  memory=$(awk '/^(MemTotal|SwapTotal):/ {sum += $2} END {print int(sum / 1024)}' /proc/meminfo)
  if [ "$memory" -lt 2800 ] && [ ! -e /swapfile.threatmapx ]; then
    say "Adding 2 GB of swap, because this server has little memory"
    if ! { fallocate -l 2G /swapfile.threatmapx && chmod 600 /swapfile.threatmapx && mkswap /swapfile.threatmapx >/dev/null && swapon /swapfile.threatmapx; }; then
      rm -f /swapfile.threatmapx
      warn "Could not add swap. The build may run out of memory."
    else
      echo '/swapfile.threatmapx none swap sw 0 0' >>/etc/fstab
    fi
  fi
}

get_code() {
  say "Downloading ThreatMapX"
  [ -d "$HOME_DIR/.git" ] || git init -q "$HOME_DIR"
  git -C "$HOME_DIR" fetch -q --depth 1 "$REPO" "$REF"
  git -C "$HOME_DIR" checkout -q --detach FETCH_HEAD
}

start_containers() {
  local secure=false proxies=0
  mkdir -p "$SETTINGS/web" /srv/site /var/log/caddy
  [ -n "$(ls -A /srv/site)" ] || cp "$HOME_DIR/deploy/index.html" /srv/site/
  # Your own changes to the Caddyfile are kept. A new domain replaces the file and leaves a copy.
  if [ ! -e "$SETTINGS/web/Caddyfile" ] || [ "$DOMAIN" != "$(cat "$SETTINGS/domain" 2>/dev/null)" ]; then
    [ ! -e "$SETTINGS/web/Caddyfile" ] || cp "$SETTINGS/web/Caddyfile" "$SETTINGS/web/Caddyfile.old"
    if [ -n "$DOMAIN" ]; then
      sed "s/DOMAIN/$DOMAIN/g" "$HOME_DIR/deploy/Caddyfile.domain" >"$SETTINGS/web/Caddyfile"
    else
      cp "$HOME_DIR/deploy/Caddyfile.plain" "$SETTINGS/web/Caddyfile"
    fi
    echo "$DOMAIN" >"$SETTINGS/domain"
  fi
  [ -z "$DOMAIN" ] || { secure=true; proxies=1; }
  cat >"$HOME_DIR/.env" <<EOF
COMPOSE_FILE=$HOME_DIR/docker-compose.yml:$HOME_DIR/deploy/compose.yml
THREATMAPX_SECURE_COOKIES=$secure
THREATMAPX_TRUSTED_PROXIES=$proxies
EOF
  # Your own settings, such as THREATMAPX_ALERT_WEBHOOK=…, go in this file. An update keeps it.
  [ ! -e "$SETTINGS/settings.env" ] || cat "$SETTINGS/settings.env" >>"$HOME_DIR/.env"

  say "Building and starting it. The first time takes 5 to 15 minutes on a small server"
  docker compose --project-directory "$HOME_DIR" up -d --build --quiet-pull
  local i
  for i in $(seq 60); do
    curl -fs -o /dev/null http://127.0.0.1:8000/api/session && break
    [ "$i" -lt 60 ] || die "ThreatMapX did not start. See: sudo threatmapx logs"
    sleep 1
  done
  docker compose --project-directory "$HOME_DIR" exec -T web caddy reload --config /etc/caddy/Caddyfile >/dev/null 2>&1 || true
  docker image prune -f >/dev/null
}

# Turns off SSH passwords, but only after a login with a key has worked in this very session.
secure_ssh() {
  say "Checking SSH"
  if key_only; then
    echo "SSH already accepts keys only."
    return
  fi
  local ip port logins
  read -r ip port _ <<<"$(ssh_connection)" || true
  logins=$(journalctl -q -t sshd -t sshd-session -g '^Accepted publickey' --no-pager -o cat || true)
  if [ -z "${ip:-}" ] || [[ $logins != *" from $ip port $port "* ]]; then
    warn "SSH still accepts passwords. I left it that way, because you are not logged in with a key, and turning passwords off could lock you out."
    warn "Set up a key (ssh-copy-id), log in with it, and run this installer again."
    return
  fi
  cat >/etc/ssh/sshd_config.d/00-threatmapx.conf <<'EOF'
# Written by ThreatMapX. SSH accepts keys only.
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
EOF
  if ! sshd -t || ! key_only; then
    rm -f /etc/ssh/sshd_config.d/00-threatmapx.conf
    warn "SSH still accepts passwords, because the server's own SSH settings overrule the change."
    return
  fi
  systemctl reload ssh 2>/dev/null || true
  echo "SSH now accepts keys only. This session stays open."
}

connect_agent() {
  say "Connecting this server"
  local token ip options ssh_port
  read -r ip _ <<<"$(ssh_connection)" || true
  token=$(sed -n 's/^THREATMAPX_TOKEN=//p' "$SETTINGS/token.env" 2>/dev/null || true)
  if [ -z "$token" ]; then
    token=$(admin add-server "$(hostname)" --address "$(curl -fs -m 10 https://checkip.amazonaws.com || true)")
    [ "$BLOCK" = no ] || admin auto-block on
  fi
  options=(--server http://127.0.0.1:8000 --token "$token" --web /var/log/caddy/access.log --ssh journal --block)
  if [ -n "${ip:-}" ]; then
    admin protect "$ip"
    options+=(--never-block "$ip")
  fi
  if key_only; then
    # A blocked address can still use this port, so you can always log in with your key and undo a block.
    ssh_port=$(sshd_setting port)
    options+=(--rescue-port "$RESCUE_PORT" --ssh-port "${ssh_port:-22}")
  else
    RESCUE_PORT=
  fi
  python3 "$HOME_DIR/agent/threatmapx_agent.py" install "${options[@]}" >/dev/null 2>&1 || die "The agent could not be installed. See: journalctl -u threatmapx-agent"
}

open_firewall() {
  command -v ufw >/dev/null || return 0
  [[ $(ufw status) == *'Status: active'* ]] || return 0
  local port
  for port in 80 443 ${DOMAIN:+8443}; do ufw allow "$port/tcp" >/dev/null; done
}

finish() {
  local password='' address=${DOMAIN:-THIS-SERVER} user=${SUDO_USER:-root}
  [ "$FIRST" = no ] || password=$(admin password)
  say "ThreatMapX is running"
  if [ -n "$DOMAIN" ]; then
    echo "Dashboard:   https://$DOMAIN:8443"
    echo "Website:     https://$DOMAIN (files in /srv/site)"
  else
    echo "Dashboard:   on your own computer, run   ssh -L 8000:127.0.0.1:8000 $user@$address"
    echo "             and open http://localhost:8000"
    echo "Website:     http://$address (files in /srv/site)"
  fi
  [ -z "$password" ] || echo "Password:    $password   (shown only now, save it in your password manager)"
  echo "Commands:    sudo threatmapx help"
  echo
  echo "Open these ports in your cloud provider's firewall: 80, 443${DOMAIN:+, 8443}${RESCUE_PORT:+, $RESCUE_PORT}"
  [ -z "$RESCUE_PORT" ] || echo "If you are ever blocked:   ssh -p $RESCUE_PORT $user@$address   and then   sudo threatmapx unblock-all"
}

main() {
  DOMAIN='' BLOCK=yes FIRST=yes
  [ ! -e "$SETTINGS/domain" ] || DOMAIN=$(cat "$SETTINGS/domain")
  while [ $# -gt 0 ]; do
    case $1 in
      --domain) DOMAIN=${2:-}; shift 2 || die "--domain needs a name." ;;
      --no-block) BLOCK=no; shift ;;
      *) die "Unknown option: $1" ;;
    esac
  done
  DOMAIN=${DOMAIN,,}
  [ -z "$DOMAIN" ] || [[ $DOMAIN =~ ^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$ ]] || die "\"$DOMAIN\" is not a domain name such as example.com."
  [ ! -e "$SETTINGS/token.env" ] || FIRST=no
  check_server
  install_packages
  add_swap
  get_code
  start_containers
  install -m 755 "$HOME_DIR/deploy/threatmapx" /usr/local/bin/threatmapx
  secure_ssh
  connect_agent
  open_firewall
  finish
}

main "$@"
