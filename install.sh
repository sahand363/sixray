#!/usr/bin/env bash
# SixRay installer for the Iran (main) server. Asks nothing: installs the
# panel with a free random port, a secret path and a random login, installs
# the official Xray core if it is missing, then opens the SSH menu.
#   bash <(curl -fsSL https://raw.githubusercontent.com/sahand363/sixray/main/install.sh)
set -euo pipefail
REPO="sahand363/sixray"
BIN=/usr/local/bin/sixray
DIR=/etc/sixray
LOG=/var/log/sixray-install.log
step(){ printf '\r\033[K[%3s%%] %s\n' "$1" "$2"; }
fail(){ echo; echo "ERROR: $*"; echo "Details: $LOG"; exit 1; }

[ "$(id -u)" -eq 0 ] || { echo "Run as root"; exit 1; }
: > "$LOG"
step 5 "Checking system"
command -v curl >/dev/null || { apt-get update -qq >>"$LOG" 2>&1 && apt-get install -y -qq curl >>"$LOG" 2>&1; } || fail "curl is required"
command -v systemctl >/dev/null || fail "systemd is required"
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) fail "Unsupported architecture: $(uname -m)" ;;
esac
VER="${1:-latest}"
if [ "$VER" = "latest" ]; then BASE="https://github.com/$REPO/releases/latest/download"
else BASE="https://github.com/$REPO/releases/download/$VER"; fi

step 15 "Downloading SixRay ($ARCH)"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
curl -fsSL --retry 3 "$BASE/sixray-linux-$ARCH" -o "$TMP/sixray-linux-$ARCH" >>"$LOG" 2>&1 || fail "download failed ($BASE)"
curl -fsSL --retry 3 "$BASE/SHA256SUMS" -o "$TMP/SHA256SUMS" >>"$LOG" 2>&1 || fail "SHA256SUMS download failed"
step 35 "Verifying SHA256"
(cd "$TMP" && grep " sixray-linux-$ARCH\$" SHA256SUMS | sha256sum -c --quiet -) >>"$LOG" 2>&1 || fail "checksum mismatch"
install -m 755 "$TMP/sixray-linux-$ARCH" "$BIN"

step 45 "Installing systemd service"
cat > /etc/systemd/system/sixray.service <<'UNIT'
[Unit]
Description=SixRay panel (Iran main server)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/sixray serve
Restart=on-failure
RestartSec=3
Environment=SIXRAY_DIR=/etc/sixray

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload

step 55 "Creating panel settings (free port, secret path, random login)"
mkdir -p "$DIR" && chmod 711 "$DIR"
SIXRAY_DIR=$DIR "$BIN" init > "$TMP/init.txt" 2>>"$LOG" || fail "init failed"

if [ -x /usr/local/bin/xray ] || command -v xray >/dev/null 2>&1; then
  step 80 "Xray core already installed: $(xray version 2>/dev/null | head -1 | awk '{print $2}')"
else
  step 65 "Installing the official Xray core (XTLS script)"
  SIXRAY_DIR=$DIR "$BIN" install-xray >>"$LOG" 2>&1 || fail "Xray install failed"
  step 80 "Xray core installed"
fi

step 90 "Starting the panel"
systemctl enable sixray >>"$LOG" 2>&1
systemctl restart sixray
sleep 1
systemctl is-active --quiet sixray || fail "sixray did not start (journalctl -u sixray)"
step 100 "Done"
cat "$TMP/init.txt"
echo "  Open the menu any time with: sixray"
echo
if [ -e /dev/tty ]; then
  sleep 2
  SIXRAY_DIR=$DIR "$BIN" menu </dev/tty || true
fi
