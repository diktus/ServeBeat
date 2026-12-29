#!/usr/bin/env bash
set -euo pipefail

REPO="${SERVEBEAT_REPO:-diktus/ServeBeat}"
VERSION="${SERVEBEAT_VERSION:-latest}"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
DATA_DIR="${DATA_DIR:-/var/lib/servebeat}"
CONFIG_DIR="${CONFIG_DIR:-/etc/servebeat}"
INSTALL_SYSTEMD="${INSTALL_SYSTEMD:-1}"
SERVICE_USER="${SERVICE_USER:-servebeat}"

for arg in "$@"; do
  case "$arg" in
    --no-systemd) INSTALL_SYSTEMD=0 ;;
    --version=*) VERSION="${arg#*=}" ;;
    --help|-h)
      cat <<'EOF'
ServeBeat Installer

Usage:
  curl -fsSL https://github.com/diktus/ServeBeat/releases/latest/download/installer.sh | sudo bash

Options:
  --no-systemd         Install binary only without creating systemd service
  --version=vX.Y.Z     Install a specific release tag (default: latest)

Environment Variables:
  INSTALL_DIR          Binary install directory (default: /usr/local/bin)
  DATA_DIR             SQLite data directory (default: /var/lib/servebeat)
  CONFIG_DIR           Config env directory (default: /etc/servebeat)
  INSTALL_SYSTEMD      Set to 0 to skip systemd setup (default: 1)
EOF
      exit 0
      ;;
  esac
done

info() { printf '\033[1;34m[ServeBeat]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[Error]\033[0m %s\n' "$*" >&2; exit 1; }

# Detect OS and Arch
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH_RAW="$(uname -m)"

[ "$OS" = "linux" ] || err "Unsupported OS: $OS (pre-built binaries currently target Linux)"

case "$ARCH_RAW" in
  x86_64|amd64)  ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) err "Unsupported architecture: $ARCH_RAW (supported: amd64, arm64)" ;;
esac

ASSET_NAME="servebeat-linux-${ARCH}"

if [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

DOWNLOAD_URL="${BASE_URL}/${ASSET_NAME}"
CHECKSUM_URL="${BASE_URL}/checksums.txt"

download() {
  local url="$1" dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$dest"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" "$url"
  else
    err "Neither curl nor wget is installed"
  fi
}

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1; then
    SUDO="sudo"
  else
    err "Please run as root or install sudo"
  fi
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

info "Downloading ${ASSET_NAME} (${VERSION}) from ${REPO}..."
download "$DOWNLOAD_URL" "${TMP_DIR}/${ASSET_NAME}"

# Verify SHA256 checksum if checksums.txt is available
if download "$CHECKSUM_URL" "${TMP_DIR}/checksums.txt" 2>/dev/null; then
  if command -v sha256sum >/dev/null 2>&1; then
    EXPECTED="$(grep " ${ASSET_NAME}\$" "${TMP_DIR}/checksums.txt" | awk '{print $1}' || true)"
    if [ -n "$EXPECTED" ]; then
      ACTUAL="$(sha256sum "${TMP_DIR}/${ASSET_NAME}" | awk '{print $1}')"
      [ "$EXPECTED" = "$ACTUAL" ] || err "Checksum mismatch for ${ASSET_NAME}!"
      info "SHA256 checksum verified."
    fi
  fi
fi

chmod +x "${TMP_DIR}/${ASSET_NAME}"
$SUDO install -d "$INSTALL_DIR"
$SUDO install -m 0755 "${TMP_DIR}/${ASSET_NAME}" "${INSTALL_DIR}/servebeat"
info "Installed binary to ${INSTALL_DIR}/servebeat"

if [ "$INSTALL_SYSTEMD" = "1" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  info "Configuring systemd service..."
  if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
    $SUDO useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
  fi

  $SUDO install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0750 "$DATA_DIR"
  $SUDO install -d -m 0755 "$CONFIG_DIR"

  if [ ! -f "${CONFIG_DIR}/servebeat.env" ]; then
    $SUDO tee "${CONFIG_DIR}/servebeat.env" >/dev/null <<EOF
HOST=0.0.0.0
PORT=3001
DATABASE_URL=sqlite:${DATA_DIR}/servebeat.db?mode=rwc
RETENTION_DAYS=180
WEBAUTHN_RP_ID=localhost
WEBAUTHN_RP_ORIGIN=http://localhost:3001
RUST_LOG=servebeat=info,tower_http=info
EOF
    $SUDO chmod 0640 "${CONFIG_DIR}/servebeat.env"
    $SUDO chown root:"$SERVICE_USER" "${CONFIG_DIR}/servebeat.env"
  fi

  $SUDO tee /etc/systemd/system/servebeat.service >/dev/null <<EOF
[Unit]
Description=ServeBeat Uptime Monitor
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
WorkingDirectory=${DATA_DIR}
EnvironmentFile=${CONFIG_DIR}/servebeat.env
ExecStart=${INSTALL_DIR}/servebeat
Restart=on-failure
RestartSec=3
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF

  $SUDO systemctl daemon-reload
  $SUDO systemctl enable servebeat.service
  $SUDO systemctl restart servebeat.service
  info "ServeBeat service started/restarted!"
  info "Check status: sudo systemctl status servebeat"
  info "Config file : ${CONFIG_DIR}/servebeat.env"
else
  info "Skipping systemd setup. Run directly with: servebeat"
fi

info "Done! Open http://localhost:3001 in your browser to create the admin account."
