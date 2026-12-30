#!/usr/bin/env bash
set -euo pipefail

REPO="${SERVEBEAT_REPO:-diktus/ServeBeat}"
VERSION="${SERVEBEAT_VERSION:-latest}"
INSTALL_DIR="${INSTALL_DIR:-/opt/servebeat}"
BIN_SYMLINK="/usr/local/bin/servebeat-agent"
CONFIG_DIR="${CONFIG_DIR:-/etc/servebeat}"
CONFIG_FILE="${CONFIG_DIR}/agent.toml"
SERVICE_USER="${SERVICE_USER:-servebeat}"
ENDPOINT=""
ENROLL_TOKEN=""
INSTALL_SYSTEMD=1

while [ $# -gt 0 ]; do
  case "$1" in
    --endpoint)
      ENDPOINT="$2"; shift 2 ;;
    --endpoint=*)
      ENDPOINT="${1#*=}"; shift ;;
    --enroll-token)
      ENROLL_TOKEN="$2"; shift 2 ;;
    --enroll-token=*)
      ENROLL_TOKEN="${1#*=}"; shift ;;
    --version)
      VERSION="$2"; shift 2 ;;
    --version=*)
      VERSION="${1#*=}"; shift ;;
    --no-systemd)
      INSTALL_SYSTEMD=0; shift ;;
    --help|-h)
      cat <<'EOF'
ServeBeat Agent Installer

Usage:
  curl -fsSL https://github.com/diktus/ServeBeat/releases/latest/download/installer-agent.sh | \
    sudo bash -s -- --endpoint https://monitor.example.com --enroll-token sb_enroll_xxxx

Options:
  --endpoint <url>        ServeBeat server URL for initial registration
  --enroll-token <token>  Enrollment token created in ServeBeat dashboard
  --version <vX.Y.Z>      Install a specific release tag (default: latest)
  --no-systemd            Install binary only without systemd service
EOF
      exit 0 ;;
    *)
      shift ;;
  esac
done

info() { printf '\033[1;34m[ServeBeat-Agent]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[Error]\033[0m %s\n' "$*" >&2; exit 1; }

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH_RAW="$(uname -m)"

[ "$OS" = "linux" ] || err "Unsupported OS: $OS (pre-built agent binaries target Linux)"

case "$ARCH_RAW" in
  x86_64|amd64)  ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) err "Unsupported architecture: $ARCH_RAW (supported: amd64, arm64)" ;;
esac

ASSET_NAME="servebeat-agent-linux-${ARCH}"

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

if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
  $SUDO useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
fi

chmod +x "${TMP_DIR}/${ASSET_NAME}"
$SUDO install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0755 "$INSTALL_DIR"
$SUDO install -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0755 "${TMP_DIR}/${ASSET_NAME}" "${INSTALL_DIR}/servebeat-agent"
$SUDO ln -sf "${INSTALL_DIR}/servebeat-agent" "$BIN_SYMLINK"
info "Installed static binary to ${INSTALL_DIR}/servebeat-agent (symlinked to ${BIN_SYMLINK})"

$SUDO install -d -m 0755 "$CONFIG_DIR"

if [ -n "$ENDPOINT" ] && [ -n "$ENROLL_TOKEN" ]; then
  info "Registering agent with ${ENDPOINT}..."
  $SUDO "${INSTALL_DIR}/servebeat-agent" \
    --register \
    --endpoint "$ENDPOINT" \
    --enroll-token "$ENROLL_TOKEN" \
    --config "$CONFIG_FILE"
  $SUDO chown "${SERVICE_USER}:${SERVICE_USER}" "$CONFIG_FILE"
  $SUDO chmod 0600 "$CONFIG_FILE"
elif [ ! -f "$CONFIG_FILE" ]; then
  info "No --endpoint/--enroll-token supplied. Register later with:"
  info "  sudo servebeat-agent --register --endpoint https://<server> --enroll-token <sb_enroll_xxxx>"
fi

if [ "$INSTALL_SYSTEMD" = "1" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  info "Configuring systemd service..."
  $SUDO tee /etc/systemd/system/servebeat-agent.service >/dev/null <<EOF
[Unit]
Description=ServeBeat Host Health Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
ExecStart=${INSTALL_DIR}/servebeat-agent --config ${CONFIG_FILE}
Restart=always
RestartSec=5
AmbientCapabilities=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF

  $SUDO systemctl daemon-reload
  $SUDO systemctl enable servebeat-agent.service
  if [ -f "$CONFIG_FILE" ]; then
    $SUDO systemctl restart servebeat-agent.service
    info "servebeat-agent.service started! Check: sudo systemctl status servebeat-agent"
  else
    info "servebeat-agent.service enabled. Start after registering: sudo systemctl start servebeat-agent"
  fi
fi

info "Done! Test metrics locally with: servebeat-agent --dry-run"
