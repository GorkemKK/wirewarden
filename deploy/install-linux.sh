#!/usr/bin/env bash
set -euo pipefail

# Installs Wirewarden and its systemd unit on Linux.
# Usage:
#   sudo ./deploy/install-linux.sh [--bin /path/to/wirewarden]
#   sudo ./deploy/install-linux.sh --uninstall

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVICE_SRC="${SCRIPT_DIR}/wirewarden.service"
SERVICE_DST="/etc/systemd/system/wirewarden.service"
BIN_DST="/usr/local/bin/wirewarden"
USER_NAME="wirewarden"
BIN_SRC=""
UNINSTALL=0

usage() {
  cat <<'EOF'
Usage: install-linux.sh [options]

Options:
  --bin <path>   Path to the compiled wirewarden binary.
  --uninstall    Stop, disable, and remove the Wirewarden service and binary.
  -h, --help     Show this help message.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin)
      if [[ $# -lt 2 ]]; then
        echo "Error: --bin requires a path argument." >&2
        exit 1
      fi
      BIN_SRC="$2"
      shift 2
      ;;
    --uninstall)
      UNINSTALL=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "Error: please run this script as root (for example with sudo)." >&2
  exit 1
fi

if ! command -v systemctl >/dev/null 2>&1; then
  echo "Error: systemctl not found. This installer targets systemd-based Linux systems." >&2
  exit 1
fi

if [[ "$UNINSTALL" -eq 1 ]]; then
  if systemctl list-unit-files wirewarden.service >/dev/null 2>&1; then
    systemctl disable --now wirewarden.service >/dev/null 2>&1 || true
  fi
  rm -f "$SERVICE_DST"
  rm -f "$BIN_DST"
  systemctl daemon-reload
  echo "Wirewarden service and binary removed."
  echo "Data directory /var/lib/wirewarden was left intact; remove it manually if desired."
  exit 0
fi

if [[ ! -f "$SERVICE_SRC" ]]; then
  echo "Error: systemd unit file not found at ${SERVICE_SRC}." >&2
  exit 1
fi

if [[ -z "$BIN_SRC" ]]; then
  for candidate in \
    "${SCRIPT_DIR}/../wirewarden" \
    "${PWD}/wirewarden" \
    "${SCRIPT_DIR}/../target/release/wirewarden"
  do
    if [[ -f "$candidate" ]]; then
      BIN_SRC="$candidate"
      break
    fi
  done
fi

if [[ -z "$BIN_SRC" || ! -f "$BIN_SRC" ]]; then
  echo "Error: wirewarden binary not found. Pass --bin /path/to/wirewarden." >&2
  exit 1
fi

if ! id -u "$USER_NAME" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin "$USER_NAME"
  echo "Created system user: ${USER_NAME}"
fi

install -m 0755 "$BIN_SRC" "$BIN_DST"
install -m 0644 "$SERVICE_SRC" "$SERVICE_DST"
systemctl daemon-reload

cat <<EOF
Installed binary:  ${BIN_DST}
Installed service: ${SERVICE_DST}

Next step:
  sudo systemctl enable --now wirewarden

Optional: check status and logs with:
  sudo systemctl status wirewarden
  sudo journalctl -u wirewarden -f

Optional: customize settings by placing a config file at:
  /var/lib/wirewarden/wirewarden.toml

Optional: enable live packet capture on an interface (e.g. eth0):
  sudo systemctl edit wirewarden
  (see the drop-in example in ${SERVICE_DST})
EOF
