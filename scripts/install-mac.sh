#!/bin/bash
# Install or update op-broker on macOS.
# Builds the Touch ID helper (AgentSecrets), copies runtime files into ~/.local/share/op-broker
# (or --dir), initializes policy.json if absent, and installs LaunchAgents.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
INSTALL_DIR="$HOME/.local/share/op-broker"
SSH_HOST=""
REMOTE_DIR=""
HOST_LABEL=""
LOAD_AGENTS=1

usage() {
  cat <<EOF
Usage: $(basename "$0") [options]

Options:
  --dir DIR            Install directory (default: \$HOME/.local/share/op-broker)
  --ssh-host HOST      Configure and install the reverse SSH tunnel LaunchAgent for HOST
  --remote-dir DIR     Remote socket directory for the tunnel (optional; auto-detected if omitted)
  --host-label LABEL   Initial host_label for a new policy.json (default: HOST or "devbox")
  --no-load            Install files and plists without loading LaunchAgents via launchctl
  -h, --help           Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dir)        INSTALL_DIR="$2"; shift 2 ;;
    --ssh-host)   SSH_HOST="$2"; shift 2 ;;
    --remote-dir) REMOTE_DIR="$2"; shift 2 ;;
    --host-label) HOST_LABEL="$2"; shift 2 ;;
    --no-load)    LOAD_AGENTS=0; shift ;;
    -h|--help)    usage; exit 0 ;;
    *)            echo "unknown option: $1" >&2; usage >&2; exit 64 ;;
  esac
done

if [ "$(uname -s)" != "Darwin" ]; then
  echo "error: op-broker's Touch ID broker must be installed on macOS." >&2
  exit 1
fi

command -v swiftc >/dev/null 2>&1 || {
  echo "error: swiftc not found. Install Xcode Command Line Tools: xcode-select --install" >&2
  exit 1
}
PYTHON3="$(command -v python3 || true)"
if [ -z "$PYTHON3" ]; then
  echo "error: python3 not found." >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR/bin" "$INSTALL_DIR/logs" "$INSTALL_DIR/remote" "$INSTALL_DIR/src"
chmod 700 "$INSTALL_DIR"

echo "Building AgentSecrets..."
swiftc -O "$REPO_DIR/src/AgentSecrets.swift" -o "$INSTALL_DIR/bin/AgentSecrets"
chmod 755 "$INSTALL_DIR/bin/AgentSecrets"

cp "$REPO_DIR/broker.py" "$INSTALL_DIR/broker.py"
cp "$REPO_DIR/tunnel.sh" "$INSTALL_DIR/tunnel.sh"
cp "$REPO_DIR/src/AgentSecrets.swift" "$INSTALL_DIR/src/AgentSecrets.swift"
cp "$REPO_DIR/remote/op-remote" "$INSTALL_DIR/remote/op-remote"
cp "$REPO_DIR/remote/git-ssh-sign" "$INSTALL_DIR/remote/git-ssh-sign"
chmod 755 "$INSTALL_DIR/broker.py" "$INSTALL_DIR/tunnel.sh" \
  "$INSTALL_DIR/remote/op-remote" "$INSTALL_DIR/remote/git-ssh-sign"

if [ ! -f "$INSTALL_DIR/policy.json" ]; then
  LABEL="${HOST_LABEL:-${SSH_HOST:-devbox}}"
  python3 - "$REPO_DIR/policy.example.json" "$INSTALL_DIR/policy.json" "$LABEL" <<'PY'
import json, os, sys
src, dst, label = sys.argv[1], sys.argv[2], sys.argv[3]
with open(src) as f:
    policy = json.load(f)
policy["host_label"] = label
policy["ssh_keys"] = []
policy["key_settings"] = {}
fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(policy, f, indent=2)
    f.write("\n")
PY
  echo "Created $INSTALL_DIR/policy.json (edit it to add allowed ssh_keys and vault rules)."
else
  echo "Keeping existing $INSTALL_DIR/policy.json."
fi

if [ ! -f "$INSTALL_DIR/known_hosts" ]; then
  (umask 077 && : > "$INSTALL_DIR/known_hosts")
fi

LAUNCH_DIR="$HOME/Library/LaunchAgents"
mkdir -p "$LAUNCH_DIR"

BROKER_PLIST="$LAUNCH_DIR/local.op-broker.broker.plist"
python3 - "$REPO_DIR/launchd/local.op-broker.broker.plist.template" "$BROKER_PLIST" \
  "$PYTHON3" "$INSTALL_DIR" <<'PY'
import sys
from xml.sax.saxutils import escape
tpl, dst, py3, idir = sys.argv[1:]
text = open(tpl).read()
text = text.replace("__PYTHON3__", escape(py3)).replace("__INSTALL_DIR__", escape(idir))
with open(dst, "w") as f:
    f.write(text)
PY
echo "Wrote $BROKER_PLIST"

TUNNEL_PLIST="$LAUNCH_DIR/local.op-broker.tunnel.plist"
if [ -n "$SSH_HOST" ]; then
  python3 - "$REPO_DIR/launchd/local.op-broker.tunnel.plist.template" "$TUNNEL_PLIST" \
    "$INSTALL_DIR" "$SSH_HOST" "$REMOTE_DIR" <<'PY'
import sys
from xml.sax.saxutils import escape
tpl, dst, idir, host, rdir = sys.argv[1:]
text = open(tpl).read()
text = text.replace("__INSTALL_DIR__", escape(idir)).replace("__SSH_HOST__", escape(host))
if rdir:
    text = text.replace("__REMOTE_DIR__", escape(rdir))
else:
    text = text.replace("    <string>__REMOTE_DIR__</string>\n", "")
with open(dst, "w") as f:
    f.write(text)
PY
  echo "Wrote $TUNNEL_PLIST"
fi

if [ "$LOAD_AGENTS" -eq 1 ]; then
  UID_DOMAIN="gui/$(id -u)"
  load_plist() {
    local label="$1" plist="$2"
    launchctl bootout "$UID_DOMAIN/$label" >/dev/null 2>&1 || true
    launchctl bootstrap "$UID_DOMAIN" "$plist"
    launchctl kickstart -k "$UID_DOMAIN/$label"
    echo "Started $label"
  }
  load_plist "local.op-broker.broker" "$BROKER_PLIST"
  if [ -n "$SSH_HOST" ]; then
    load_plist "local.op-broker.tunnel" "$TUNNEL_PLIST"
  fi
fi

cat <<EOF

Done. Next steps:
  1. In 1Password on macOS, enable Settings -> Developer -> Integrate with 1Password CLI
     (and Use the SSH agent if you want SSH key brokering).
  2. Review and edit $INSTALL_DIR/policy.json (add any 1Password SSH key titles to ssh_keys).
  3. Install the remote client on your server:
       $REPO_DIR/scripts/install-remote.sh ${SSH_HOST:-<ssh-host>}
EOF
if [ -z "$SSH_HOST" ]; then
  cat <<EOF
  4. Configure the reverse SSH tunnel by re-running with --ssh-host <ssh-host>, or start
     manually: $INSTALL_DIR/tunnel.sh <ssh-host>
EOF
fi
