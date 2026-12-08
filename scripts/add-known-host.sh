#!/bin/bash
# Add or update a trusted target host in op-broker's known_hosts file (used for timed SSH approvals).
set -euo pipefail

BROKER_DIR="${OP_BROKER_DIR:-$HOME/.local/share/op-broker}"
PORT=""
REPLACE=0

usage() {
  cat <<EOF
Usage: $(basename "$0") [options] <host-alias> <address>

Scans the target host's ED25519 SSH host key and writes it under <host-alias> in
op-broker's known_hosts file. Verify the printed fingerprint before relying on it.

Options:
  --broker-dir DIR   Broker state directory (default: \$OP_BROKER_DIR or ~/.local/share/op-broker)
  --port PORT        SSH port of the target host (default: 22)
  --replace          Replace any existing entry for <host-alias>
  -h, --help         Show this help message
EOF
}

POS=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --broker-dir) BROKER_DIR="$2"; shift 2 ;;
    --port)       PORT="$2"; shift 2 ;;
    --replace)    REPLACE=1; shift ;;
    -h|--help)    usage; exit 0 ;;
    -*)           echo "unknown option: $1" >&2; usage >&2; exit 64 ;;
    *)            POS+=("$1"); shift ;;
  esac
done

if [ "${#POS[@]}" -ne 2 ]; then
  usage >&2
  exit 64
fi

ALIAS="${POS[0]}"
ADDRESS="${POS[1]}"

if [[ ! "$ALIAS" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
  echo "error: invalid host alias '$ALIAS' (use letters, digits, '.', '_', or '-')" >&2
  exit 64
fi

HOSTS_FILE="$BROKER_DIR/known_hosts"
mkdir -p "$BROKER_DIR"
chmod 700 "$BROKER_DIR"
if [ ! -f "$HOSTS_FILE" ]; then
  (umask 077 && : > "$HOSTS_FILE")
fi

has_alias() {
  awk -v alias="$1" '
    $0 ~ /^[[:space:]]*(#|$)/ { next }
    {
      n = split($1, names, ",")
      for (i = 1; i <= n; i++) if (names[i] == alias) { found = 1; exit }
    }
    END { exit(found ? 0 : 1) }
  ' "$2"
}

if has_alias "$ALIAS" "$HOSTS_FILE"; then
  if [ "$REPLACE" -ne 1 ]; then
    echo "error: '$ALIAS' already exists in $HOSTS_FILE (pass --replace to update it)" >&2
    exit 1
  fi
fi

SCAN_ARGS=(-t ed25519)
if [ -n "$PORT" ]; then
  SCAN_ARGS+=(-p "$PORT")
fi

LINE="$(ssh-keyscan "${SCAN_ARGS[@]}" "$ADDRESS" 2>/dev/null | awk -v name="$ALIAS" 'NF >= 3 && $1 !~ /^#/ { $1 = name; print; exit }')"
if [ -z "$LINE" ]; then
  echo "error: could not fetch an ssh-ed25519 host key from $ADDRESS" >&2
  exit 1
fi

if [ "$REPLACE" -eq 1 ]; then
  TMP="$(mktemp "$BROKER_DIR/known_hosts.XXXXXX")"
  chmod 600 "$TMP"
  awk -v alias="$ALIAS" '
    {
      n = split($1, names, ",")
      matched = 0
      for (i = 1; i <= n; i++) if (names[i] == alias) matched = 1
      if (!matched) print
    }
  ' "$HOSTS_FILE" > "$TMP"
  printf '%s\n' "$LINE" >> "$TMP"
  mv "$TMP" "$HOSTS_FILE"
else
  printf '%s\n' "$LINE" >> "$HOSTS_FILE"
fi

echo "Recorded host key for '$ALIAS' in $HOSTS_FILE:"
printf '%s\n' "$LINE" | ssh-keygen -lf -
echo
echo "Verify this fingerprint matches the target host before approving timed SSH access."
