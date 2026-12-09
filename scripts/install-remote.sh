#!/bin/bash
# Install op-remote (and git-ssh-sign) on a remote host over SSH, or locally with --local.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
LOCAL_MODE=0
SSH_HOST=""
BIN_DIR='$HOME/.local/bin'
BROKER_DIR='$HOME/.op-broker'
SYMLINK_OP=1
FORCE=0

usage() {
  cat <<EOF
Usage:
  $(basename "$0") <ssh-host> [options]
  $(basename "$0") --local [options]

Options:
  --local              Install on the current machine instead of over SSH
  --bin-dir DIR        Target directory for binaries (default: ~/.local/bin)
  --broker-dir DIR     Target socket directory (default: ~/.op-broker)
  --no-op-symlink      Install op-remote without creating an \`op\` symlink
  --force              Replace an existing non-symlink \`op\` binary in --bin-dir
  -h, --help           Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --local)          LOCAL_MODE=1; shift ;;
    --bin-dir)        BIN_DIR="$2"; shift 2 ;;
    --broker-dir)     BROKER_DIR="$2"; shift 2 ;;
    --no-op-symlink)  SYMLINK_OP=0; shift ;;
    --force)          FORCE=1; shift ;;
    -h|--help)        usage; exit 0 ;;
    -*)               echo "unknown option: $1" >&2; usage >&2; exit 64 ;;
    *)
      if [ -n "$SSH_HOST" ]; then
        echo "error: unexpected argument: $1" >&2
        usage >&2
        exit 64
      fi
      SSH_HOST="$1"
      shift
      ;;
  esac
done

if [ "$LOCAL_MODE" -eq 0 ] && [ -z "$SSH_HOST" ]; then
  usage >&2
  exit 64
fi

install_body() {
  cat <<'SCRIPT'
set -eu
expand_dir() {
  case "$1" in
    '$HOME') printf '%s\n' "$HOME" ;;
    '$HOME/'*) printf '%s/%s\n' "$HOME" "${1#\$HOME/}" ;;
    '~') printf '%s\n' "$HOME" ;;
    '~/'*) printf '%s/%s\n' "$HOME" "${1#\~/}" ;;
    *) printf '%s\n' "$1" ;;
  esac
}
BIN_DIR="$(expand_dir "$TARGET_BIN_DIR")"
BROKER_DIR="$(expand_dir "$TARGET_BROKER_DIR")"
mkdir -p "$BIN_DIR" "$BROKER_DIR"
chmod 700 "$BROKER_DIR"
tar -xf - -C "$BIN_DIR"
chmod 755 "$BIN_DIR/op-remote" "$BIN_DIR/git-ssh-sign"

if [ "$SYMLINK_OP" = "1" ]; then
  if [ -e "$BIN_DIR/op" ] && [ ! -L "$BIN_DIR/op" ] && [ "$FORCE" != "1" ]; then
    echo "warning: $BIN_DIR/op exists and is not a symlink; skipping symlink (pass --force to replace)." >&2
  else
    ln -sfn op-remote "$BIN_DIR/op"
  fi
fi

echo "Installed op-remote and git-ssh-sign in $BIN_DIR (socket dir: $BROKER_DIR)"
case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *) echo "Ensure $BIN_DIR is in your login shell PATH (e.g. export PATH=\"$BIN_DIR:\$PATH\")." ;;
esac
SCRIPT
}

TAR_ARGS=(-C "$REPO_DIR/remote" -cf - op-remote git-ssh-sign)
if [ "$(uname -s)" = "Darwin" ]; then
  TAR_ARGS=(--no-mac-metadata --no-xattrs "${TAR_ARGS[@]}")
fi

if [ "$LOCAL_MODE" -eq 1 ]; then
  COPYFILE_DISABLE=1 tar "${TAR_ARGS[@]}" \
    | env TARGET_BIN_DIR="$BIN_DIR" TARGET_BROKER_DIR="$BROKER_DIR" \
          SYMLINK_OP="$SYMLINK_OP" FORCE="$FORCE" sh -c "$(install_body)"
else
  shell_quote() {
    printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
  }
  REMOTE_CMD="TARGET_BIN_DIR=$(shell_quote "$BIN_DIR") TARGET_BROKER_DIR=$(shell_quote "$BROKER_DIR") SYMLINK_OP=$SYMLINK_OP FORCE=$FORCE sh -c $(shell_quote "$(install_body)")"
  COPYFILE_DISABLE=1 tar "${TAR_ARGS[@]}" | ssh -T -a -x -o ForwardAgent=no "$SSH_HOST" "$REMOTE_CMD"
fi
