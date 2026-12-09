#!/bin/bash
# Keeps a reverse SSH tunnel to a remote host so `op-remote` and `ssh` there can reach op-broker.
# On the remote host: <remote-dir>/secrets.sock and <remote-dir>/ssh-agent.sock are symlinks to
# the sockets of the live connection (sshd does not unlink stale Unix sockets by default, so each
# connection binds fresh names and atomically repoints the symlinks).
#
# Usage: tunnel.sh <ssh-host> [remote-dir]
#   ssh-host    Host alias or user@host from ~/.ssh/config
#   remote-dir  Absolute path on the remote host (default: remote $HOME/.op-broker)
#
# Environment:
#   OP_BROKER_DIR             Local directory containing secrets.sock and agent.sock
#                             (default: directory containing tunnel.sh)
#   OP_BROKER_SSH_AUTH_SOCK   Override SSH_AUTH_SOCK used to authenticate the tunnel itself
set -u

if [ "$#" -lt 1 ] || [ "$1" = "-h" ] || [ "$1" = "--help" ]; then
  echo "usage: $(basename "$0") <ssh-host> [remote-dir]" >&2
  exit 64
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BASE="${OP_BROKER_DIR:-$SCRIPT_DIR}"
HOST="$1"
RDIR="${2:-}"

if [ -n "${OP_BROKER_SSH_AUTH_SOCK+x}" ]; then
  export SSH_AUTH_SOCK="$OP_BROKER_SSH_AUTH_SOCK"
else
  OP_AGENT="$HOME/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"
  if [ -S "$OP_AGENT" ]; then
    export SSH_AUTH_SOCK="$OP_AGENT"
  fi
fi

# Never forward the Mac's unfiltered SSH agent, X11, or reuse multiplexed ControlMaster sockets.
SSH_SAFE_OPTS=(
  -T -a -x
  -o BatchMode=yes
  -o ForwardAgent=no
  -o ForwardX11=no
  -o ControlMaster=no
  -o ControlPath=none
  -o ControlPersist=no
  -o PermitLocalCommand=no
  -o ConnectTimeout=15
)

shell_quote() {
  printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

backoff=5
while true; do
  start="$(date +%s)"

  if [ -z "$RDIR" ]; then
    resolved="$(/usr/bin/ssh "${SSH_SAFE_OPTS[@]}" "$HOST" \
      'mkdir -p "$HOME/.op-broker" && chmod 700 "$HOME/.op-broker" && printf "%s/.op-broker\n" "$HOME"' \
      2>/dev/null || true)"
    if [ -z "$resolved" ]; then
      echo "$(date '+%F %T') failed to resolve remote directory on $HOST; retrying in ${backoff}s" >&2
      sleep "$backoff"
      backoff=$(( backoff * 2 > 300 ? 300 : backoff * 2 ))
      continue
    fi
    RDIR="$resolved"
  fi

  id="$(date +%s)-$$"
  q_rdir="$(shell_quote "$RDIR")"
  /usr/bin/ssh "${SSH_SAFE_OPTS[@]}" \
    -o ExitOnForwardFailure=yes \
    -o ServerAliveInterval=15 -o ServerAliveCountMax=3 \
    -R "$RDIR/secrets-$id.sock:$BASE/secrets.sock" \
    -R "$RDIR/agent-$id.sock:$BASE/agent.sock" \
    "$HOST" "cd -- $q_rdir \
      && ln -sfn 'secrets-$id.sock' secrets.sock \
      && ln -sfn 'agent-$id.sock' ssh-agent.sock \
      && find . -maxdepth 1 -type s ! -name '*-$id.sock' -delete \
      && echo \"\$(date '+%F %T') tunnel up ($id)\" \
      && { exec sleep infinity 2>/dev/null || while :; do sleep 3600; done; }"
  rc=$?
  ran=$(( $(date +%s) - start ))
  if [ "$ran" -gt 120 ]; then
    backoff=5
  else
    backoff=$(( backoff * 2 > 300 ? 300 : backoff * 2 ))
  fi
  echo "$(date '+%F %T') tunnel to $HOST exited rc=$rc after ${ran}s; retrying in ${backoff}s" >&2
  sleep "$backoff"
done
