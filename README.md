# op-broker

**Touch ID approval on macOS for 1Password secrets and SSH keys used on a remote Linux host.**

`op-broker` lets processes and coding agents running on a remote machine (such as a Linux dev box, cloud VM, or build server) access 1Password secrets and SSH keys **without storing plaintext credentials, 1Password sessions, or private SSH keys on the remote host**.

Every secret read and SSH operation triggers a native macOS Touch ID / Apple Watch / login password prompt (`"AgentSecrets" is trying to …`) showing exactly what is requested, by whom, and why. Approvals live only in the broker's memory on your Mac—if your Mac sleeps, locks, or disconnects, remote requests fail closed.

- **Zero external dependencies**: Python 3 standard library + ~35-line Swift `LocalAuthentication` helper + bash SSH tunnel.
- **Small and auditable**: ~650 lines of broker code you can read end-to-end before trusting it.
- **No root needed on the remote host**: Reverse SSH Unix socket forwarding works with default `sshd` settings (no `StreamLocalBindUnlink` required).

## Architecture

```
┌───────────────────────────────────────────────┐        ┌───────────────────────────────────────────┐
│                    macOS                      │        │               Remote Host                 │
│                                               │        │                                           │
│  1Password Desktop App                        │        │  Remote CLI / Agents / ssh / git          │
│   ├─ CLI integration (`op read`)              │        │   ├─ `op read | run | inject`             │
│   └─ SSH Agent (`2BUA8C4S2C.../agent.sock`)   │        │   ├─ `op ssh-request | ssh-done | status` │
│        ▲                                      │        │   ├─ `ssh` (IdentityAgent)                │
│        │                                      │        │   └─ `git commit -S` (`git-ssh-sign`)     │
│  broker.py ──▶ bin/AgentSecrets (Touch ID)    │        │        │                                  │
│   ├─ secrets.sock ◀───────────────────────────┼──ssh -R┼────────┤ ~/.op-broker/secrets.sock        │
│   └─ agent.sock   ◀───────────────────────────┼──ssh -R┼────────┤ ~/.op-broker/ssh-agent.sock      │
│                                               │        │                                           │
│  policy.json · known_hosts · audit.log        │        │  (no secrets, no 1Password session,       │
│  tunnel.sh (LaunchAgent)                      │        │   no private SSH keys stored here)        │
└───────────────────────────────────────────────┘        └───────────────────────────────────────────┘
```

## Features

- **Drop-in remote `op` subset**: `op read`, `op run --env-file`, and `op inject` resolve `op://Vault/Item/field` references with one Touch ID prompt per request (batched across all references in `op run` / `op inject`).
- **Filtered SSH agent proxy**: Exposes only 1Password SSH keys explicitly listed in `policy.json`. Refuses key add/remove/lock and all non-sign operations.
- **Timed SSH login approvals (`op ssh-request`)**: Approve a multi-host maintenance task (e.g., `web01`, `db01`) for up to N minutes with a single Touch ID prompt. Uses OpenSSH 8.9+ hostbound public-key signatures (`publickey-hostbound-v00@openssh.com`) verified against a `known_hosts` file stored on the Mac—the remote host cannot spoof the destination host key.
- **Git commit signing isolation**: Lock a dedicated SSH key to `git_signing_only: true` (refuses anything except `SSHSIG` namespace `"git"`) with an optional rolling approval window (e.g., 15 minutes).
- **Hot-reloaded policy**: `policy.json` is re-read on every request; changes take effect immediately without restarting.
- **Structured audit log**: JSON-lines `audit.log` on the Mac records every approved, denied, or blocked request—never secret values.

## Prerequisites

**On macOS:**
- macOS with Touch ID, Apple Watch, or login password authentication
- [1Password desktop app](https://1password.com/) with:
  - **Settings → Developer → Integrate with 1Password CLI** enabled
  - **Settings → Developer → Use the SSH agent** enabled (if using SSH key brokering)
- [1Password CLI (`op`)](https://developer.1password.com/docs/cli/get-started/)
- Xcode Command Line Tools (`xcode-select --install`) for `swiftc`
- Python 3.9+
- Non-interactive SSH access from your Mac to the remote host (`ssh <remote-host>` works via `~/.ssh/config`)

**On the remote host:**
- Python 3.9+
- OpenSSH 8.9+ (both remote SSH client and downstream SSH servers) if you want timed SSH approvals; older SSH versions still work but always prompt per login

## Quick Start

### 1. Install on macOS

```bash
git clone https://github.com/PierreLeGuen/op-broker.git
cd op-broker
./scripts/install-mac.sh --ssh-host devbox
```

This compiles `bin/AgentSecrets`, installs the broker under `~/.local/share/op-broker`, creates `~/.local/share/op-broker/policy.json` (if missing), and installs + starts two LaunchAgents:
- `local.op-broker.broker`
- `local.op-broker.tunnel`

Edit `~/.local/share/op-broker/policy.json` to customize `host_label`, `allowed_vaults`, and `ssh_keys`.

### 2. Install on the remote host

From your Mac:

```bash
./scripts/install-remote.sh devbox
```

This creates `~/.op-broker` (`0700`) and installs `~/.local/bin/op-remote` (symlinked as `~/.local/bin/op`) and `~/.local/bin/git-ssh-sign` on `devbox`. Make sure `~/.local/bin` is on your remote `PATH`.

### 3. Verify connectivity

On the remote host:

```bash
op status
```

Expected output:

```
secrets: OK, Mac broker reachable (host label: devbox)
ssh agent: OK (/home/alice/.op-broker/ssh-agent.sock)
```

## Usage on the Remote Host

### Reading secrets

```bash
# Read a single secret
op read --reason "fetch API token" "op://Development/Staging API/token"

# Write a secret directly to a 0600 file
op read --reason "write TLS key" -o /tmp/service.key "op://Development/TLS/private key"

# Inject secrets into a command's environment (one Touch ID prompt for all op:// values)
op run --env-file .env --reason "run integration tests" -- pytest

# Render a template containing {{ op://Vault/Item/field }} placeholders
op inject --reason "render app config" -i config.tpl -o config.yml
```

You can also set `OP_REMOTE_REASON` (and optionally `OP_REMOTE_AGENT`) in the environment instead of passing `--reason` every time.

### Using SSH keys from 1Password

1. Add the 1Password SSH Key item title(s) to `ssh_keys` in `~/.local/share/op-broker/policy.json` on your Mac.
2. Export the public key to the remote host (e.g., `~/.ssh/id_ed25519_prod.pub`).
3. Point target hosts in the remote host's `~/.ssh/config` at the broker agent socket:

```sshconfig
Host web01 db01
    IdentityAgent ~/.op-broker/ssh-agent.sock
    IdentityFile ~/.ssh/id_ed25519_prod.pub
    IdentitiesOnly yes
```

Without `op ssh-request`, every `ssh` login prompts on your Mac (showing `(no reason given)`).

### Timed SSH approvals

For tasks requiring repeated SSH/SCP/rsync operations across a set of hosts, request a short-lived approval with a single Touch ID prompt:

```bash
op ssh-request --reason "Deploy release v2.4" --minutes 20 web01 db01
# Approved for 20 min: web01, db01
# Run ssh as usual. As soon as you're done: op ssh-done 3fa2c1

ssh web01           # no prompt while the approval is active
rsync ... db01:...  # no prompt while the approval is active

op ssh-done 3fa2c1  # revoke early as soon as you're finished
```

**Adding trusted hosts on your Mac:**

Timed SSH approvals only work for hosts whose host keys are recorded in `~/.local/share/op-broker/known_hosts` on your Mac. Use the helper script (using the same alias you pass to `op ssh-request`):

```bash
./scripts/add-known-host.sh web01 10.0.1.10
```

Verify the printed ED25519 fingerprint against the target host (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`). If a host is reinstalled and rotates its host key, update it with `--replace`; until then, logins to that host fall back to prompting on every connection.

**How timed approvals stay safe:**
- Host names, host keys, and max duration come from your Mac—never from the remote host. Only the quoted reason and requester description come from the remote host.
- A login skips the prompt **only** when the signature payload uses OpenSSH 8.9+'s `publickey-hostbound-v00@openssh.com` format binding the signature cryptographically to an approved host's public key.
- Logins to unlisted hosts, non-hostbound SSH clients/servers, and requests forwarded via `ssh -A` always trigger a Touch ID prompt.
- Expiry checks both wall-clock and monotonic time, so approvals expire on schedule even across Mac sleep and cannot be extended by clock changes.
- Restarting the broker or setting `ssh_approval_max_minutes` to `0` invalidates all active timed approvals immediately.

### Git commit signing

1. Create a dedicated SSH key in 1Password (e.g., `devbox-git-signing`) and register its public key on GitHub/GitLab as a signing key.
2. Add it to `policy.json` on your Mac with `git_signing_only: true`:

```json
{
  "ssh_keys": ["devbox-git-signing"],
  "key_settings": {
    "devbox-git-signing": {
      "cache_seconds": 900,
      "git_signing_only": true
    }
  }
}
```

3. Configure Git on the remote host:

```bash
git config --global gpg.format ssh
git config --global gpg.ssh.program "$HOME/.local/bin/git-ssh-sign"
git config --global user.signingkey "ssh-ed25519 AAAA..."
git config --global commit.gpgsign true
```

The broker verifies the `SSHSIG` payload has namespace `"git"` and refuses any other signing or login attempt with that key.

## Configuration (`policy.json`)

`policy.json` lives in `~/.local/share/op-broker/policy.json` (or `$OP_BROKER_DIR/policy.json`) and is re-read on every request. See [policy.example.json](policy.example.json).

| Key | Type | Default | Description |
|---|---|---|---|
| `host_label` | string | `"remote"` | Label shown in macOS Touch ID prompts for the remote host. |
| `op_path` | string | `""` | Path to the 1Password CLI (`op`). Empty string auto-detects from `PATH`, `~/.local/bin/op`, `/opt/homebrew/bin/op`, and `/usr/local/bin/op`. |
| `allowed_vaults` | string[] | `["*"]` | Vault names allowed for `op read`/`run`/`inject`. Use specific names (e.g. `["Agents", "Dev"]`) to restrict access; `"*"` allows any vault (still prompted). |
| `ssh_keys` | string[] | `[]` | Exact 1Password SSH Key item titles exposed via `agent.sock`. |
| `key_settings` | object | `{}` | Per-key overrides keyed by item title: `cache_seconds` (override default approval cache for this key) and `git_signing_only` (boolean; refuse anything except `SSHSIG` namespace `"git"`). |
| `approval_cache_seconds` | number | `0` | Default cache duration in seconds for identical secret, signing, or single-host SSH requests (`0` = prompt every time). |
| `ssh_approval_max_minutes` | number | `30` | Maximum duration allowed for `op ssh-request`. Set to `0` to disable timed SSH approvals and immediately invalidate active ones. |
| `approval_timeout_seconds` | number | `60` | Seconds before an unanswered Touch ID prompt times out and denies the request. |

## AI Coding Agent Integration

See [docs/agent-instructions.md](docs/agent-instructions.md) for a drop-in instructions block you can add to `~/.claude/CLAUDE.md`, `~/.codex/AGENTS.md`, or another remote coding agent's system prompt so it knows how to request secrets and SSH access responsibly.

## Operations (macOS)

```bash
# Restart broker (immediately revokes all in-memory approvals)
launchctl kickstart -k gui/$(id -u)/local.op-broker.broker

# Reconnect reverse SSH tunnel
launchctl kickstart -k gui/$(id -u)/local.op-broker.tunnel

# Disconnect tunnel (remote host immediately loses access)
launchctl bootout gui/$(id -u)/local.op-broker.tunnel

# Watch live audit log
tail -f ~/.local/share/op-broker/audit.log

# Inspect daemon logs
tail -f ~/.local/share/op-broker/logs/broker.log ~/.local/share/op-broker/logs/tunnel.log
```

## Development & Testing

```bash
make test   # Run unit and integration tests (no Touch ID or 1Password needed)
make build  # Compile bin/AgentSecrets on macOS
make lint   # Syntax-check Python and shell scripts
```

## Security & Limits

See [SECURITY.md](SECURITY.md) for the full threat model and security properties. Key limitations to understand:

- **Post-approval use**: Once a secret is approved and returned to a process on the remote host, it is plaintext in that process's memory—approval gates retrieval, not subsequent use.
- **Same-user socket access**: While a timed SSH approval is active, any process running as the same Unix user on the remote host can open `~/.op-broker/ssh-agent.sock` and log in to the approved hosts without another prompt.
- **Untrusted metadata**: The requester identity and `--reason` string come from the remote host and could be forged by a compromised process there. Prompt strings are stripped of control, invisible, and bidirectional override characters before display.
- **1Password unlock**: 1Password Desktop also authorizes the broker processes (`python3` for the SSH agent, `op` for secret reads) per unlock session.
- **Plaintext leftovers**: Any credentials already stored in plaintext on the remote host bypass `op-broker`.

## License

[MIT](LICENSE)
