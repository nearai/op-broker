<div align="center">

<img src="docs/assets/op-broker-mark.svg" width="84" height="84" alt="op-broker logo" />

<h1>op-broker</h1>

<p><strong>Touch ID approval on macOS for 1Password secrets and SSH keys used on a remote Linux host.</strong></p>

<p>
  <a href="https://github.com/nearai/op-broker/actions/workflows/ci.yml"><img src="https://github.com/nearai/op-broker/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/platform-macOS%20%E2%86%92%20Linux-1A8CFF.svg" alt="macOS to Linux" />
  <img src="https://img.shields.io/badge/dependencies-zero-22C55E.svg" alt="Zero Dependencies" />
</p>

<p>
  <a href="#quick-start">Quick Start</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#timed-ssh-approvals">Timed SSH</a> ·
  <a href="#git-commit-signing">Git Signing</a> ·
  <a href="#configuration-policyjson">Policy</a> ·
  <a href="#security--limitations">Security</a> ·
  <a href="#faq">FAQ</a>
</p>

<br />

<a href="docs/assets/op-broker-launch.mp4">
  <img src="docs/assets/preview-video.png" alt="Watch the 44-second op-broker walkthrough" width="860" />
</a>

<p><sub><a href="docs/assets/op-broker-launch.mp4">▶ Watch the 44-second walkthrough (1080p MP4 with audio)</a></sub></p>

</div>

---

`op-broker` lets processes and coding agents on a remote Linux machine (dev box, cloud VM, or build server) use your 1Password secrets and SSH keys **without storing plaintext credentials, 1Password sessions, or private SSH keys on the remote host**.

Every secret read and SSH signature triggers a native macOS Touch ID / Apple Watch / password prompt (`"AgentSecrets" is trying to …`) showing exactly what is requested, by whom, and why. Approvals exist only in the broker's RAM on your Mac—if your Mac sleeps, locks, or disconnects, remote requests fail closed.

- **Zero external dependencies:** ~650 lines of stdlib Python + 35 lines of Swift (`LocalAuthentication`) + bash. Auditable end-to-end in 10 minutes.
- **Drop-in `op` subset:** Supports `op read`, `op run --env-file`, and `op inject` with batched single-prompt approval.
- **Cryptographically scoped SSH & Git signing:** Enforces OpenSSH 8.9+ hostbound signatures against `known_hosts` on your Mac, blocks `ssh -A` forwarding reuse, and isolates Git signing keys via `git_signing_only`.
- **No root on the remote host:** Works with default `sshd` settings (no `StreamLocalBindUnlink` required).

## Why `op-broker`?

| Capability | `.env` / local SSH keys | Service Account / `ssh -A` | **`op-broker`** |
| --- | --- | --- | --- |
| Plaintext secrets or private keys on remote host | Yes | Service token on disk | **None** |
| Per-request human approval (Touch ID) | No | No | **Yes** |
| Works in detached `tmux` / background agents | Yes | `ssh -A` breaks on disconnect | **Yes** (persistent `ssh -R` LaunchAgent) |
| Host-locked timed SSH approvals | No | No (`ssh -A` exposes all keys) | **Yes** (OpenSSH hostbound + Mac `known_hosts`) |
| Dedicated Git-signing-only key isolation | No | No | **Yes** (`SSHSIG` namespace `"git"` only) |
| Instant kill switch | Manual rotation | Revoke token / close shell | **Sleep Mac or restart broker** |

## How It Works

```mermaid
flowchart LR
  subgraph Remote["Remote Linux Host (0 secrets stored)"]
    R_OP["op-remote (op read / run / inject)"]
    R_SSH["ssh / scp / rsync / git-ssh-sign"]
    R_SOCK1["~/.op-broker/secrets.sock"]
    R_SOCK2["~/.op-broker/ssh-agent.sock"]
    R_OP --> R_SOCK1
    R_SSH --> R_SOCK2
  end

  subgraph Mac["macOS (Trusted Host)"]
    B["broker.py (policy.json · known_hosts · audit.log)"]
    TID["AgentSecrets (Touch ID / Password)"]
    OP_CLI["1Password CLI (op read)"]
    OP_AGT["1Password SSH Agent"]
    B --> TID
    B --> OP_CLI
    B --> OP_AGT
  end

  R_SOCK1 <-->|"ssh -R reverse tunnel"| B
  R_SOCK2 <-->|"ssh -R reverse tunnel"| B
```

## Prerequisites

| macOS (Broker Host) | Remote Host (Linux / BSD) |
| --- | --- |
| macOS with Touch ID, Apple Watch, or login password | Python 3.9+ |
| [1Password Desktop](https://1password.com/) with **Settings → Developer → Integrate with 1Password CLI** (and **Use the SSH agent** for SSH) | OpenSSH 8.9+ (client & downstream servers) for timed SSH approvals; older SSH still works and prompts every login |
| [1Password CLI (`op`)](https://developer.1password.com/docs/cli/get-started/) & Python 3.9+ | No root access needed |
| Xcode Command Line Tools (`xcode-select --install`) for `swiftc` | |
| Non-interactive SSH access from Mac (`ssh <host>` via `~/.ssh/config`) | |

## Quick Start

### 1. Install on macOS

```bash
git clone https://github.com/nearai/op-broker.git
cd op-broker
./scripts/install-mac.sh --ssh-host devbox
```

This compiles `bin/AgentSecrets` locally from `src/AgentSecrets.swift`, installs runtime files into `~/.local/share/op-broker` (`0700`), creates a starter `policy.json` if absent, and installs + starts two LaunchAgents:
- `local.op-broker.broker`
- `local.op-broker.tunnel`

Edit `~/.local/share/op-broker/policy.json` to set your `allowed_vaults` (recommended: a dedicated vault such as `["Agents"]`) and any 1Password SSH key titles under `ssh_keys`.

### 2. Install on the remote host

From your Mac:

```bash
./scripts/install-remote.sh devbox
```

This creates `~/.op-broker` (`0700`) and installs `~/.local/bin/op-remote` (symlinked to `~/.local/bin/op`) and `~/.local/bin/git-ssh-sign` on `devbox`. Ensure `~/.local/bin` is on your remote `PATH`.

### 3. Verify connectivity

On the remote host:

```bash
op status
```

```text
secrets: OK, Mac broker reachable (host label: devbox)
ssh agent: OK (/home/alice/.op-broker/ssh-agent.sock)
```

## Usage

### Secrets (`op read`, `op run`, `op inject`)

```bash
# Read a single secret
op read --reason "fetch API token" "op://Agents/Staging API/token"

# Write a secret directly to a 0600 file
op read --reason "write TLS key" -o /tmp/service.key "op://Agents/TLS/private key"

# Resolve all op:// env vars in a single Touch ID prompt, then exec the command
op run --env-file .env --reason "run integration tests" -- pytest

# Render a config template containing {{ op://Vault/Item/field }} placeholders
op inject --reason "render app config" -i config.tpl -o config.yml
```

> [!TIP]
> You can also export `OP_REMOTE_REASON` (and optionally `OP_REMOTE_AGENT`) instead of passing `--reason` on every command.

### SSH Keys from 1Password

1. Add the exact 1Password SSH Key item title(s) to `ssh_keys` in `~/.local/share/op-broker/policy.json` on your Mac.
2. Place the corresponding public key on the remote host (e.g. `~/.ssh/id_ed25519_prod.pub`).
3. Point target hosts in the remote host's `~/.ssh/config` at the broker agent socket:

```sshconfig
Host web01 db01
    IdentityAgent ~/.op-broker/ssh-agent.sock
    IdentityFile ~/.ssh/id_ed25519_prod.pub
    IdentitiesOnly yes
```

Without `op ssh-request`, every `ssh` login prompts on your Mac and displays `(no reason given)`.

### Timed SSH Approvals

<div align="center">
  <img src="docs/assets/preview-ssh-git.png" alt="Hostbound timed SSH approvals and Git signing isolation" width="860" />
</div>

<br />

For multi-command SSH, SCP, or rsync tasks, request a short-lived approval with a single Touch ID prompt:

```bash
op ssh-request --reason "Deploy release v2.4" --minutes 15 web01 db01
# Approved for 15 min: web01, db01
# Run ssh as usual. As soon as you're done: op ssh-done 3fa2c1

ssh web01           # skips prompt while approval is active
rsync ... db01:...  # skips prompt while approval is active

op ssh-done 3fa2c1  # revoke immediately when finished
```

**Pinning trusted hosts on your Mac:**

Timed approvals only cover hosts whose host keys exist in `~/.local/share/op-broker/known_hosts` on your Mac:

```bash
./scripts/add-known-host.sh web01 10.0.1.10
```

Verify the printed ED25519 fingerprint against the target host (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`). If a host is reinstalled and rotates its host key, update it with `--replace`; until then, logins to that host fall back to prompting every time.

**Why timed approvals stay safe:**
- Host names, host keys, and max duration come strictly from your Mac—only the quoted reason and requester label come from the remote host.
- A login skips the prompt **only** when the signature payload uses OpenSSH 8.9+ `publickey-hostbound-v00@openssh.com` binding the signature cryptographically to an approved host's public key.
- Unlisted hosts, non-hostbound clients/servers, and agent-forwarded (`ssh -A`) connections always prompt.
- Expiry checks both wall-clock and monotonic time (expires on time across Mac sleep; cannot be extended by rolling back the clock).
- Restarting the broker or setting `ssh_approval_max_minutes` to `0` ends all active approvals immediately.

### Git Commit Signing

1. Create a dedicated SSH key in 1Password (e.g. `devbox-git-signing`) and register its public key as a signing key on GitHub/GitLab.
2. Scope it in `policy.json` on your Mac with `git_signing_only: true`:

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

The broker verifies the `SSHSIG` payload has namespace `"git"` and silently refuses any SSH login or non-git signing attempt with that key.

## Configuration (`policy.json`)

`policy.json` lives at `~/.local/share/op-broker/policy.json` (or `$OP_BROKER_DIR/policy.json`) and is **hot-reloaded on every request**—no restart required.

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `host_label` | `string` | `"remote"` | Remote host label displayed in macOS Touch ID prompts. |
| `op_path` | `string` | `""` | Path to 1Password CLI (`op`). Empty auto-detects `PATH`, `~/.local/bin/op`, `/opt/homebrew/bin/op`, and `/usr/local/bin/op`. |
| `allowed_vaults` | `string[]` | `["*"]` | Vault allowlist for `op read`/`run`/`inject`. Prefer explicit vaults like `["Agents"]`; `"*"` allows any vault (still Touch ID gated). |
| `ssh_keys` | `string[]` | `[]` | Exact 1Password SSH Key item titles exposed through `agent.sock`. |
| `key_settings` | `object` | `{}` | Per-key overrides: `cache_seconds` (approval cache window) and `git_signing_only` (boolean; restrict to `SSHSIG` namespace `"git"`). |
| `approval_cache_seconds` | `number` | `0` | Default cache window in seconds for identical secret, signing, or single-host SSH requests (`0` = prompt every time). |
| `ssh_approval_max_minutes` | `number` | `30` | Max duration for `op ssh-request`. Setting to `0` disables timed SSH approvals and immediately invalidates running ones. |
| `approval_timeout_seconds` | `number` | `60` | Seconds before an unanswered Touch ID prompt times out and denies access. |

<details>
<summary>View full example <code>policy.json</code></summary>

```json
{
  "host_label": "devbox",
  "op_path": "",
  "allowed_vaults": ["Agents"],
  "ssh_keys": [
    "devbox-ssh",
    "devbox-git-signing"
  ],
  "key_settings": {
    "devbox-git-signing": {
      "cache_seconds": 900,
      "git_signing_only": true
    }
  },
  "approval_cache_seconds": 0,
  "ssh_approval_max_minutes": 30,
  "approval_timeout_seconds": 60
}
```

</details>

## AI Coding Agents

Drop the snippet from [docs/agent-instructions.md](docs/agent-instructions.md) into `~/.claude/CLAUDE.md`, `~/.codex/AGENTS.md`, or your agent's system prompt so remote agents pass clear `--reason` text, revoke timed SSH approvals with `op ssh-done`, and stop immediately rather than looping if a prompt is denied.

## Operations (macOS)

```bash
# Restart broker (immediately revokes all in-memory approvals)
launchctl kickstart -k gui/$(id -u)/local.op-broker.broker

# Reconnect reverse SSH tunnel
launchctl kickstart -k gui/$(id -u)/local.op-broker.tunnel

# Kill tunnel (remote host loses access immediately)
launchctl bootout gui/$(id -u)/local.op-broker.tunnel

# Watch structured JSON-lines audit trail (never logs secret values)
tail -f ~/.local/share/op-broker/audit.log

# Inspect daemon logs
tail -f ~/.local/share/op-broker/logs/broker.log ~/.local/share/op-broker/logs/tunnel.log
```

## FAQ

- **Does 1Password also show its own Touch ID prompt?**
  Occasionally, when 1Password locks or needs to re-authorize the local `op` / `python3` process per unlock session. Once unlocked, `op-broker` handles per-request prompts with the exact remote host, `op://` reference, destination server, and `--reason` context that 1Password cannot see on its own.
- **What happens when my Mac sleeps or goes offline?**
  Requests fail closed (`can't reach the Mac broker`). `op-broker` is built for supervised remote development and coding agents—not unattended overnight jobs.
- **Can I connect multiple remote hosts?**
  Each broker instance tracks one `host_label` and tunnel by default. To connect multiple remote hosts with separate policies, run a second instance with its own `OP_BROKER_DIR` and LaunchAgent label.
- **Why not install a prebuilt `AgentSecrets` binary?**
  [src/AgentSecrets.swift](src/AgentSecrets.swift) is 35 lines of standard Swift. Compiling locally with `swiftc` takes ~1 second, avoids Gatekeeper quarantine issues, and lets you inspect every line before trusting it.

## Security & Limitations

Read [SECURITY.md](SECURITY.md) for the complete threat model and wire-protocol guarantees. Key boundaries to keep in mind:

- **Post-approval exposure:** Approval gates *retrieval*, not subsequent use—once a secret is returned to a remote process, it lives in that process's memory.
- **Same-UID sharing on the remote host:** While a timed SSH approval is running, any process under the same Unix user on the remote host can use `~/.op-broker/ssh-agent.sock` to connect to those approved hosts without another prompt.
- **Untrusted remote metadata:** Requester process info and `--reason` strings come from the remote host and are treated as advisory context (stripped of control, invisible, bidi, and combining characters before display).
- **Pre-existing plaintext:** Credentials already saved in dotfiles, shell profiles, or `~/.ssh` on the remote host bypass `op-broker`.

## Development

```bash
make test   # Run 20 zero-dependency unit and integration tests (no Touch ID or 1Password needed)
make lint   # Syntax-check Python and shell scripts
make build  # Compile bin/AgentSecrets on macOS
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for design principles and PR guidelines.

## License

[MIT](LICENSE)
