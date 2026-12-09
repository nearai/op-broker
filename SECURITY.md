# Security Model & Threat Model

`op-broker` reduces the blast radius of running autonomous tools, coding agents, or development workloads on a remote host by keeping long-lived credentials and signing keys off that machine and requiring physical human approval on macOS.

## Trust Boundaries

- **Trusted**: Your macOS machine, your 1Password vault and desktop app, `policy.json`, and `known_hosts` stored in `$OP_BROKER_DIR` (`0700`) on macOS.
- **Semi-trusted / potentially compromised**: Processes running as your user on the remote host. A buggy or prompt-injected agent on the remote host may attempt to exfiltrate secrets, access unintended vaults, escalate to another SSH user or host, flood logs, or spoof prompt text.

## Security Properties

### 1. No persistent credentials on the remote host
The remote host never receives your 1Password account key, session token, or SSH private keys. The tunnel (`tunnel.sh`) connects with `-a -x`, `ForwardAgent=no`, `ForwardX11=no`, `ControlMaster=no`, `ControlPath=none`, `ControlPersist=no`, and `PermitLocalCommand=no` so it never exposes your Mac's unfiltered 1Password SSH agent or reuses a multiplexed session—it forwards only `secrets.sock` and `agent.sock` into `~/.op-broker` (`0700`).

### 2. Per-request Touch ID approval & fail-closed policy
- Secrets and SSH signatures require explicit approval via macOS `LocalAuthentication` (`LAContext.evaluatePolicy(.deviceOwnerAuthentication)`).
- Approvals live strictly in the broker's process memory; restarting the broker wipes all approvals immediately.
- If the Mac is asleep, offline, or the tunnel is stopped, requests fail closed.
- If the remote client disconnects before or during a prompt (`hung_up()`), the broker aborts without caching an approval or releasing a secret.
- `policy.json` is strictly validated on every request. Missing, unreadable, syntactically invalid, or mistyped policy files (for example writing `"allowed_vaults": "Agents"` as a string instead of a list) fail closed to zero allowed vaults and zero SSH keys rather than falling back to permissive defaults.

### 3. Full visibility on every Touch ID prompt
- Secret requests display **every** requested `op://` reference verbatim in the Touch ID prompt—never truncated behind `"+N more"`. Batches too long to display in full are refused by the broker (and automatically split into sequential prompts by `op-remote`).
- When `approval_cache_seconds` is non-zero, secret prompts display the exact fixed approval duration.
- All remote-supplied fields (`--reason`, requester command, working directory) are normalized (Unicode NFC), stripped of all control (`C*`) and combining (`M*`) characters (removing newlines, bidi overrides, zero-width characters, and Zalgo text), and length-capped before being passed to `AgentSecrets`.
- For `op ssh-request`, quote and quote-like Unicode characters in the remote reason are replaced with `'` so the reason cannot break out of the quoted segment.
- Touch ID prompts are serialized (`_prompt_lock`) so a remote process cannot race or stack prompts.

### 4. Cryptographic host, user, and key binding for SSH approvals
- `op ssh-request` only accepts hosts listed in the Mac's own `known_hosts` file, requires explicit `user@host` targets, and names the exact `user@host` targets and SSH key title(s) in the Touch ID prompt.
- When a signature arrives over `agent.sock`, `broker.py` parses the `SSH_AGENTC_SIGN_REQUEST` payload and checks whether it is an OpenSSH 8.9+ hostbound userauth request (`publickey-hostbound-v00@openssh.com`), which cryptographically binds both the authenticating username and the server's host key into the signed data.
- A timed approval or login cache entry matches **only** the exact `(key, host_key_fingerprint, username)` tuple that was approved. Because an OpenSSH server verifies both the username and its own host key, a malicious remote process cannot reuse an approval for `deploy@web01` to log in as `root@web01`, to another host, or with another key.
- Non-hostbound requests, unknown host keys, and agent-forwarded connections where OpenSSH sends `session-bind@openssh.com` with the forwarding flag set are never covered by timed approvals or caches and always trigger a Touch ID prompt. (Note: `session-bind` detection relies on the OpenSSH client reporting forwarding; a compromised process running directly on the remote host itself can open `~/.op-broker/ssh-agent.sock` directly—see Known Limitation #2.)

### 5. Strict SSH agent proxying & key scoping
- Only keys whose 1Password item title appears in `policy.json`'s `ssh_keys` list are returned by `SSH_AGENTC_REQUEST_IDENTITIES` or permitted in `SSH_AGENTC_SIGN_REQUEST`.
- Removing a key from `policy.json` revokes access immediately, including on already-open agent connections.
- Keys marked `"git_signing_only": true` only permit `SSHSIG` payloads in the `"git"` namespace and refuse SSH logins and all other namespaces without prompting.
- Mutating or administrative agent commands (add/remove/lock identities, smartcards, arbitrary extensions) are unconditionally rejected with `SSH_AGENT_FAILURE`.

### 6. Fixed-window, dual-clock expiration
Approvals use a **fixed** expiration window (reusing an active approval does not extend its lifetime) and check both wall-clock time (`time.time()`) and monotonic time (`time.monotonic()`). Approvals expire on schedule across Mac sleep (when monotonic clocks pause) and cannot be extended by setting the wall clock backward.

### 7. Bounded, secret-free audit trail
`audit.log` (`0600`) records timestamps, host label, secret references (`op://...`), SSH key names, destinations, usernames, approval IDs, and decisions (`approved`, `denied`, `blocked-vault`, `blocked-key`, `blocked-not-git-signing`, `op-error`, `ended`). Secret values are never written to `audit.log` or daemon logs. Untrusted caller metadata (`who`, `why`, `refs`) is sanitized and length-capped before logging, and `audit.log` automatically rotates to `audit.log.1` at 10 MB (bounding total disk usage to ~20 MB).

## Known Limitations

1. **Post-approval access & unmasked `op run` output**: Approval gates *retrieval*, not subsequent use—once a secret is returned to a remote process, it is plaintext in that process's memory. Unlike the official 1Password CLI, `op-remote run` does not scrub secret values from child stdout/stderr.
2. **Same-UID sharing on the remote host**: Unix socket permissions isolate other OS users on the remote host (`0700` directory), but any process running as the *same* Unix user can open `~/.op-broker/secrets.sock` and `~/.op-broker/ssh-agent.sock`—including reusing an active timed SSH approval for its approved `user@host` targets and key(s).
3. **Unauthenticated requester metadata**: The process name, `cwd`, and `--reason` come from the remote host and must be treated as advisory context rather than verified identity.
4. **1Password app authorization**: 1Password authorizes the broker processes (`op` and `python3`) per unlock session on macOS; ensure macOS account access itself is properly secured.
5. **Pre-existing plaintext secrets**: Credentials already saved in dotfiles, environment variables, or `~/.ssh` on the remote host bypass `op-broker`.
6. **File outputs on the remote host**: `op read -o` and `op inject -o` create files with `0600` permissions and `O_NOFOLLOW` (refusing symlinks), but writing a secret to disk on the remote host leaves it readable to same-UID processes until deleted.

## Reporting a Vulnerability

If you discover a security issue in `op-broker`, please report it privately via GitHub Security Advisories on the repository (or contact the maintainer directly) rather than opening a public issue with exploit details.
