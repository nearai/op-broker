# Security Model & Threat Model

`op-broker` is designed to reduce the blast radius of running autonomous tools, coding agents, or development workloads on a remote host by keeping long-lived credentials and signing keys off that machine and requiring physical human approval on macOS.

## Trust Boundaries

- **Trusted**: Your macOS machine, your 1Password vault and desktop app, `policy.json`, and `known_hosts` stored in `$OP_BROKER_DIR` (`0700`) on macOS.
- **Semi-trusted / potentially compromised**: Processes running as your user on the remote host. A buggy or prompt-injected agent on the remote host may attempt to exfiltrate secrets, access unintended vaults, use SSH keys against unintended hosts, or spoof prompt text.

## Security Properties

### 1. No persistent credentials on the remote host
The remote host never receives your 1Password account key, session token, or SSH private keys. It only gets two forwarded Unix domain sockets (`0700` parent directory).

### 2. Per-request Touch ID approval & fail-closed design
- Secrets and SSH signatures require explicit approval via macOS `LocalAuthentication` (`LAContext.evaluatePolicy(.deviceOwnerAuthentication)`).
- Approvals are stored strictly in the broker's process memory; restarting the broker wipes all approvals immediately.
- If the Mac is asleep, offline, or the tunnel is stopped, requests fail.
- If the remote client disconnects before or during a prompt (`hung_up()`), the broker aborts without caching an approval or releasing a secret.

### 3. Cryptographic host binding for timed SSH approvals
- `op ssh-request` only accepts hosts listed in the Mac's own `known_hosts` file. Host names and host keys shown in the prompt come exclusively from the Mac.
- When a signature arrives over `agent.sock`, `broker.py` parses the `SSH_AGENTC_SIGN_REQUEST` payload and checks whether it is an OpenSSH 8.9+ hostbound userauth request (`publickey-hostbound-v00@openssh.com`).
- Only signatures cryptographically bound to the exact host key fingerprint of an approved host can match a timed SSH approval. Because an OpenSSH server verifies that the signed host key matches its own, a malicious remote client cannot obtain a signature for an approved host and replay it against a different host.
- Non-hostbound requests, unknown host keys, and agent-forwarded requests (`session-bind@openssh.com` with forwarding flag set) are never covered by timed approvals or caches and always trigger a Touch ID prompt.

### 4. Strict SSH agent proxying & key scoping
- Only keys whose 1Password item title appears in `policy.json`'s `ssh_keys` list are returned by `SSH_AGENTC_REQUEST_IDENTITIES` or permitted in `SSH_AGENTC_SIGN_REQUEST`.
- Removing a key from `policy.json` revokes access immediately, including on already-open agent connections.
- Keys marked `"git_signing_only": true` only permit `SSHSIG` payloads in the `"git"` namespace and refuse SSH logins and all other namespaces.
- Mutating or administrative agent commands (add/remove/lock identities, smartcards, arbitrary extensions) are unconditionally rejected with `SSH_AGENT_FAILURE`.

### 5. Prompt injection / UI spoofing defenses
- All remote-supplied fields (`--reason`, requester command, working directory) are normalized (Unicode NFC), stripped of all control (`C*`) and combining (`M*`) characters (removing newlines, bidi overrides, zero-width characters, and Zalgo text), and length-capped before being passed to `AgentSecrets`.
- For `op ssh-request`, quote characters in the remote reason are replaced with `'` so the reason cannot break out of the quoted segment in the prompt.
- Touch ID prompts are serialized (`_prompt_lock`) so a remote process cannot race or stack prompts.

### 6. Dual-clock expiration
Timed approvals check both wall-clock time (`time.time()`) and monotonic time (`time.monotonic()`). This ensures approvals still expire on time if the Mac sleeps (when monotonic clocks pause) and cannot be extended if the wall clock moves backward.

### 7. Secret-free audit trail
`audit.log` (`0600`) records timestamps, host label, secret references (`op://...`), SSH key names, destinations, approval IDs, and decisions (`approved`, `denied`, `blocked-vault`, `blocked-key`, `blocked-not-git-signing`, `op-error`, `ended`). Secret values are never written to `audit.log` or daemon logs.

## Known Limitations

1. **Post-approval access**: Once a secret is delivered to a process on the remote host, that process holds the plaintext value and can store, print, or transmit it.
2. **Same-UID sharing on the remote host**: Unix socket permissions isolate other OS users on the remote host (`0700` directory), but any process running as the *same* Unix user can use `~/.op-broker/secrets.sock` and `~/.op-broker/ssh-agent.sock`—including reusing an active timed SSH approval.
3. **Unauthenticated requester metadata**: The process name, `cwd`, and `--reason` come from the remote host and must be treated as advisory context rather than verified identity.
4. **1Password app authorization**: 1Password authorizes the broker processes (`op` and `python3`) per unlock session on macOS; ensure macOS account access itself is properly secured.
5. **Pre-existing plaintext secrets**: Credentials already saved in dotfiles, environment variables, or `~/.ssh` on the remote host bypass `op-broker`.

## Reporting a Vulnerability

If you discover a security issue in `op-broker`, please report it privately via GitHub Security Advisories on the repository (or contact the maintainer directly) rather than opening a public issue with exploit details.
