# Agent Instructions Snippet

Drop the section below into your remote host's agent instruction file (for example `~/.claude/CLAUDE.md` or `~/.codex/AGENTS.md`) so coding agents use `op-broker` properly and avoid spamming Touch ID prompts.

---

```markdown
<!-- op-broker:begin -->
## Credentials and SSH via op-broker

This machine does not store 1Password sessions or private SSH keys locally. Secrets and SSH
operations are brokered through your Mac via `op` (`op-remote`) and `~/.op-broker/ssh-agent.sock`,
and require Touch ID approval on the Mac.

### Secrets
- Use `op read --reason "<short reason>" "op://Vault/Item/field"` to fetch a single secret.
- Prefer `op run --env-file .env --reason "<short reason>" -- <command>` or `op inject` so secrets
  stay out of shell history and are approved in a single prompt.
- Never write resolved secrets to committed files, logs, or command output unless explicitly asked.

### SSH to other hosts
- For a task that needs multiple SSH/SCP/rsync commands, request one timed approval upfront:
  `op ssh-request --reason "<short reason>" --minutes <N> [user@]<host1> [[user@]<host2> ...]`
  (include any jump/bastion hosts; keep `<N>` as small as practical; `op-remote` resolves the
  default username from `~/.ssh/config` if omitted).
- As soon as the task finishes, revoke the approval early:
  `op ssh-done <id>`
- Use `op status` to check whether the Mac broker and SSH agent are reachable and list active
  approvals (this does not trigger a prompt).

### Rules
- Always pass a clear, honest `--reason` (one short sentence).
- If a request is denied, times out, or fails because the Mac is unreachable, **stop and inform
  the user**—do not retry in a loop or trigger repeated Touch ID prompts.
<!-- op-broker:end -->
```
