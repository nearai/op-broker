#!/usr/bin/env python3
"""
op-broker: let processes and agents on a remote host use 1Password credentials,
approved with Touch ID on macOS.

Two Unix domain sockets, forwarded to the remote host by tunnel.sh:
  secrets.sock  JSON-lines protocol used by `op-remote` on the remote host.
                Secrets are read locally with `op read` (1Password CLI + desktop app).
                Also handles timed SSH approvals (`op ssh-request`): one prompt shows
                the reason, user@host targets, SSH key(s), and duration, then matching
                hostbound logins proceed without prompting until the approval expires
                or is ended.
  agent.sock    ssh-agent protocol proxy in front of the 1Password SSH agent.
                Only keys listed in policy.json are exposed. Every signature requires
                a Touch ID prompt unless covered by an active approval.

State files (in OP_BROKER_DIR, defaulting to the directory containing this file):
  policy.json   Runtime policy (re-read on every request; fails closed if invalid).
  known_hosts   Trusted host keys: the only hosts timed SSH approvals may cover.
  audit.log     Bounded JSON-lines audit trail (never contains secret values).
"""
import base64
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
import unicodedata

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
HOME = os.path.expanduser("~")
BASE = os.path.expanduser(os.environ.get("OP_BROKER_DIR") or SCRIPT_DIR)
POLICY_FILE = os.path.join(BASE, "policy.json")
AUDIT_FILE = os.path.join(BASE, "audit.log")
HOSTS_FILE = os.path.join(BASE, "known_hosts")
SECRETS_SOCK = os.path.join(BASE, "secrets.sock")
AGENT_SOCK = os.path.join(BASE, "agent.sock")
APPROVER = os.path.expanduser(
    os.environ.get("OP_BROKER_APPROVER") or os.path.join(SCRIPT_DIR, "bin", "AgentSecrets")
)
UPSTREAM_AGENT = os.path.expanduser(
    os.environ.get("OP_BROKER_UPSTREAM_AGENT")
    or os.path.join(HOME, "Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock")
)
USER_SSH_CONFIG = os.path.expanduser(
    os.environ.get("OP_BROKER_SSH_CONFIG") or os.path.join(HOME, ".ssh/config")
)
USER_SSH_KNOWN_HOSTS = os.path.expanduser(
    os.environ.get("OP_BROKER_SSH_KNOWN_HOSTS") or os.path.join(HOME, ".ssh/known_hosts")
)

# Safe fail-closed defaults: allow NO vaults and NO SSH keys until explicitly configured.
DEFAULT_POLICY = {
    # Label shown in Touch ID prompts for the remote host.
    "host_label": "remote",
    # Path to the 1Password CLI (`op`). Leave empty to auto-detect.
    "op_path": "",
    # Vault names secrets may come from; empty = allow none; "*" = any vault (still prompted).
    "allowed_vaults": [],
    # 1Password SSH Key item titles the remote host may see and use.
    "ssh_keys": [],
    # Optional per-key settings, e.g. {"my-git-key": {"cache_seconds": 900, "git_signing_only": true}}.
    "key_settings": {},
    # 0 = prompt for every request. N = approving covers the same secret, signing key, or user@host
    # for N seconds (fixed window).
    "approval_cache_seconds": 0,
    # Longest SSH approval `op ssh-request` can ask for. 0 = off, which also stops running ones.
    "ssh_approval_max_minutes": 30,
    # Seconds before a Touch ID prompt times out.
    "approval_timeout_seconds": 60,
}

MAX_REFS = 20
MAX_REF_LEN = 200
MAX_SECRETS_TEXT = 320  # combined ref list length: every secret must appear in full in the prompt
MAX_WHY = 100           # reason for a timed SSH approval, in characters
MAX_HOSTS_TEXT = 160    # user@host list length: every target must appear in full in the prompt
MAX_KEYS_TEXT = 120     # SSH key list length: every key must appear in full in the prompt
MAX_PROMPT_LEN = 520    # generous cap above secret/host + requester budgets so refs never truncate
MAX_AUDIT_BYTES = int(os.environ.get("OP_BROKER_MAX_AUDIT_BYTES") or (10 * 1024 * 1024))
REF_RE = re.compile(r"^op://[^/\x00-\x1f]+/[^/\x00-\x1f]+/[^\x00-\x1f]+$")
USER_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
QUOTE_RE = re.compile(r'["\u2018-\u201f\u00ab\u00bb\u2039\u203a\u300c-\u300f\uff02]')


def log(msg):
    sys.stderr.write(time.strftime("%Y-%m-%d %H:%M:%S ") + msg + "\n")
    sys.stderr.flush()


def clean(text, limit):
    """One plain line: no control, invisible, text-direction, or combining characters."""
    text = unicodedata.normalize("NFC", str(text))
    text = "".join(" " if unicodedata.category(c)[0] in "CM" else c for c in text)
    return " ".join(text.split())[:limit]


def resolve_op_path(policy):
    configured = (policy.get("op_path") or "").strip()
    if configured:
        return os.path.expanduser(configured)
    found = shutil.which("op")
    if found:
        return found
    for candidate in (
        os.path.join(HOME, ".local/bin/op"),
        "/opt/homebrew/bin/op",
        "/usr/local/bin/op",
    ):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return "op"


def _is_str_list(value):
    return isinstance(value, list) and all(isinstance(item, str) and bool(item) for item in value)


def _fail_closed_policy(error):
    p = dict(DEFAULT_POLICY)
    p["allowed_vaults"] = []
    p["ssh_keys"] = []
    p["key_settings"] = {}
    p["approval_cache_seconds"] = 0
    p["ssh_approval_max_minutes"] = 0
    p["_error"] = error
    return p


def load_policy():
    """Load and validate policy.json. Any parse or type error fails closed."""
    try:
        with open(POLICY_FILE) as f:
            data = json.load(f)
    except FileNotFoundError:
        return _fail_closed_policy("policy.json not found")
    except Exception as e:
        log(f"policy.json unreadable, failing closed: {e}")
        return _fail_closed_policy(f"policy.json unreadable: {e}")

    if not isinstance(data, dict):
        log("policy.json must be a JSON object, failing closed")
        return _fail_closed_policy("policy.json must be a JSON object")

    policy = dict(DEFAULT_POLICY)
    errors = []

    raw_host = data.get("host_label", DEFAULT_POLICY["host_label"])
    if isinstance(raw_host, str) and clean(raw_host, 40):
        policy["host_label"] = clean(raw_host, 40)
    else:
        errors.append("host_label must be a non-empty string")

    raw_op = data.get("op_path", "")
    if isinstance(raw_op, str):
        policy["op_path"] = raw_op
    else:
        errors.append("op_path must be a string")

    if "allowed_vaults" in data:
        if _is_str_list(data["allowed_vaults"]):
            policy["allowed_vaults"] = data["allowed_vaults"]
        else:
            errors.append("allowed_vaults must be a list of strings")
            policy["allowed_vaults"] = []

    if "ssh_keys" in data:
        if _is_str_list(data["ssh_keys"]):
            policy["ssh_keys"] = data["ssh_keys"]
        else:
            errors.append("ssh_keys must be a list of strings")
            policy["ssh_keys"] = []

    if "key_settings" in data:
        ks = data["key_settings"]
        if isinstance(ks, dict) and all(isinstance(k, str) and isinstance(v, dict) for k, v in ks.items()):
            policy["key_settings"] = ks
        else:
            errors.append("key_settings must be an object mapping key names to objects")
            policy["key_settings"] = {}

    if "approval_cache_seconds" in data:
        v = data["approval_cache_seconds"]
        if isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0:
            policy["approval_cache_seconds"] = v
        else:
            errors.append("approval_cache_seconds must be a non-negative number")
            policy["approval_cache_seconds"] = 0

    if "ssh_approval_max_minutes" in data:
        v = data["ssh_approval_max_minutes"]
        if type(v) is int and v >= 0:
            policy["ssh_approval_max_minutes"] = v
        else:
            errors.append("ssh_approval_max_minutes must be a non-negative integer")
            policy["ssh_approval_max_minutes"] = 0

    if "approval_timeout_seconds" in data:
        v = data["approval_timeout_seconds"]
        if type(v) is int and 5 <= v <= 600:
            policy["approval_timeout_seconds"] = v
        else:
            errors.append("approval_timeout_seconds must be an integer between 5 and 600")

    if errors:
        msg = "; ".join(errors)
        log(f"policy.json validation warning ({msg})")
        policy["_error"] = msg
    return policy


_audit_lock = threading.Lock()


def sanitize_who(who):
    """Extract only bounded, plain-text caller metadata so audit.log cannot be flooded."""
    if not isinstance(who, dict):
        return None
    out = {}
    if who.get("agent"):
        out["agent"] = clean(who["agent"], 60)
    if who.get("cmd"):
        out["cmd"] = clean(who["cmd"], 120)
    if who.get("cwd"):
        out["cwd"] = clean(who["cwd"], 120)
    if type(who.get("pid")) is int:
        out["pid"] = who["pid"]
    return out or None


def audit(**fields):
    entry = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    for k, v in fields.items():
        if k == "who":
            v = sanitize_who(v)
        elif k == "why" and v is not None:
            v = clean(v, 120)
        elif k == "detail" and v is not None:
            v = clean(v, 200)
        elif k == "refs" and isinstance(v, list):
            v = [clean(r, MAX_REF_LEN) for r in v[:MAX_REFS]]
        entry[k] = v
    line = (json.dumps(entry, ensure_ascii=False) + "\n").encode()
    with _audit_lock:
        try:
            if MAX_AUDIT_BYTES > 0 and os.path.exists(AUDIT_FILE):
                if os.path.getsize(AUDIT_FILE) + len(line) > MAX_AUDIT_BYTES:
                    os.replace(AUDIT_FILE, AUDIT_FILE + ".1")
        except OSError:
            pass
        fd = os.open(AUDIT_FILE, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, line)
        finally:
            os.close(fd)


# ---------------------------------------------------------------- approval

_prompt_lock = threading.Lock()
_approvals = {}     # id -> Approval that may still be running
_approvals_lock = threading.Lock()


class Approval:
    """A Touch ID approval kept for a fixed window. In memory only: restarting ends them all."""

    def __init__(self, scopes, seconds, about):
        self.id = os.urandom(3).hex()
        self.scopes = frozenset(scopes)
        self.about = about      # targets, keys, and reason for `op ssh-request`, otherwise None
        self.start = time.time()
        self.end = self.start + seconds
        self.monotonic_end = time.monotonic() + seconds

    def seconds_left(self):
        # Both clocks must agree: the monotonic clock pauses while macOS sleeps, and the wall
        # clock can be adjusted backwards.
        now = time.time()
        if now < self.start:
            return 0
        return max(0, min(self.end - now, self.monotonic_end - time.monotonic()))


def keep(scopes, seconds, about=None):
    approval = Approval(scopes, seconds, about)
    with _approvals_lock:
        _approvals[approval.id] = approval
    return approval


def running_approvals():
    with _approvals_lock:
        for approval in list(_approvals.values()):
            if not approval.seconds_left():
                del _approvals[approval.id]
        return list(_approvals.values())


def ssh_approval_limit(policy):
    return int(policy.get("ssh_approval_max_minutes") or 0)


def keep_seconds(policy, settings=None):
    """How long an ordinary approval is kept: the key's cache_seconds, else the default."""
    seconds = (settings or {}).get("cache_seconds")
    if seconds is not None:
        if isinstance(seconds, (int, float)) and not isinstance(seconds, bool) and seconds >= 0:
            return float(seconds)
        return 0.0
    return float(policy.get("approval_cache_seconds") or 0)


def covering(scope, policy, seconds):
    """A running approval that covers `scope`, if policy.json still allows that kind."""
    if scope is None:
        return None
    for approval in running_approvals():
        allowed = ssh_approval_limit(policy) if approval.about else seconds
        if allowed and scope in approval.scopes:
            return approval
    return None


def hung_up(conn):
    """True once the requester has closed its connection, e.g. it gave up waiting."""
    try:
        return conn.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT) == b""
    except BlockingIOError:
        return False
    except OSError:
        return True


def ask(text, policy, conn):
    """Show one Touch ID prompt (caller holds _prompt_lock). Returns (approved, detail).

    If the requester is gone, nothing is shown and an approval has no effect.
    """
    if hung_up(conn):
        return False, "requester gone"
    timeout = int(policy.get("approval_timeout_seconds") or 60)
    try:
        r = subprocess.run([APPROVER, text, str(timeout)],
                           capture_output=True, text=True, timeout=timeout + 10)
    except FileNotFoundError:
        return False, f"approver binary not found at {APPROVER}"
    except subprocess.TimeoutExpired:
        return False, "timeout"
    if r.returncode != 0:
        return False, r.stderr.strip() or f"exit {r.returncode}"
    if hung_up(conn):
        return False, "requester gone"
    return True, "approved"


def approve(scope, text, policy, seconds, conn):
    """Prompt, one at a time, unless a running approval covers `scope`. Returns (approved, detail).

    `scope` is exactly what gets approved. With `seconds`, approving covers that scope for that
    fixed window. A scope of None always prompts and is never kept.
    """
    kept = covering(scope, policy, seconds)
    if not kept:
        with _prompt_lock:
            kept = covering(scope, policy, seconds)
            if not kept:
                ok, detail = ask(clean(text, MAX_PROMPT_LEN), policy, conn)
                if ok and scope and seconds:
                    keep([scope], seconds)
                return ok, detail
    return True, f"covered by approval {kept.id}"


def describe(who, why=None):
    who = who if isinstance(who, dict) else {}
    parts = []
    if who.get("agent"):
        parts.append(clean(who["agent"], 40))
    elif who.get("cmd"):
        parts.append(clean(who["cmd"], 60))
    if who.get("cwd"):
        parts.append("in " + clean(who["cwd"], 60))
    text = " ".join(parts) or "unknown process"
    if why:
        text += "; reason: " + clean(why, 80)
    return text


def format_list(items):
    return " and ".join(filter(None, [", ".join(items[:-1]), items[-1]]))


# ---------------------------------------------------------------- secrets

class SecretsHandler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(30)
            raw = self.rfile.readline(65536)
            self.request.settimeout(None)
            if len(raw) >= 65536 and not raw.endswith(b"\n"):
                resp = {"ok": False, "error": "request too large"}
            else:
                req = json.loads(raw or b"{}")
                resp = self.process(req if isinstance(req, dict) else {})
        except Exception as e:
            resp = {"ok": False, "error": f"bad request: {e}"}
        try:
            self.wfile.write((json.dumps(resp) + "\n").encode())
        except OSError:
            pass

    def process(self, req):
        policy = load_policy()
        host = policy["host_label"]
        action = req.get("action")
        if action == "ping":
            running = running_approvals() if ssh_approval_limit(policy) else []
            resp = {
                "ok": True,
                "host_label": host,
                "approvals": [
                    dict(a.about, id=a.id, seconds_left=int(a.seconds_left()))
                    for a in running if a.about
                ],
            }
            if policy.get("_error"):
                resp["policy_error"] = policy["_error"]
            return resp
        if action == "ssh-request":
            return self.ssh_request(req, policy)
        if action == "ssh-done":
            return self.ssh_done(req, policy)
        if action != "read":
            return {"ok": False, "error": f"unsupported action: {action!r}"}

        if policy.get("_error") and not policy["allowed_vaults"]:
            return {"ok": False, "error": f"broker policy error (failing closed): {policy['_error']}"}

        refs = req.get("refs")
        if not isinstance(refs, list) or not refs or len(refs) > MAX_REFS:
            return {"ok": False, "error": f"refs must be a list of 1-{MAX_REFS} op:// references"}
        refs = list(dict.fromkeys(refs))
        allowed = policy["allowed_vaults"]
        for ref in refs:
            if not isinstance(ref, str) or len(ref) > MAX_REF_LEN or not REF_RE.match(ref):
                return {"ok": False, "error": f"not a valid op:// reference: {clean(ref, 120)!r}"}
            vault = ref[len("op://"):].split("/", 1)[0]
            if "*" not in allowed and vault not in allowed:
                audit(kind="secret", host=host, refs=refs, decision="blocked-vault",
                      who=req.get("who"))
                return {"ok": False, "error": f"vault {vault!r} is not allowed by the broker policy"}

        # Every requested secret reference MUST be displayed verbatim in the prompt (never "+N more").
        shown = ", ".join(refs)
        if len(shown) > MAX_SECRETS_TEXT:
            return {
                "ok": False,
                "error": (
                    f"too many secrets to display in one prompt ({len(shown)} chars > {MAX_SECRETS_TEXT}); "
                    "split into smaller requests"
                ),
            }

        seconds = keep_seconds(policy)
        span = f" for {seconds / 60:g} min" if seconds else ""
        requester = describe(req.get("who"), req.get("why"))
        if len(refs) == 1:
            reason = f"give {host} the secret {refs[0]}{span} ({requester})"
        else:
            reason = f"give {host} {len(refs)} secrets{span}: {shown} ({requester})"
        ok, detail = approve(("secret", *sorted(refs)), reason, policy, seconds, self.connection)
        audit(kind="secret", host=host, refs=refs, decision="approved" if ok else "denied",
              detail=detail, who=req.get("who"), why=req.get("why"))
        if not ok:
            return {"ok": False, "error": f"not approved on the Mac ({detail})"}

        op_path = resolve_op_path(policy)
        values = {}
        for ref in refs:
            try:
                r = subprocess.run([op_path, "read", "--no-newline", ref],
                                   capture_output=True, text=True, timeout=120)
            except FileNotFoundError:
                err = f"1Password CLI not found at {op_path!r}"
                audit(kind="secret", host=host, refs=[ref], decision="op-error", detail=err)
                return {"ok": False, "error": err}
            except subprocess.TimeoutExpired:
                return {"ok": False, "error": f"op read timed out for {ref}"}
            if r.returncode != 0:
                lines = r.stderr.strip().splitlines()
                err = lines[-1] if lines else f"op exit {r.returncode}"
                audit(kind="secret", host=host, refs=[ref], decision="op-error", detail=err)
                return {"ok": False, "error": f"op read failed for {ref}: {err}"}
            values[ref] = r.stdout
        return {"ok": True, "values": values}

    def ssh_request(self, req, policy):
        """One prompt with user@host targets, SSH key(s), duration, and reason."""
        def refuse(error):
            return {"ok": False, "error": error}

        host = policy["host_label"]
        if policy.get("_error") and not policy["ssh_keys"]:
            return refuse(f"broker policy error (failing closed): {policy['_error']}")
        longest = ssh_approval_limit(policy)
        if not longest:
            return refuse("timed SSH approvals are turned off in the broker policy")
        minutes = req.get("minutes")
        if type(minutes) is not int or not 1 <= minutes <= longest:
            return refuse(f"minutes must be a whole number from 1 to {longest}")
        # The prompt quotes the reason, so strip all quote-like characters.
        why = clean(QUOTE_RE.sub("'", str(req.get("why") or "")), 1000)
        if not why or len(why) > MAX_WHY:
            return refuse(f"give the reason in one short sentence, at most {MAX_WHY} characters")

        wanted = req.get("hosts")
        if not isinstance(wanted, list) or not wanted or not all(isinstance(h, str) and len(h) <= 160 for h in wanted):
            return refuse("list the user@host targets you need")

        default_user = req.get("user")
        if default_user is not None and (not isinstance(default_user, str) or not USER_RE.match(default_user)):
            return refuse("invalid SSH username")

        parsed = []
        for entry in wanted:
            if "@" in entry:
                u, h = entry.rsplit("@", 1)
            elif default_user:
                u, h = default_user, entry
            else:
                return refuse("specify user@host (e.g. alice@web01) or pass --user")
            if not USER_RE.match(u) or not h:
                return refuse(f"invalid target {clean(entry, 80)!r}; expected user@host")
            parsed.append((u, h))

        # Host names and host keys come from the Mac's known_hosts file, never from the requester.
        listed = list(known_hosts_entries(HOSTS_FILE))
        unknown = [h for _, h in parsed if not any(h in names for names, _ in listed)]
        if unknown:
            avail = ", ".join(dict.fromkeys(names[0] for names, _ in listed))
            suffix = f" (listed: {avail})" if avail else " (broker known_hosts is empty)"
            return refuse(f"not in the Mac's host list: {clean(', '.join(unknown), 200)}{suffix}")

        target_map = {}  # (fp, user) -> canonical host name
        for u, h in parsed:
            for names, fp in listed:
                if h in names:
                    target_map.setdefault((fp, u), names[0])

        targets = [(fp, canonical, u) for (fp, u), canonical in target_map.items()]
        display_targets = [f"{u}@{canonical}" for _, canonical, u in targets]
        shown = format_list(display_targets)
        if len(shown) > MAX_HOSTS_TEXT:
            return refuse("too many hosts to show in one prompt: ask for fewer at a time")

        login_keys = [
            k for k in policy["ssh_keys"]
            if not key_settings(policy, k).get("git_signing_only")
        ]
        if not login_keys:
            return refuse("no login SSH keys are configured in policy.json")

        req_keys = req.get("keys")
        if req_keys is not None:
            if not _is_str_list(req_keys):
                return refuse("keys must be a list of SSH key names")
            bad_keys = [k for k in req_keys if k not in login_keys]
            if bad_keys:
                return refuse(
                    f"SSH key not allowed for login: {clean(', '.join(bad_keys), 120)} "
                    f"(allowed: {', '.join(login_keys)})"
                )
            selected_keys = list(dict.fromkeys(req_keys))
        else:
            selected_keys = login_keys

        if len(selected_keys) == 1:
            key_desc = f'SSH key "{clean(selected_keys[0], 60)}"'
        else:
            keys_shown = format_list([f'"{clean(k, 60)}"' for k in selected_keys])
            if len(keys_shown) > MAX_KEYS_TEXT:
                return refuse("too many SSH keys to show in one prompt: specify --key")
            key_desc = f"SSH keys {keys_shown}"

        text = (
            f"let {host} log into {shown} with {key_desc} for {minutes} min without asking again. "
            f"Reason: \u201c{why}\u201d ({describe(req.get('who'))})"
        )
        scopes = [("login", key, fp, user) for key in selected_keys for fp, _, user in targets]
        with _prompt_lock:
            ok, detail = ask(clean(text, MAX_PROMPT_LEN), policy, self.connection)
            approval = (
                keep(scopes, minutes * 60, {"hosts": display_targets, "keys": selected_keys, "why": why})
                if ok else None
            )
        audit(kind="ssh-approval", host=host, hosts=display_targets, keys=selected_keys,
              minutes=minutes, decision="approved" if ok else "denied", detail=detail,
              approval=approval.id if approval else None, who=req.get("who"), why=why)
        if not approval:
            return refuse(f"not approved on the Mac ({detail})")
        return {
            "ok": True,
            "id": approval.id,
            "hosts": display_targets,
            "keys": selected_keys,
            "minutes": minutes,
        }

    def ssh_done(self, req, policy):
        """End a timed approval early. This only removes access, so it needs no prompt."""
        with _approvals_lock:
            approval = _approvals.pop(str(req.get("id")), None)
        if not approval or not approval.seconds_left():
            return {"ok": False, "error": "no running approval with that ID (it may have ended)"}
        audit(kind="ssh-approval", host=policy["host_label"], approval=approval.id,
              decision="ended")
        return {"ok": True}


# ---------------------------------------------------------------- ssh agent proxy

SSH_AGENT_FAILURE = 5
SSH_AGENTC_REQUEST_IDENTITIES = 11
SSH_AGENT_IDENTITIES_ANSWER = 12
SSH_AGENTC_SIGN_REQUEST = 13
SSH_AGENTC_EXTENSION = 27
SSH2_MSG_USERAUTH_REQUEST = 50
FAILURE = bytes([SSH_AGENT_FAILURE])


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def recv_msg(sock):
    header = recv_exact(sock, 4)
    if header is None:
        return None
    (n,) = struct.unpack(">I", header)
    if n == 0 or n > 256 * 1024:
        raise ValueError(f"bad agent message length {n}")
    return recv_exact(sock, n)


def send_msg(sock, body):
    sock.sendall(struct.pack(">I", len(body)) + body)


def get_string(buf, off):
    if off + 4 > len(buf):
        raise ValueError("truncated string length")
    (n,) = struct.unpack(">I", buf[off:off + 4])
    value = buf[off + 4:off + 4 + n]
    if len(value) != n:
        raise ValueError("truncated string")
    return value, off + 4 + n


def put_string(b):
    return struct.pack(">I", len(b)) + b


def fingerprint(blob):
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def sshsig_namespace(sign_request):
    """Namespace of an `ssh-keygen -Y sign` request (e.g. "git"), or None for a login signature."""
    try:
        _, off = get_string(sign_request, 1)
        data, _ = get_string(sign_request, off)
        if data[:6] != b"SSHSIG":
            return None
        namespace, _ = get_string(data, 6)
        return namespace.decode(errors="replace")
    except Exception:
        return None


def login_target(sign_request):
    """(host-key fingerprint, user) that a login signature is locked to, or None if it isn't.

    Since OpenSSH 8.9 the data being signed includes both the authenticating username and the
    server's host key, and the server refuses the login if either does not match. So this holds
    even if the requester lies. Any other signature could be replayed elsewhere.
    """
    try:
        key, off = get_string(sign_request, 1)
        data, _ = get_string(sign_request, off)
        session_id, off = get_string(data, 0)
        message, off = data[off], off + 1
        user, off = get_string(data, off)
        service, off = get_string(data, off)
        method, off = get_string(data, off)
        signed, off = data[off], off + 1
        _, off = get_string(data, off)      # signature algorithm
        signed_key, off = get_string(data, off)
        hostkey, off = get_string(data, off)
    except (ValueError, IndexError, struct.error):
        return None
    if not (session_id and user and message == SSH2_MSG_USERAUTH_REQUEST
            and service == b"ssh-connection"
            and method == b"publickey-hostbound-v00@openssh.com" and signed == 1
            and signed_key == key and hostkey and off == len(data)):
        return None
    return fingerprint(hostkey), user.decode(errors="replace")


def key_settings(policy, name):
    return (policy.get("key_settings") or {}).get(name) or {}


def known_hosts_entries(path):
    """Yield (host names, host-key fingerprint) for each plain entry in a known_hosts file."""
    try:
        with open(path) as f:
            lines = f.readlines()
    except OSError:
        return
    for line in lines:
        parts = line.split()
        if len(parts) < 3 or parts[0].startswith(("|", "@", "#")):
            continue
        try:
            blob = base64.b64decode(parts[2])
        except ValueError:
            continue
        yield parts[0].split(","), fingerprint(blob)


def host_name(fp):
    return known_host_names().get(fp, fp[:22] + "...")


def known_host_names():
    """Map host-key fingerprint -> name: op-broker's host list, then this Mac's own SSH files."""
    aliases = {}
    try:
        current = []
        with open(USER_SSH_CONFIG) as f:
            for line in f:
                parts = line.strip().split(None, 1)
                if len(parts) != 2:
                    continue
                key, value = parts[0].lower(), parts[1]
                if key == "host":
                    current = [h for h in value.split() if "*" not in h]
                elif key == "hostname" and current:
                    aliases.setdefault(value.strip('"'), current[0])
    except OSError:
        pass
    names = {}
    for hosts, fp in known_hosts_entries(HOSTS_FILE):
        names.setdefault(fp, hosts[0])
    for hosts, fp in known_hosts_entries(USER_SSH_KNOWN_HOSTS):
        hosts = [h.lstrip("[").split("]")[0] for h in hosts]
        names.setdefault(fp, next((aliases[h] for h in hosts if h in aliases), hosts[0]))
    return names


class AgentHandler(socketserver.BaseRequestHandler):
    def handle(self):
        client = self.request
        upstream = None
        allowed = {}        # key blob -> 1Password item title
        bound_host = None   # destination announced by ssh via session-bind (not verified)
        forwarded = None    # host this connection is forwarded to (ssh -A), so requests come from it

        def upstream_call(body):
            nonlocal upstream
            if upstream is None:
                upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                upstream.connect(UPSTREAM_AGENT)
            send_msg(upstream, body)
            return recv_msg(upstream)

        def filtered_identities():
            resp = upstream_call(bytes([SSH_AGENTC_REQUEST_IDENTITIES]))
            if not resp or resp[0] != SSH_AGENT_IDENTITIES_ANSWER:
                return None
            wanted = set(load_policy()["ssh_keys"])
            (count,) = struct.unpack(">I", resp[1:5])
            off, keep_list = 5, []
            allowed.clear()
            for _ in range(count):
                blob, off = get_string(resp, off)
                comment, off = get_string(resp, off)
                name = comment.decode(errors="replace")
                if name in wanted:
                    keep_list.append(put_string(blob) + put_string(comment))
                    allowed[blob] = name
            return bytes([SSH_AGENT_IDENTITIES_ANSWER]) + struct.pack(">I", len(keep_list)) + b"".join(keep_list)

        try:
            while True:
                msg = recv_msg(client)
                if msg is None:
                    break
                kind = msg[0]
                if kind == SSH_AGENTC_REQUEST_IDENTITIES:
                    send_msg(client, filtered_identities() or FAILURE)
                elif kind == SSH_AGENTC_SIGN_REQUEST:
                    blob, _ = get_string(msg, 1)
                    if blob not in allowed:
                        filtered_identities()
                    policy = load_policy()
                    host = policy["host_label"]
                    wanted = set(policy["ssh_keys"])
                    name = allowed.get(blob)
                    if name is None or name not in wanted:
                        audit(kind="ssh", host=host, key=fingerprint(blob), decision="blocked-key")
                        send_msg(client, FAILURE)
                        continue
                    settings = key_settings(policy, name)
                    namespace = sshsig_namespace(msg)
                    if settings.get("git_signing_only") and namespace != "git":
                        audit(kind="ssh", host=host, key=name, dest=bound_host,
                              namespace=namespace, decision="blocked-not-git-signing")
                        send_msg(client, FAILURE)
                        continue
                    target = login_target(msg)
                    dest, user = bound_host, None
                    if namespace is not None:
                        scope = ("sign", name, namespace)
                        what = f'sign with SSH key "{clean(name, 60)}" (namespace {clean(namespace, 40)})'
                        note = ""
                    elif target:
                        fp, user = target
                        dest = host_name(fp)
                        scope = ("login", name, fp, user)
                        what = f'use SSH key "{clean(name, 60)}" to log into {clean(user, 40)}@{dest}'
                        note = " (no reason given)"
                    else:
                        scope = None
                        what = f'use SSH key "{clean(name, 60)}" on ' + (
                            f"a host it says is {dest}" if dest else "an unknown host")
                        note = " (no reason given)"
                    if forwarded:
                        scope = None
                        note += f", asked from {forwarded}"
                    seconds = keep_seconds(policy, settings)
                    span = f"for {seconds / 60:g} min" if scope and seconds else "once"
                    ok, detail = approve(scope, f"let {host} {what} {span}{note}", policy, seconds,
                                         client)
                    audit(kind="ssh", host=host, key=name, dest=dest, user=user,
                          confirmed=bool(target) if namespace is None else None,
                          forwarded=forwarded, namespace=namespace,
                          decision="approved" if ok else "denied", detail=detail)
                    send_msg(client, (upstream_call(msg) or FAILURE) if ok else FAILURE)
                elif kind == SSH_AGENTC_EXTENSION:
                    ext, off = get_string(msg, 1)
                    if ext == b"session-bind@openssh.com":
                        hostkey, off = get_string(msg, off)
                        bound_host = host_name(fingerprint(hostkey))
                        _, off = get_string(msg, off)       # session id
                        _, off = get_string(msg, off)       # host's signature over it
                        if off < len(msg) and msg[off]:
                            forwarded = bound_host
                    # Not forwarded: the client treats failure as "agent lacks session binding".
                    send_msg(client, FAILURE)
                else:
                    # add/remove/lock and everything else are refused.
                    send_msg(client, FAILURE)
        except Exception as e:
            log(f"agent connection error: {e}")
        finally:
            if upstream is not None:
                upstream.close()


# ---------------------------------------------------------------- main

class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def serve(path, handler):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    old = os.umask(0o177)
    try:
        server = Server(path, handler)
    finally:
        os.umask(old)
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
    return server


def main():
    os.makedirs(BASE, mode=0o700, exist_ok=True)
    if not os.path.exists(POLICY_FILE):
        fd = os.open(POLICY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(DEFAULT_POLICY, f, indent=2)
            f.write("\n")
    if not os.path.exists(AUDIT_FILE):
        fd = os.open(AUDIT_FILE, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        os.close(fd)
    os.chmod(AUDIT_FILE, 0o600)

    servers = [
        serve(SECRETS_SOCK, SecretsHandler),
        serve(AGENT_SOCK, AgentHandler),
    ]
    stop_event = threading.Event()

    def _stop(_signum, _frame):
        stop_event.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    log(f"op-broker listening on {SECRETS_SOCK} and {AGENT_SOCK}")
    try:
        while not stop_event.is_set():
            stop_event.wait(3600)
    finally:
        log("op-broker shutting down")
        for srv in servers:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    main()
