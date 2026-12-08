#!/usr/bin/env python3
"""
op-broker: let processes and agents on a remote host use 1Password credentials,
approved with Touch ID on macOS.

Two Unix domain sockets, forwarded to the remote host by tunnel.sh:
  secrets.sock  JSON-lines protocol used by `op-remote` on the remote host.
                Secrets are read locally with `op read` (1Password CLI + desktop app).
                Also handles timed SSH approvals (`op ssh-request`): one prompt shows
                the reason, hosts, and duration, then logins to those hosts proceed
                without prompting until the approval expires or is ended.
  agent.sock    ssh-agent protocol proxy in front of the 1Password SSH agent.
                Only keys listed in policy.json are exposed. Every signature requires
                a Touch ID prompt unless covered by an active approval.

State files (in OP_BROKER_DIR, defaulting to the directory containing this file):
  policy.json   Runtime policy (re-read on every request).
  known_hosts   Trusted host keys: the only hosts timed SSH approvals may cover.
  audit.log     JSON-lines audit trail (never contains secret values).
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

DEFAULT_POLICY = {
    # Label shown in Touch ID prompts for the remote host.
    "host_label": "remote",
    # Path to the 1Password CLI (`op`). Leave empty to auto-detect.
    "op_path": "",
    # Vault names secrets may come from; "*" means any vault (each request still needs approval).
    "allowed_vaults": ["*"],
    # 1Password SSH Key item titles the remote host may see and use.
    "ssh_keys": [],
    # Optional per-key settings, e.g. {"my-git-key": {"cache_seconds": 900, "git_signing_only": true}}.
    "key_settings": {},
    # 0 = prompt for every request. N = approving covers the same secret, signing key, or SSH host
    # for N seconds.
    "approval_cache_seconds": 0,
    # Longest SSH approval `op ssh-request` can ask for. 0 = off, which also stops running ones.
    "ssh_approval_max_minutes": 30,
    # Seconds before a Touch ID prompt times out.
    "approval_timeout_seconds": 60,
}

MAX_REFS = 20
MAX_WHY = 100           # reason for a timed SSH approval, in characters
MAX_HOSTS_TEXT = 160    # its host list, in characters: the prompt must always show every host
REF_RE = re.compile(r"^op://[^/\x00-\x1f]+/[^/\x00-\x1f]+/[^\x00-\x1f]+$")


def log(msg):
    sys.stderr.write(time.strftime("%Y-%m-%d %H:%M:%S ") + msg + "\n")
    sys.stderr.flush()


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


def load_policy():
    policy = dict(DEFAULT_POLICY)
    try:
        with open(POLICY_FILE) as f:
            data = json.load(f)
            if isinstance(data, dict):
                policy.update(data)
            else:
                log("policy.json must be a JSON object, using defaults")
    except FileNotFoundError:
        pass
    except Exception as e:  # keep serving with defaults rather than crash
        log(f"policy.json unreadable, using defaults: {e}")
    return policy


_audit_lock = threading.Lock()


def audit(**fields):
    entry = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    entry.update(fields)
    line = (json.dumps(entry, ensure_ascii=False) + "\n").encode()
    with _audit_lock:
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
    """A Touch ID approval kept for a while. In memory only: restarting the broker ends them all."""

    def __init__(self, scopes, seconds, about):
        self.id = os.urandom(3).hex()
        self.scopes = frozenset(scopes)
        self.about = about      # hosts and reason for `op ssh-request`, otherwise None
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
    return float((policy.get("approval_cache_seconds") if seconds is None else seconds) or 0)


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
    long. A scope of None always prompts and is never kept.
    """
    kept = covering(scope, policy, seconds)
    if not kept:
        with _prompt_lock:
            kept = covering(scope, policy, seconds)
            if not kept:
                ok, detail = ask(clean(text, 240), policy, conn)
                if ok and scope and seconds:
                    keep([scope], seconds)
                return ok, detail
    return True, f"covered by approval {kept.id}"


def clean(text, limit):
    """One plain line: no control, invisible, text-direction, or combining characters."""
    text = unicodedata.normalize("NFC", str(text))
    text = "".join(" " if unicodedata.category(c)[0] in "CM" else c for c in text)
    return " ".join(text.split())[:limit]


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


# ---------------------------------------------------------------- secrets

class SecretsHandler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            req = json.loads(self.rfile.readline(65536) or b"{}")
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
            return {"ok": True, "host_label": host,
                    "approvals": [dict(a.about, id=a.id, seconds_left=int(a.seconds_left()))
                                  for a in running if a.about]}
        if action == "ssh-request":
            return self.ssh_request(req, policy)
        if action == "ssh-done":
            return self.ssh_done(req, policy)
        if action != "read":
            return {"ok": False, "error": f"unsupported action: {action!r}"}

        refs = req.get("refs")
        if not isinstance(refs, list) or not refs or len(refs) > MAX_REFS:
            return {"ok": False, "error": f"refs must be a list of 1-{MAX_REFS} op:// references"}
        refs = list(dict.fromkeys(refs))
        allowed = policy.get("allowed_vaults") or []
        for ref in refs:
            if not isinstance(ref, str) or not REF_RE.match(ref):
                return {"ok": False, "error": f"not a valid op:// reference: {ref!r}"}
            vault = ref[len("op://"):].split("/", 1)[0]
            if "*" not in allowed and vault not in allowed:
                audit(kind="secret", host=host, refs=refs, decision="blocked-vault",
                      who=req.get("who"))
                return {"ok": False, "error": f"vault {vault!r} is not allowed by the broker policy"}

        requester = describe(req.get("who"), req.get("why"))
        if len(refs) == 1:
            reason = f"give {host} the secret {refs[0]} ({requester})"
        else:
            shown = ", ".join(refs[:3]) + (f" +{len(refs) - 3} more" if len(refs) > 3 else "")
            reason = f"give {host} {len(refs)} secrets: {shown} ({requester})"
        ok, detail = approve(("secret", *sorted(refs)), reason, policy, keep_seconds(policy),
                             self.connection)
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
        """One prompt with the hosts, duration, and reason; approving lets those logins through."""
        def refuse(error):
            return {"ok": False, "error": error}

        host = policy["host_label"]
        longest = ssh_approval_limit(policy)
        if not longest:
            return refuse("timed SSH approvals are turned off in the broker policy")
        minutes = req.get("minutes")
        if type(minutes) is not int or not 1 <= minutes <= longest:
            return refuse(f"minutes must be a whole number from 1 to {longest}")
        # The prompt quotes the reason, so it can't contain quote marks of its own.
        why = clean(re.sub('["\u201c-\u201f\u00ab\u00bb]', "'", str(req.get("why") or "")), 1000)
        if not why or len(why) > MAX_WHY:
            return refuse(f"give the reason in one short sentence, at most {MAX_WHY} characters")
        wanted = req.get("hosts")
        if not isinstance(wanted, list) or not wanted or not all(isinstance(h, str) for h in wanted):
            return refuse("list the hosts you need")
        # Names and host keys come from the Mac's known_hosts file, never from the requester.
        listed = list(known_hosts_entries(HOSTS_FILE))
        unknown = [h for h in wanted if not any(h in names for names, _ in listed)]
        if unknown:
            avail = ", ".join(dict.fromkeys(names[0] for names, _ in listed))
            suffix = f" (listed: {avail})" if avail else " (broker known_hosts is empty)"
            return refuse(f"not in the Mac's host list: {clean(', '.join(unknown), 200)}{suffix}")
        fps = {fp: names[0] for names, fp in listed if any(h in names for h in wanted)}
        hosts = list(dict.fromkeys(fps.values()))
        shown = " and ".join(filter(None, [", ".join(hosts[:-1]), hosts[-1]]))
        if len(shown) > MAX_HOSTS_TEXT:
            return refuse("too many hosts to show in one prompt: ask for fewer at a time")

        scopes = [("login", key, fp) for key in policy.get("ssh_keys") or [] for fp in fps
                  if not key_settings(policy, key).get("git_signing_only")]
        if not scopes:
            return refuse("no login SSH keys are configured in policy.json")

        text = (f"let {host} log into {shown} for {minutes} min without asking again. "
                f"Reason: \u201c{why}\u201d ({describe(req.get('who'))})")
        with _prompt_lock:
            ok, detail = ask(text, policy, self.connection)
            approval = keep(scopes, minutes * 60, {"hosts": hosts, "why": why}) if ok else None
        audit(kind="ssh-approval", host=host, hosts=hosts, minutes=minutes,
              decision="approved" if ok else "denied", detail=detail,
              approval=approval.id if approval else None, who=req.get("who"), why=why)
        if not approval:
            return refuse(f"not approved on the Mac ({detail})")
        return {"ok": True, "id": approval.id, "hosts": hosts, "minutes": minutes}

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

    Since OpenSSH 8.9 the data being signed includes the server's host key, and a server refuses
    the login if that key isn't its own. So this holds even if the requester lies. Any other
    signature could be used on any host, whatever session-bind said.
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
    if not (session_id and message == SSH2_MSG_USERAUTH_REQUEST and service == b"ssh-connection"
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
            wanted = set(load_policy().get("ssh_keys") or [])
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
                    wanted = set(policy.get("ssh_keys") or [])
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
                        what = f'sign with SSH key "{name}" (namespace {clean(namespace, 40)})'
                        note = ""
                    elif target:
                        fp, user = target
                        dest = host_name(fp)
                        scope = ("login", name, fp)
                        what = f'use SSH key "{name}" to log into {dest}'
                        note = " (no reason given)"
                    else:
                        scope = None
                        what = f'use SSH key "{name}" on ' + (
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
