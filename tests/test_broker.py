import base64
import json
import os
import socket
import socketserver
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
import broker  # noqa: E402


def put_string(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def make_ed25519_blob(seed: bytes) -> bytes:
    raw = (seed * 32)[:32]
    return put_string(b"ssh-ed25519") + put_string(raw)


def make_hostbound_sign_request(key_blob: bytes, hostkey_blob: bytes, user: bytes = b"alice",
                                method: bytes = b"publickey-hostbound-v00@openssh.com",
                                signed: int = 1, signed_key: bytes = None) -> bytes:
    if signed_key is None:
        signed_key = key_blob
    data = (
        put_string(b"session-id-1234567890")
        + bytes([broker.SSH2_MSG_USERAUTH_REQUEST])
        + put_string(user)
        + put_string(b"ssh-connection")
        + put_string(method)
        + bytes([signed])
        + put_string(b"ssh-ed25519")
        + put_string(signed_key)
        + put_string(hostkey_blob)
    )
    return (
        bytes([broker.SSH_AGENTC_SIGN_REQUEST])
        + put_string(key_blob)
        + put_string(data)
        + struct.pack(">I", 0)
    )


def make_legacy_login_sign_request(key_blob: bytes, user: bytes = b"alice") -> bytes:
    data = (
        put_string(b"session-id-1234567890")
        + bytes([broker.SSH2_MSG_USERAUTH_REQUEST])
        + put_string(user)
        + put_string(b"ssh-connection")
        + put_string(b"publickey")
        + bytes([1])
        + put_string(b"ssh-ed25519")
        + put_string(key_blob)
    )
    return (
        bytes([broker.SSH_AGENTC_SIGN_REQUEST])
        + put_string(key_blob)
        + put_string(data)
        + struct.pack(">I", 0)
    )


def make_sshsig_sign_request(key_blob: bytes, namespace: bytes = b"git") -> bytes:
    data = (
        b"SSHSIG"
        + put_string(namespace)
        + put_string(b"")
        + put_string(b"sha512")
        + put_string(b"0" * 64)
    )
    return (
        bytes([broker.SSH_AGENTC_SIGN_REQUEST])
        + put_string(key_blob)
        + put_string(data)
        + struct.pack(">I", 0)
    )


def make_session_bind_ext(hostkey_blob: bytes, is_forwarding: bool) -> bytes:
    return (
        bytes([broker.SSH_AGENTC_EXTENSION])
        + put_string(b"session-bind@openssh.com")
        + put_string(hostkey_blob)
        + put_string(b"sess-id")
        + put_string(b"host-sig")
        + bytes([1 if is_forwarding else 0])
    )


class FakeUpstreamAgent:
    """Minimal mock of the 1Password SSH agent speaking the OpenSSH agent wire protocol."""

    SSH_AGENT_SIGN_RESPONSE = 14

    def __init__(self, sock_path: str, keys: list[tuple[bytes, str]]):
        self.sock_path = sock_path
        self.keys = keys
        self.sign_calls = []

        parent = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                while True:
                    msg = broker.recv_msg(self.request)
                    if msg is None:
                        break
                    kind = msg[0]
                    if kind == broker.SSH_AGENTC_REQUEST_IDENTITIES:
                        entries = b"".join(
                            put_string(blob) + put_string(name.encode())
                            for blob, name in parent.keys
                        )
                        resp = (
                            bytes([broker.SSH_AGENT_IDENTITIES_ANSWER])
                            + struct.pack(">I", len(parent.keys))
                            + entries
                        )
                        broker.send_msg(self.request, resp)
                    elif kind == broker.SSH_AGENTC_SIGN_REQUEST:
                        blob, _ = broker.get_string(msg, 1)
                        parent.sign_calls.append(blob)
                        sig = put_string(b"ssh-ed25519") + put_string(b"mock-signature")
                        resp = bytes([parent.SSH_AGENT_SIGN_RESPONSE]) + put_string(sig)
                        broker.send_msg(self.request, resp)
                    else:
                        broker.send_msg(self.request, broker.FAILURE)

        class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
            daemon_threads = True

        self.server = Server(sock_path, Handler)
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class BrokerUnitTests(unittest.TestCase):
    def test_clean_strips_control_bidi_and_combining_chars(self):
        dirty = "hello\nworld\t\u202eevil\u200b e\u0301\u0302\u0303  end"
        cleaned = broker.clean(dirty, 100)
        self.assertNotIn("\n", cleaned)
        self.assertNotIn("\u202e", cleaned)
        self.assertNotIn("\u200b", cleaned)
        self.assertNotIn("\u0302", cleaned)
        self.assertEqual(cleaned, "hello world evil é end")
        self.assertEqual(broker.clean("abcdef", 4), "abcd")

    def test_describe(self):
        self.assertEqual(broker.describe(None), "unknown process")
        self.assertEqual(
            broker.describe({"agent": "Claude Code session", "cwd": "~/proj"}, "run tests"),
            "Claude Code session in ~/proj; reason: run tests",
        )
        self.assertEqual(
            broker.describe({"cmd": "python3 app.py"}),
            "python3 app.py",
        )

    def test_sanitize_who_bounds_and_drops_extra_fields(self):
        huge = {
            "agent": "A" * 500,
            "cmd": "B" * 500,
            "cwd": "C" * 500,
            "pid": 1234,
            "junk": "X" * 50000,
        }
        s = broker.sanitize_who(huge)
        self.assertEqual(set(s.keys()), {"agent", "cmd", "cwd", "pid"})
        self.assertEqual(len(s["agent"]), 60)
        self.assertEqual(len(s["cmd"]), 120)
        self.assertEqual(len(s["cwd"]), 120)
        self.assertEqual(s["pid"], 1234)
        self.assertIsNone(broker.sanitize_who("not-a-dict"))

    def test_approval_dual_clock(self):
        a = broker.Approval([("login", "k", "fp", "alice")], 60, {"hosts": ["alice@web01"], "why": "deploy"})
        self.assertGreater(a.seconds_left(), 50)
        # Simulates wall clock moving backwards
        a.start = time.time() + 100
        self.assertEqual(a.seconds_left(), 0)
        # Simulates Mac sleep (wall clock expired even if monotonic hasn't)
        a.start = time.time() - 120
        a.end = time.time() - 1
        self.assertEqual(a.seconds_left(), 0)

    def test_sshsig_namespace(self):
        key = make_ed25519_blob(b"1")
        self.assertEqual(broker.sshsig_namespace(make_sshsig_sign_request(key, b"git")), "git")
        self.assertEqual(broker.sshsig_namespace(make_sshsig_sign_request(key, b"file")), "file")
        self.assertIsNone(broker.sshsig_namespace(make_legacy_login_sign_request(key)))
        self.assertIsNone(broker.sshsig_namespace(b"\x0d"))

    def test_login_target_valid_and_invalid(self):
        key = make_ed25519_blob(b"1")
        hostkey = make_ed25519_blob(b"H")
        req = make_hostbound_sign_request(key, hostkey, user=b"deploy")
        self.assertEqual(broker.login_target(req), (broker.fingerprint(hostkey), "deploy"))

        # Empty user must return None
        self.assertIsNone(broker.login_target(make_hostbound_sign_request(key, hostkey, user=b"")))
        # Legacy non-hostbound publickey must return None
        self.assertIsNone(broker.login_target(make_legacy_login_sign_request(key)))
        # signed=0 must return None
        self.assertIsNone(broker.login_target(make_hostbound_sign_request(key, hostkey, signed=0)))
        # Mismatched signed key must return None
        other_key = make_ed25519_blob(b"2")
        self.assertIsNone(
            broker.login_target(make_hostbound_sign_request(key, hostkey, signed_key=other_key))
        )
        # Trailing garbage inside signed data must return None
        bad = make_hostbound_sign_request(key, hostkey)
        key_s = put_string(key)
        data_len = struct.unpack(">I", bad[1 + len(key_s):5 + len(key_s)])[0]
        data = bad[5 + len(key_s):5 + len(key_s) + data_len] + b"X"
        trailing_req = bytes([broker.SSH_AGENTC_SIGN_REQUEST]) + key_s + put_string(data) + struct.pack(">I", 0)
        self.assertIsNone(broker.login_target(trailing_req))

    def test_known_hosts_entries(self):
        host1 = make_ed25519_blob(b"A")
        host2 = make_ed25519_blob(b"B")
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("# comment\n")
            f.write("|1|hashed ssh-ed25519 " + base64.b64encode(host1).decode() + "\n")
            f.write("@cert-authority * ssh-ed25519 " + base64.b64encode(host1).decode() + "\n")
            f.write("web01,web01.internal ssh-ed25519 " + base64.b64encode(host1).decode() + "\n")
            f.write("db01 ssh-ed25519 " + base64.b64encode(host2).decode() + "\n")
            f.write("broken ssh-ed25519 !!!notbase64!!!\n")
            path = f.name
        try:
            entries = list(broker.known_hosts_entries(path))
            self.assertEqual(entries, [
                (["web01", "web01.internal"], broker.fingerprint(host1)),
                (["db01"], broker.fingerprint(host2)),
            ])
        finally:
            os.unlink(path)

    def test_tunnel_sh_disables_agent_forwarding_and_multiplexing(self):
        script = (REPO_ROOT / "tunnel.sh").read_text()
        for required in (
            "-a",
            "-o ForwardAgent=no",
            "-o ForwardX11=no",
            "-o ControlMaster=no",
            "-o ControlPath=none",
            "-o ControlPersist=no",
        ):
            self.assertIn(required, script)


class BrokerIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory(prefix="opb-")
        self.base = Path(self.tmpdir.name)

        self.login_key = make_ed25519_blob(b"L")
        self.alt_login_key = make_ed25519_blob(b"A")
        self.git_key = make_ed25519_blob(b"G")
        self.hidden_key = make_ed25519_blob(b"X")
        self.web01_hostkey = make_ed25519_blob(b"1")
        self.db01_hostkey = make_ed25519_blob(b"2")

        # Mock upstream SSH agent
        self.upstream_sock = str(self.base / "upstream.sock")
        self.upstream = FakeUpstreamAgent(
            self.upstream_sock,
            [
                (self.login_key, "devbox-ssh"),
                (self.alt_login_key, "staging-ssh"),
                (self.git_key, "devbox-git-signing"),
                (self.hidden_key, "personal-vault-key"),
            ],
        )

        # Mock Touch ID approver (decision controlled by approver_mode file; records prompts)
        self.approver_mode = self.base / "approver_mode"
        self.approver_mode.write_text("approve")
        self.approver_log = self.base / "approver_prompts.log"
        self.approver = self.base / "mock-approver"
        self.approver.write_text(
            f"#!{sys.executable}\n"
            "import pathlib, sys\n"
            f"log = pathlib.Path({str(self.approver_log)!r})\n"
            "with log.open('a') as f:\n"
            "    f.write(sys.argv[1] + '\\n')\n"
            f"mode = pathlib.Path({str(self.approver_mode)!r}).read_text().strip()\n"
            "if mode == 'approve':\n"
            "    sys.exit(0)\n"
            "sys.stderr.write('denied: user cancelled\\n')\n"
            "sys.exit(1)\n"
        )
        self.approver.chmod(0o755)

        # Mock 1Password CLI (`op`)
        self.mock_op = self.base / "mock-op"
        self.mock_op.write_text(
            f"#!{sys.executable}\n"
            "import sys\n"
            "ref = sys.argv[-1]\n"
            "secrets = {\n"
            "    'op://Agents/Staging API/token': 'SUPER_SECRET_TOKEN_42',\n"
            "    'op://Agents/DB/password': 'DB_PASS_99',\n"
            "    'op://Agents/S1/v': 'v1',\n"
            "    'op://Agents/S2/v': 'v2',\n"
            "    'op://Agents/S3/v': 'v3',\n"
            "    'op://Agents/Prod DB/password': 'PROD_PASS',\n"
            "    'op://Age/Substr/leak': 'SHOULD_NEVER_LEAK',\n"
            "    'op://Private/Bank/pin': '0000',\n"
            "}\n"
            "if ref in secrets:\n"
            "    sys.stdout.write(secrets[ref])\n"
            "    sys.exit(0)\n"
            "sys.stderr.write(f'[ERROR] item not found: {ref}\\n')\n"
            "sys.exit(1)\n"
        )
        self.mock_op.chmod(0o755)

        # Policy & known_hosts
        self.policy_path = self.base / "policy.json"
        self.write_policy({
            "host_label": "testbox",
            "op_path": str(self.mock_op),
            "allowed_vaults": ["Agents"],
            "ssh_keys": ["devbox-ssh", "devbox-git-signing"],
            "key_settings": {
                "devbox-git-signing": {"cache_seconds": 900, "git_signing_only": True},
            },
            "approval_cache_seconds": 0,
            "ssh_approval_max_minutes": 30,
            "approval_timeout_seconds": 10,
        })
        (self.base / "known_hosts").write_text(
            f"web01 ssh-ed25519 {base64.b64encode(self.web01_hostkey).decode()}\n"
            f"db01 ssh-ed25519 {base64.b64encode(self.db01_hostkey).decode()}\n"
        )

        env = os.environ.copy()
        env["OP_BROKER_DIR"] = str(self.base)
        env["OP_BROKER_APPROVER"] = str(self.approver)
        env["OP_BROKER_UPSTREAM_AGENT"] = self.upstream_sock
        env["OP_BROKER_SSH_CONFIG"] = str(self.base / "no-ssh-config")
        env["OP_BROKER_SSH_KNOWN_HOSTS"] = str(self.base / "no-ssh-known-hosts")
        env["OP_BROKER_MAX_AUDIT_BYTES"] = "4096"

        self.proc = subprocess.Popen(
            [sys.executable, str(REPO_ROOT / "broker.py")],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.secrets_sock = str(self.base / "secrets.sock")
        self.agent_sock = str(self.base / "agent.sock")
        deadline = time.time() + 5
        while time.time() < deadline:
            if os.path.exists(self.secrets_sock) and os.path.exists(self.agent_sock):
                break
            time.sleep(0.05)
        else:
            self.fail("broker sockets did not appear in time")

    def tearDown(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        if self.proc.stdout:
            self.proc.stdout.close()
        if self.proc.stderr:
            self.proc.stderr.close()
        self.upstream.close()
        self.tmpdir.cleanup()

    def write_policy(self, data: dict):
        self.policy_path.write_text(json.dumps(data, indent=2))

    def secrets_call(self, payload: dict) -> dict:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(5)
            s.connect(self.secrets_sock)
            s.sendall((json.dumps(payload) + "\n").encode())
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf += chunk
        return json.loads(buf)

    def read_prompts(self) -> list[str]:
        if not self.approver_log.exists():
            return []
        return self.approver_log.read_text().splitlines()

    def clear_prompts(self):
        if self.approver_log.exists():
            self.approver_log.unlink()

    def test_permissions_and_ping(self):
        self.assertEqual(stat.S_IMODE(os.stat(self.base / "audit.log").st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.secrets_sock).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.agent_sock).st_mode), 0o600)

        resp = self.secrets_call({"v": 1, "action": "ping"})
        self.assertTrue(resp["ok"])
        self.assertEqual(resp["host_label"], "testbox")
        self.assertEqual(resp["approvals"], [])
        self.assertNotIn("policy_error", resp)

    def test_secret_read_shows_all_refs_never_hides_and_shows_cache_window(self):
        # 4 secrets must ALL appear verbatim in the Touch ID prompt (no "+1 more"!)
        refs = [
            "op://Agents/S1/v",
            "op://Agents/S2/v",
            "op://Agents/S3/v",
            "op://Agents/Prod DB/password",
        ]
        resp = self.secrets_call({"v": 1, "action": "read", "refs": refs, "why": "test"})
        self.assertTrue(resp["ok"])
        prompts = self.read_prompts()
        self.assertEqual(len(prompts), 1)
        for ref in refs:
            self.assertIn(ref, prompts[0])
        self.assertNotIn("more", prompts[0])

        # Oversized batch (> MAX_SECRETS_TEXT) MUST be rejected without prompting
        self.clear_prompts()
        huge_refs = [f"op://Agents/VeryLongSecretItemNameNumber{i:02d}/password_field" for i in range(10)]
        resp = self.secrets_call({"v": 1, "action": "read", "refs": huge_refs})
        self.assertFalse(resp["ok"])
        self.assertIn("too many secrets", resp["error"])
        self.assertEqual(self.read_prompts(), [])

        # When approval_cache_seconds > 0, prompt must state the fixed cache window
        policy = json.loads(self.policy_path.read_text())
        policy["approval_cache_seconds"] = 300
        self.write_policy(policy)
        resp = self.secrets_call({"v": 1, "action": "read", "refs": ["op://Agents/S1/v"]})
        self.assertTrue(resp["ok"])
        self.assertIn("for 5 min", self.read_prompts()[-1])

    def test_secret_read_approved_denied_and_vault_blocked(self):
        resp = self.secrets_call({
            "v": 1,
            "action": "read",
            "refs": ["op://Agents/Staging API/token"],
            "who": {"agent": "TestAgent", "cwd": "~/app"},
            "why": "run tests",
        })
        self.assertTrue(resp["ok"])
        self.assertEqual(resp["values"]["op://Agents/Staging API/token"], "SUPER_SECRET_TOKEN_42")
        prompts = self.read_prompts()
        self.assertEqual(len(prompts), 1)
        self.assertIn("give testbox the secret op://Agents/Staging API/token", prompts[0])

        # Secret value must NEVER appear in audit.log
        audit_text = (self.base / "audit.log").read_text()
        self.assertNotIn("SUPER_SECRET_TOKEN_42", audit_text)
        self.assertIn('"decision": "approved"', audit_text)

        # Blocked vault must NOT prompt
        self.clear_prompts()
        resp = self.secrets_call({
            "v": 1,
            "action": "read",
            "refs": ["op://Private/Bank/pin"],
        })
        self.assertFalse(resp["ok"])
        self.assertIn("not allowed", resp["error"])
        self.assertEqual(self.read_prompts(), [])

        # Denied prompt returns error without reading secret
        self.approver_mode.write_text("deny")
        resp = self.secrets_call({
            "v": 1,
            "action": "read",
            "refs": ["op://Agents/DB/password"],
        })
        self.assertFalse(resp["ok"])
        self.assertIn("not approved", resp["error"])

    def test_corrupt_or_mistyped_policy_fails_closed(self):
        # Syntax error in policy.json MUST fail closed (NOT fall back to allowing vaults!)
        self.policy_path.write_text("{not valid json,")
        ping = self.secrets_call({"v": 1, "action": "ping"})
        self.assertTrue(ping["ok"])
        self.assertIn("policy_error", ping)

        resp = self.secrets_call({"v": 1, "action": "read", "refs": ["op://Agents/DB/password"]})
        self.assertFalse(resp["ok"])
        self.assertIn("failing closed", resp["error"])
        self.assertEqual(self.read_prompts(), [])

        # Type confusion: "allowed_vaults": "Agents" (string, not list) must NOT match "Age"
        self.write_policy({
            "host_label": "testbox",
            "op_path": str(self.mock_op),
            "allowed_vaults": "Agents",
            "ssh_keys": "devbox-ssh",
        })
        resp = self.secrets_call({"v": 1, "action": "read", "refs": ["op://Age/Substr/leak"]})
        self.assertFalse(resp["ok"])
        self.assertIn("failing closed", resp["error"])
        self.assertEqual(self.read_prompts(), [])

        # Mistyped ssh_keys exposes 0 keys
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.connect(self.agent_sock)
            broker.send_msg(s, bytes([broker.SSH_AGENTC_REQUEST_IDENTITIES]))
            ans = broker.recv_msg(s)
            self.assertEqual(ans[0], broker.SSH_AGENT_IDENTITIES_ANSWER)
            self.assertEqual(struct.unpack(">I", ans[1:5])[0], 0)

    def test_audit_log_bounded_and_rotates(self):
        # Flood blocked requests with massive untrusted `who` payloads
        giant_who = {"agent": "X" * 10000, "extra": "Y" * 40000}
        for _ in range(30):
            resp = self.secrets_call({
                "v": 1,
                "action": "read",
                "refs": ["op://Private/Bank/pin"],
                "who": giant_who,
            })
            self.assertFalse(resp["ok"])

        audit_file = self.base / "audit.log"
        rotated_file = self.base / "audit.log.1"
        self.assertTrue(rotated_file.exists(), "audit.log should rotate once exceeding MAX_AUDIT_BYTES")
        self.assertLessEqual(audit_file.stat().st_size, 4096)
        self.assertLessEqual(rotated_file.stat().st_size, 4096)
        # Verify each logged line is compact (not 40 KB)
        for line in audit_file.read_text().splitlines():
            self.assertLess(len(line), 600)

    def test_ssh_agent_filtering_and_git_signing_only(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.connect(self.agent_sock)
            broker.send_msg(s, bytes([broker.SSH_AGENTC_REQUEST_IDENTITIES]))
            resp = broker.recv_msg(s)
            self.assertEqual(resp[0], broker.SSH_AGENT_IDENTITIES_ANSWER)
            (count,) = struct.unpack(">I", resp[1:5])
            self.assertEqual(count, 2)
            off = 5
            names = []
            for _ in range(count):
                _, off = broker.get_string(resp, off)
                comment, off = broker.get_string(resp, off)
                names.append(comment.decode())
            self.assertEqual(names, ["devbox-ssh", "devbox-git-signing"])

            # Signing with hidden key is blocked without prompting
            self.clear_prompts()
            broker.send_msg(s, make_hostbound_sign_request(self.hidden_key, self.web01_hostkey))
            self.assertEqual(broker.recv_msg(s), broker.FAILURE)
            self.assertEqual(self.read_prompts(), [])

            # git_signing_only key rejects SSH login and non-git SSHSIG without prompting
            broker.send_msg(s, make_hostbound_sign_request(self.git_key, self.web01_hostkey))
            self.assertEqual(broker.recv_msg(s), broker.FAILURE)
            broker.send_msg(s, make_sshsig_sign_request(self.git_key, b"file"))
            self.assertEqual(broker.recv_msg(s), broker.FAILURE)
            self.assertEqual(self.read_prompts(), [])

            # git_signing_only key allows git namespace, prompts once, and caches for 900s
            broker.send_msg(s, make_sshsig_sign_request(self.git_key, b"git"))
            self.assertEqual(broker.recv_msg(s)[0], FakeUpstreamAgent.SSH_AGENT_SIGN_RESPONSE)
            self.assertEqual(len(self.read_prompts()), 1)
            self.assertIn("for 15 min", self.read_prompts()[0])

            # Second git sign is covered by fixed cache window (no second prompt)
            broker.send_msg(s, make_sshsig_sign_request(self.git_key, b"git"))
            self.assertEqual(broker.recv_msg(s)[0], FakeUpstreamAgent.SSH_AGENT_SIGN_RESPONSE)
            self.assertEqual(len(self.read_prompts()), 1)

            # Mutating agent commands (e.g., remove identities) are refused
            broker.send_msg(s, bytes([19]))
            self.assertEqual(broker.recv_msg(s), broker.FAILURE)

            # Hot-removing a key from policy.json immediately blocks signing on open connection
            policy = json.loads(self.policy_path.read_text())
            policy["ssh_keys"] = ["devbox-ssh"]
            self.write_policy(policy)
            self.clear_prompts()
            broker.send_msg(s, make_sshsig_sign_request(self.git_key, b"git"))
            self.assertEqual(broker.recv_msg(s), broker.FAILURE)
            self.assertEqual(self.read_prompts(), [])

    def test_timed_ssh_approval_user_host_key_binding_and_revocation(self):
        # Bare host without user MUST be rejected
        resp = self.secrets_call({
            "v": 1,
            "action": "ssh-request",
            "hosts": ["web01"],
            "minutes": 10,
            "why": "check logs",
        })
        self.assertFalse(resp["ok"])
        self.assertIn("user@host", resp["error"])
        self.assertEqual(self.read_prompts(), [])

        # Unknown host rejected without prompting
        resp = self.secrets_call({
            "v": 1,
            "action": "ssh-request",
            "hosts": ["deploy@unknown-box"],
            "minutes": 10,
            "why": "check logs",
        })
        self.assertFalse(resp["ok"])
        self.assertIn("not in the Mac's host list", resp["error"])
        self.assertEqual(self.read_prompts(), [])

        # Invalid minutes (including bool True!) rejected
        for bad_min in (0, 31, True, "10"):
            resp = self.secrets_call({
                "v": 1,
                "action": "ssh-request",
                "hosts": ["deploy@web01"],
                "minutes": bad_min,
                "why": "deploy",
            })
            self.assertFalse(resp["ok"])

        # Enable two login keys to verify explicit key scoping too
        policy = json.loads(self.policy_path.read_text())
        policy["ssh_keys"] = ["devbox-ssh", "staging-ssh", "devbox-git-signing"]
        self.write_policy(policy)

        # Approve deploy@web01 with ONLY devbox-ssh (quotes in reason sanitized)
        resp = self.secrets_call({
            "v": 1,
            "action": "ssh-request",
            "hosts": ["deploy@web01"],
            "keys": ["devbox-ssh"],
            "minutes": 10,
            "why": 'Deploy "v2" release',
            "who": {"agent": "DeployBot"},
        })
        self.assertTrue(resp["ok"])
        approval_id = resp["id"]
        self.assertEqual(resp["hosts"], ["deploy@web01"])
        self.assertEqual(resp["keys"], ["devbox-ssh"])
        prompts = self.read_prompts()
        self.assertEqual(len(prompts), 1)
        self.assertIn('log into deploy@web01 with SSH key "devbox-ssh"', prompts[0])
        self.assertIn("Reason: \u201cDeploy 'v2' release\u201d", prompts[0])

        # Verify ping reports the running approval with user@host and keys
        ping = self.secrets_call({"v": 1, "action": "ping"})
        self.assertEqual(len(ping["approvals"]), 1)
        self.assertEqual(ping["approvals"][0]["id"], approval_id)
        self.assertEqual(ping["approvals"][0]["hosts"], ["deploy@web01"])
        self.assertEqual(ping["approvals"][0]["keys"], ["devbox-ssh"])

        self.clear_prompts()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.connect(self.agent_sock)

            # Matching (devbox-ssh, web01, deploy) skips Touch ID prompt!
            broker.send_msg(s, make_hostbound_sign_request(self.login_key, self.web01_hostkey, user=b"deploy"))
            self.assertEqual(broker.recv_msg(s)[0], FakeUpstreamAgent.SSH_AGENT_SIGN_RESPONSE)
            self.assertEqual(self.read_prompts(), [])

            # Different USER (root@web01) MUST prompt and display root@web01!
            broker.send_msg(s, make_hostbound_sign_request(self.login_key, self.web01_hostkey, user=b"root"))
            self.assertEqual(broker.recv_msg(s)[0], FakeUpstreamAgent.SSH_AGENT_SIGN_RESPONSE)
            self.assertEqual(len(self.read_prompts()), 1)
            self.assertIn("log into root@web01", self.read_prompts()[0])

            # Different KEY (staging-ssh for deploy@web01) MUST prompt!
            self.clear_prompts()
            broker.send_msg(s, make_hostbound_sign_request(self.alt_login_key, self.web01_hostkey, user=b"deploy"))
            self.assertEqual(broker.recv_msg(s)[0], FakeUpstreamAgent.SSH_AGENT_SIGN_RESPONSE)
            self.assertEqual(len(self.read_prompts()), 1)
            self.assertIn('SSH key "staging-ssh" to log into deploy@web01', self.read_prompts()[0])

            # Different HOST (deploy@db01) MUST prompt!
            self.clear_prompts()
            broker.send_msg(s, make_hostbound_sign_request(self.login_key, self.db01_hostkey, user=b"deploy"))
            self.assertEqual(broker.recv_msg(s)[0], FakeUpstreamAgent.SSH_AGENT_SIGN_RESPONSE)
            self.assertEqual(len(self.read_prompts()), 1)
            self.assertIn("log into deploy@db01", self.read_prompts()[0])

            # Legacy non-hostbound login MUST still prompt!
            self.clear_prompts()
            broker.send_msg(s, make_legacy_login_sign_request(self.login_key, user=b"deploy"))
            self.assertEqual(broker.recv_msg(s)[0], FakeUpstreamAgent.SSH_AGENT_SIGN_RESPONSE)
            self.assertEqual(len(self.read_prompts()), 1)

        # Forwarded agent (ssh -A) MUST still prompt even for approved deploy@web01!
        self.clear_prompts()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.connect(self.agent_sock)
            broker.send_msg(s, make_session_bind_ext(self.db01_hostkey, is_forwarding=True))
            self.assertEqual(broker.recv_msg(s), broker.FAILURE)
            broker.send_msg(s, make_hostbound_sign_request(self.login_key, self.web01_hostkey, user=b"deploy"))
            self.assertEqual(broker.recv_msg(s)[0], FakeUpstreamAgent.SSH_AGENT_SIGN_RESPONSE)
            self.assertEqual(len(self.read_prompts()), 1)
            self.assertIn("asked from db01", self.read_prompts()[0])

        # Revoke early via ssh-done
        done = self.secrets_call({"v": 1, "action": "ssh-done", "id": approval_id})
        self.assertTrue(done["ok"])
        done_again = self.secrets_call({"v": 1, "action": "ssh-done", "id": approval_id})
        self.assertFalse(done_again["ok"])

        # After revocation, deploy@web01 login prompts again
        self.clear_prompts()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.connect(self.agent_sock)
            broker.send_msg(s, make_hostbound_sign_request(self.login_key, self.web01_hostkey, user=b"deploy"))
            self.assertEqual(broker.recv_msg(s)[0], FakeUpstreamAgent.SSH_AGENT_SIGN_RESPONSE)
            self.assertEqual(len(self.read_prompts()), 1)

    def test_disabling_ssh_approvals_in_policy_stops_running_ones(self):
        resp = self.secrets_call({
            "v": 1,
            "action": "ssh-request",
            "hosts": ["deploy@web01"],
            "minutes": 10,
            "why": "maintenance",
        })
        self.assertTrue(resp["ok"])

        policy = json.loads(self.policy_path.read_text())
        policy["ssh_approval_max_minutes"] = 0
        self.write_policy(policy)

        ping = self.secrets_call({"v": 1, "action": "ping"})
        self.assertEqual(ping["approvals"], [])

        self.clear_prompts()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.connect(self.agent_sock)
            broker.send_msg(s, make_hostbound_sign_request(self.login_key, self.web01_hostkey, user=b"deploy"))
            self.assertEqual(broker.recv_msg(s)[0], FakeUpstreamAgent.SSH_AGENT_SIGN_RESPONSE)
            self.assertEqual(len(self.read_prompts()), 1)


if __name__ == "__main__":
    unittest.main()
