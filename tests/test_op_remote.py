import base64
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
OP_REMOTE = REPO_ROOT / "remote" / "op-remote"
GIT_SSH_SIGN = REPO_ROOT / "remote" / "git-ssh-sign"

sys.path.insert(0, str(REPO_ROOT))
from tests.test_broker import FakeUpstreamAgent, make_ed25519_blob  # noqa: E402


class OpRemoteIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory(prefix="opr-")
        self.base = Path(self.tmpdir.name)

        self.login_key = make_ed25519_blob(b"L")
        self.web01_hostkey = make_ed25519_blob(b"1")

        self.upstream_sock = str(self.base / "upstream.sock")
        self.upstream = FakeUpstreamAgent(self.upstream_sock, [(self.login_key, "devbox-ssh")])

        self.approver_log = self.base / "prompts.log"
        self.approver = self.base / "mock-approver"
        self.approver.write_text(
            f"#!{sys.executable}\n"
            "import pathlib, sys\n"
            f"with pathlib.Path({str(self.approver_log)!r}).open('a') as f:\n"
            "    f.write(sys.argv[1] + '\\n')\n"
            "sys.exit(0)\n"
        )
        self.approver.chmod(0o755)

        self.mock_op = self.base / "mock-op"
        self.mock_op.write_text(
            f"#!{sys.executable}\n"
            "import sys\n"
            "ref = sys.argv[-1]\n"
            "secrets = {\n"
            "    'op://Dev/API/token': 'tok-123',\n"
            "    'op://Dev/DB/pass': 'db-456',\n"
            "}\n"
            "if ref in secrets:\n"
            "    sys.stdout.write(secrets[ref])\n"
            "    sys.exit(0)\n"
            "if ref.startswith('op://Dev/LongSecretItem'):\n"
            "    sys.stdout.write('val-' + ref.rsplit('/', 1)[-1])\n"
            "    sys.exit(0)\n"
            "sys.stderr.write('not found\\n')\n"
            "sys.exit(1)\n"
        )
        self.mock_op.chmod(0o755)

        (self.base / "policy.json").write_text(json.dumps({
            "host_label": "devbox",
            "op_path": str(self.mock_op),
            "allowed_vaults": ["Dev"],
            "ssh_keys": ["devbox-ssh"],
            "approval_cache_seconds": 0,
            "ssh_approval_max_minutes": 30,
            "approval_timeout_seconds": 10,
        }))
        (self.base / "known_hosts").write_text(
            f"web01 ssh-ed25519 {base64.b64encode(self.web01_hostkey).decode()}\n"
        )

        env = os.environ.copy()
        env["OP_BROKER_DIR"] = str(self.base)
        env["OP_BROKER_APPROVER"] = str(self.approver)
        env["OP_BROKER_UPSTREAM_AGENT"] = self.upstream_sock
        env["OP_BROKER_SSH_CONFIG"] = str(self.base / "no-ssh-config")
        env["OP_BROKER_SSH_KNOWN_HOSTS"] = str(self.base / "no-ssh-known-hosts")

        self.proc = subprocess.Popen(
            [sys.executable, str(REPO_ROOT / "broker.py")],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.time() + 5
        while time.time() < deadline:
            if (self.base / "secrets.sock").exists() and (self.base / "agent.sock").exists():
                break
            time.sleep(0.05)
        else:
            self.fail("broker sockets did not appear in time")

        # Mimic the remote host symlink name (`ssh-agent.sock` -> `agent.sock`)
        os.symlink(self.base / "agent.sock", self.base / "ssh-agent.sock")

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

    def run_cli(self, *args, input_text=None, extra_env=None):
        env = os.environ.copy()
        env["OP_BROKER_DIR"] = str(self.base)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, str(OP_REMOTE), *args],
            input=input_text,
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
        )

    def test_help_and_unsupported_command(self):
        r = self.run_cli("--help")
        self.assertEqual(r.returncode, 0)
        self.assertIn("op read", r.stdout)

        r = self.run_cli("signin")
        self.assertEqual(r.returncode, 2)
        self.assertIn("not supported", r.stderr)

    def test_status(self):
        r = self.run_cli("status")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("secrets: OK, Mac broker reachable (host label: devbox)", r.stdout)
        self.assertIn("ssh agent: OK", r.stdout)

    def test_read_stdout_no_newline_outfile_and_refuses_symlink(self):
        r = self.run_cli("read", "--reason", "unit test", "op://Dev/API/token")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, "tok-123\n")

        r = self.run_cli("read", "-n", "op://Dev/API/token")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, "tok-123")

        out = self.base / "secret.txt"
        r = self.run_cli("read", "-o", str(out), "op://Dev/API/token")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(out.read_text(), "tok-123")
        self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o600)

        # -o must refuse to follow symlinks (O_NOFOLLOW)
        target = self.base / "target.txt"
        target.write_text("original")
        link = self.base / "link.txt"
        os.symlink(target, link)
        r = self.run_cli("read", "-o", str(link), "op://Dev/API/token")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(target.read_text(), "original")

    def test_run_batches_env_refs_and_chunks_large_sets(self):
        env_file = self.base / ".env"
        env_file.write_text(
            "# comment\n"
            "API_TOKEN=op://Dev/API/token\n"
            "export DB_PASS='op://Dev/DB/pass'\n"
            "PLAIN=hello\n"
        )
        r = self.run_cli(
            "run", "--env-file", str(env_file), "--reason", "run suite", "--",
            sys.executable, "-c",
            "import os; print(os.environ['API_TOKEN'], os.environ['DB_PASS'], os.environ['PLAIN'])",
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "tok-123 db-456 hello")
        self.assertEqual(len(self.approver_log.read_text().splitlines()), 1)

        # Large .env exceeding single-prompt text budget splits cleanly so EVERY ref is shown!
        self.approver_log.unlink()
        big_env = self.base / ".env.big"
        refs = [f"op://Dev/LongSecretItemNameForTestingBatching{i:02d}/f{i}" for i in range(8)]
        big_env.write_text("\n".join(f"K{i}={ref}" for i, ref in enumerate(refs)) + "\n")
        r2 = self.run_cli(
            "run", "--env-file", str(big_env), "--reason", "big batch", "--",
            sys.executable, "-c",
            "import os; print(','.join(os.environ[f'K{i}'] for i in range(8)))",
        )
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertEqual(r2.stdout.strip(), ",".join(f"val-f{i}" for i in range(8)))
        prompts = self.approver_log.read_text().splitlines()
        self.assertGreaterEqual(len(prompts), 2)
        all_prompt_text = "\n".join(prompts)
        for ref in refs:
            self.assertIn(ref, all_prompt_text)

    def test_inject_stdin_and_file(self):
        r = self.run_cli(
            "inject", "--reason", "render config",
            input_text="token={{ op://Dev/API/token }}\npass={{op://Dev/DB/pass}}\n",
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, "token=tok-123\npass=db-456\n")

        tpl = self.base / "in.tpl"
        out = self.base / "out.yml"
        tpl.write_text("k: {{ op://Dev/API/token }}\n")
        r = self.run_cli("inject", "-i", str(tpl), "-o", str(out))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(out.read_text(), "k: tok-123\n")
        self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o600)

    def test_ssh_request_user_resolution_status_and_done(self):
        # Explicit user@host
        r = self.run_cli(
            "ssh-request", "--reason", "Deploy service", "--minutes", "5",
            "--key", "devbox-ssh", "deploy@web01",
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Approved for 5 min (key: devbox-ssh): deploy@web01", r.stdout)
        approval_id = r.stdout.strip().split()[-1]

        st = self.run_cli("status")
        self.assertEqual(st.returncode, 0, st.stderr)
        self.assertIn(f"ssh approval {approval_id}: deploy@web01 (key: devbox-ssh)", st.stdout)

        done = self.run_cli("ssh-done", approval_id)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(f"Ended SSH approval {approval_id}", done.stdout)

        # Bare host auto-resolves user via `ssh -G` (or local user fallback)
        r2 = self.run_cli("ssh-request", "--reason", "Quick check", "--minutes", "5", "web01")
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertIn("@web01", r2.stdout)

    def test_unreachable_broker(self):
        r = self.run_cli(
            "status",
            extra_env={"OP_REMOTE_SOCK": str(self.base / "missing.sock")},
        )
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("can't reach the Mac broker", r.stderr)

    def test_git_ssh_sign_sets_socket(self):
        fake_bin = self.base / "fakebin"
        fake_bin.mkdir()
        fake_keygen = fake_bin / "ssh-keygen"
        fake_keygen.write_text(
            "#!/bin/sh\n"
            "printf '%s|%s\\n' \"$SSH_AUTH_SOCK\" \"$*\"\n"
        )
        fake_keygen.chmod(0o755)
        env = os.environ.copy()
        env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
        env["OP_BROKER_DIR"] = str(self.base)
        r = subprocess.run(
            ["sh", str(GIT_SSH_SIGN), "-Y", "sign", "-n", "git"],
            capture_output=True,
            text=True,
            env=env,
            timeout=5,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), f"{self.base / 'ssh-agent.sock'}|-Y sign -n git")

    def test_install_remote_local_mode(self):
        install_bin = self.base / "installed-bin"
        install_broker = self.base / "installed-broker"
        r = subprocess.run(
            [
                "bash",
                str(REPO_ROOT / "scripts" / "install-remote.sh"),
                "--local",
                "--bin-dir", str(install_bin),
                "--broker-dir", str(install_broker),
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue((install_bin / "op-remote").is_file())
        self.assertTrue((install_bin / "git-ssh-sign").is_file())
        self.assertTrue((install_bin / "op").is_symlink())
        self.assertEqual(os.readlink(install_bin / "op"), "op-remote")
        self.assertEqual(stat.S_IMODE(os.stat(install_broker).st_mode), 0o700)

        # Does not overwrite a real (non-symlink) `op` binary unless --force is passed
        (install_bin / "op").unlink()
        (install_bin / "op").write_text("#!/bin/sh\necho real-op\n")
        (install_bin / "op").chmod(0o755)
        r2 = subprocess.run(
            [
                "bash",
                str(REPO_ROOT / "scripts" / "install-remote.sh"),
                "--local",
                "--bin-dir", str(install_bin),
                "--broker-dir", str(install_broker),
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(r2.returncode, 0)
        self.assertFalse((install_bin / "op").is_symlink())
        self.assertIn("not a symlink", r2.stderr)


if __name__ == "__main__":
    unittest.main()
