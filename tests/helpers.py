"""Shared test helpers."""
import base64
import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest import mock

from pwmanager import audit, cli, crypto, users

PW = "correct horse battery 42"
FAST = (crypto.MIN_M_KIB, crypto.MIN_T, crypto.MIN_P)  # keep the suite quick


def pw(text: str = PW) -> bytearray:
    return bytearray(text.encode())


def edit_file(path, fn):
    with open(path) as f:
        doc = json.load(f)
    fn(doc)
    with open(path, "w") as f:
        json.dump(doc, f)


def flip(b64: str) -> str:
    raw = bytearray(base64.b64decode(b64))
    raw[0] ^= 1
    return base64.b64encode(bytes(raw)).decode()


def read_bytes(path) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def secret_of(session, ref) -> str:
    """Plaintext password of an entry (for assertions only)."""
    with session.get_entry(ref)["password"] as secret:
        return secret.reveal_text()


class VaultTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.addCleanup(audit.close)
        self.path = os.path.join(self._tmp.name, "vault", "vault.pwm")
        self.log = os.path.join(self._tmp.name, "log", "audit.log")

    def make(self, **kw):
        return users.create_vault(self.path, pw(), kdf=FAST, **kw)

    def unlock(self, password=PW, **kw):
        return users.unlock(self.path, pw(password), **kw)

    def read_log(self) -> str:
        audit.close()  # flush and release
        if not os.path.exists(self.log):
            return ""
        with open(self.log, encoding="utf-8") as f:
            return f.read()

    def run_cli(self, argv, secrets=(), lines=None):
        """Run the CLI in-process. ``secrets`` feed the no-echo prompts in order;
        ``lines`` feed the shell's command prompt."""
        queue = [bytearray(s.encode()) for s in secrets]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch("pwmanager.cli.read_secret",
                                           side_effect=lambda prompt: queue.pop(0)))
            stack.enter_context(mock.patch("pwmanager.users.time.sleep"))
            if lines is not None:
                it = iter(lines)
                stack.enter_context(mock.patch("pwmanager.cli.read_line",
                                               side_effect=lambda prompt, timeout: next(it)))
            stack.enter_context(contextlib.redirect_stdout(out))
            stack.enter_context(contextlib.redirect_stderr(err))
            code = cli.main(["--vault", self.path, "--log", self.log] + list(argv))
        return code, out.getvalue(), err.getvalue()
