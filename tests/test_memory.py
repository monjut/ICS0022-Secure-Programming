"""Memory-handling checks: SecretBytes, wiping, body format, session hygiene,
no-echo input and process hardening."""
import contextlib
import copy
import gc
import io
import os
import pickle
import sys
import threading
import time
import types
import unittest
from unittest import mock

try:
    from helpers import FAST, PW, VaultTestCase, pw, secret_of
except ImportError:
    from tests.helpers import FAST, PW, VaultTestCase, pw, secret_of

from pwmanager import body as bodyfmt, crypto, secure, users, validation
from pwmanager.secure import SecretBytes

OWNER = "0123456789abcdef"


def zeroed(buf) -> bool:
    return bytes(buf) == bytes(len(buf))


class SecretBytesBehaviour(unittest.TestCase):
    def test_masked_in_every_text_form(self):
        s = SecretBytes(b"super-secret-value")
        forms = [repr(s), str(s), f"{s}", "%s" % s, "{}".format(s), f"{s!r}",
                 repr({"password": s}), repr([s]), repr((s,))]
        for text in forms:
            self.assertNotIn("super", text)
        self.assertIn("len=18", repr(s))

    def test_wipe_zeroes_the_buffer_and_blocks_access(self):
        s = SecretBytes(b"abc123")
        buf = s._buf
        s.wipe()
        self.assertTrue(zeroed(buf))
        self.assertEqual(len(s), 0)
        self.assertFalse(s)
        for fn in (s.reveal, s.reveal_bytes, s.reveal_text, s.copy):
            with self.assertRaises(ValueError):
                fn()

    def test_wipe_is_idempotent(self):
        s = SecretBytes(b"abc123")
        s.wipe()
        s.wipe()

    def test_context_manager_wipes(self):
        with SecretBytes(b"ctx-secret") as s:
            buf = s._buf
            self.assertEqual(s.reveal_text(), "ctx-secret")
        self.assertTrue(zeroed(buf))

    def test_garbage_collection_wipes(self):
        s = SecretBytes(b"gc-secret-bytes")
        buf = s._buf
        del s
        gc.collect()
        self.assertTrue(zeroed(buf))

    def test_cannot_be_pickled_or_copied_by_accident(self):
        s = SecretBytes(b"nope-nope")
        with self.assertRaises(TypeError):
            pickle.dumps(s)
        with self.assertRaises(TypeError):
            copy.copy(s)
        with self.assertRaises(TypeError):
            copy.deepcopy(s)
        with self.assertRaises(TypeError):
            copy.deepcopy({"password": s})

    def test_explicit_copy_is_independent(self):
        s = SecretBytes(b"original")
        c = s.copy()
        s.wipe()
        self.assertEqual(c.reveal_text(), "original")

    def test_constructor_copies_its_input(self):
        src = bytearray(b"orig")
        s = SecretBytes(src)
        src[:] = b"XXXX"
        self.assertEqual(s.reveal_text(), "orig")

    def test_adopt_takes_ownership_without_copying(self):
        buf = bytearray(b"xyz123")
        s = SecretBytes.adopt(buf)
        s.wipe()
        self.assertTrue(zeroed(buf))

    def test_equality_is_by_value_and_not_hashable(self):
        a, b, c = SecretBytes(b"same"), SecretBytes(b"same"), SecretBytes(b"diff")
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertNotEqual(a, b"same")
        with self.assertRaises(TypeError):
            hash(a)

    def test_reveal_view_is_read_only(self):
        s = SecretBytes(b"readonly")
        view = s.reveal()
        with self.assertRaises(TypeError):
            view[0] = 0
        view.release()


class WipeHelpers(unittest.TestCase):
    def test_wipe_ignores_unsupported_types(self):
        for value in (None, "text", b"bytes", 5):
            secure.wipe(value)  # must not raise

    def test_wipe_zeroes_bytearray(self):
        buf = bytearray(b"secret")
        secure.wipe(buf)
        self.assertTrue(zeroed(buf))

    @unittest.skipUnless(sys.implementation.name == "cpython", "CPython only")
    def test_wipe_bytes_zeroes_a_fresh_object(self):
        data = bytes(bytearray(b"fresh-secret-material"))
        self.assertTrue(secure.wipe_bytes(data))
        self.assertEqual(data, bytes(len(data)))

    def test_wipe_bytes_never_touches_cached_or_wrong_objects(self):
        for value in (b"", b"a", bytearray(b"ab"), "ab", None, 5):
            self.assertFalse(secure.wipe_bytes(value))
        self.assertEqual(b"a", bytes([97]))  # the cached one-byte object is intact

    @unittest.skipUnless(sys.implementation.name == "cpython", "CPython only")
    def test_wipe_bytes_refuses_when_layout_check_fails(self):
        data = bytes(bytearray(b"abcdefghijklmnop"))
        with mock.patch.object(secure, "_BYTES_PAYLOAD_OFFSET", secure._BYTES_PAYLOAD_OFFSET + 1):
            self.assertFalse(secure.wipe_bytes(data))
        self.assertEqual(data, b"abcdefghijklmnop")

    def test_own_bytes(self):
        original = b"abc"
        same, owned = secure.own_bytes(original)
        self.assertIs(same, original)
        self.assertFalse(owned)
        for value in (bytearray(b"abc"), memoryview(b"abc"), SecretBytes(b"abc")):
            copy_, owned = secure.own_bytes(value)
            self.assertEqual(copy_, b"abc")
            self.assertTrue(owned)

    def test_lock_pages_is_best_effort_and_never_raises(self):
        buf = bytearray(64)
        self.assertIsInstance(secure.lock_pages(buf), bool)
        self.assertIsInstance(secure.unlock_pages(buf), bool)
        self.assertFalse(secure.lock_pages(bytearray()))


class CryptoLayerMemory(unittest.TestCase):
    AAD = b"aad"

    def test_derive_kek_leaves_callers_buffers_intact(self):
        salt = crypto.random_salt()
        literal = b"caller-owned-password-bytes"  # a constant: wiping it would corrupt the module
        crypto.derive_kek(literal, salt, *FAST)
        self.assertEqual(literal, b"caller-owned-password-bytes")
        ba = bytearray(b"caller-owned-bytearray")
        crypto.derive_kek(ba, salt, *FAST)
        self.assertEqual(ba, bytearray(b"caller-owned-bytearray"))

    def test_encrypt_decrypt_round_trip_and_return_types(self):
        key = crypto.random_key()
        original_key = bytes(key)
        plain = bytearray(b"hello world, secret")
        nonce, ct = crypto.encrypt(key, plain, self.AAD)
        self.assertEqual(bytes(key), original_key)
        self.assertEqual(plain, bytearray(b"hello world, secret"))
        out = crypto.decrypt(key, nonce, ct, self.AAD)
        self.assertIsInstance(out, bytearray)
        self.assertEqual(out, bytearray(b"hello world, secret"))

    def test_decrypt_fails_closed_on_wrong_key_aad_or_ciphertext(self):
        key = crypto.random_key()
        nonce, ct = crypto.encrypt(key, b"hello world!", self.AAD)
        for args in ((crypto.random_key(), nonce, ct, self.AAD), (key, nonce, ct, b"other"),
                     (key, nonce, ct[:-1] + bytes([ct[-1] ^ 1]), self.AAD)):
            with self.assertRaises(crypto.CryptoError):
                crypto.decrypt(*args)

    def test_nonces_are_never_reused(self):
        key = crypto.random_key()
        nonces = {crypto.encrypt(key, b"same plaintext", self.AAD)[0] for _ in range(200)}
        self.assertEqual(len(nonces), 200)


class BodyFormat(unittest.TestCase):
    @staticmethod
    def entry(i, password=b"pw", **over):
        e = {"id": f"{i:016x}", "name": f"n{i}", "username": "u", "url": "", "notes": "", "tags": ["t"],
             "created": "c", "modified": "m", "owner": OWNER, "password": SecretBytes(password)}
        e.update(over)
        return e

    def test_round_trip(self):
        entries = [self.entry(1, b"first"), self.entry(2, "päss✓".encode()), self.entry(3, b"x" * 1024)]
        buf = bodyfmt.encode_body(entries, 7, OWNER)
        got, counter, owner = bodyfmt.decode_body(buf)
        self.assertEqual((counter, owner), (7, OWNER))
        self.assertEqual([g["name"] for g in got], ["n1", "n2", "n3"])
        self.assertEqual([g["password"].reveal_bytes() for g in got],
                         [b"first", "päss✓".encode(), b"x" * 1024])
        self.assertEqual(got[0]["tags"], ["t"])

    def test_empty(self):
        got, counter, owner = bodyfmt.decode_body(bodyfmt.encode_body([], 0, OWNER))
        self.assertEqual((got, counter, owner), ([], 0, OWNER))

    def test_metadata_contains_no_passwords(self):
        buf = bodyfmt.encode_body([self.entry(1, b"needle-password")], 1, OWNER)
        meta_len = int.from_bytes(buf[4:8], "big")
        self.assertNotIn(b"needle-password", bytes(buf[8:8 + meta_len]))
        self.assertIn(b"needle-password", bytes(buf))  # but it is in the secret section

    def test_every_truncation_is_rejected(self):
        buf = bodyfmt.encode_body([self.entry(1, b"aaa"), self.entry(2, b"bbb")], 1, OWNER)
        for cut in range(len(buf)):
            with self.assertRaises(bodyfmt.BodyError, msg=f"cut at {cut}"):
                bodyfmt.decode_body(bytearray(buf[:cut]))

    def test_trailing_data_and_bad_magic_rejected(self):
        buf = bodyfmt.encode_body([self.entry(1)], 1, OWNER)
        with self.assertRaises(bodyfmt.BodyError):
            bodyfmt.decode_body(buf + b"\x00")
        bad = bytearray(buf)
        bad[0] = ord("X")
        with self.assertRaises(bodyfmt.BodyError):
            bodyfmt.decode_body(bad)

    def test_structural_attacks_rejected(self):
        cases = {
            "owner mismatch": [self.entry(1, owner="f" * 16)],
            "duplicate id": [self.entry(1), self.entry(2, id=f"{1:016x}")],
            "bad id": [self.entry(1, id="not-hex")],
            "non-str field": [self.entry(1, name=5)],
        }
        for label, entries in cases.items():
            try:
                buf = bodyfmt.encode_body(entries, 1, OWNER)
            except Exception:
                continue  # cannot even be encoded: also fine
            with self.assertRaises(bodyfmt.BodyError, msg=label):
                bodyfmt.decode_body(buf)

    def test_declared_lengths_are_bounded(self):
        buf = bodyfmt.encode_body([self.entry(1, b"abc")], 1, OWNER)
        meta_len = int.from_bytes(buf[4:8], "big")
        huge_meta = bytearray(buf)
        huge_meta[4:8] = (2 ** 32 - 1).to_bytes(4, "big")
        with self.assertRaises(bodyfmt.BodyError):
            bodyfmt.decode_body(huge_meta)
        huge_pw = bytearray(buf)
        pos = 8 + meta_len
        huge_pw[pos:pos + 2] = (65535).to_bytes(2, "big")
        with self.assertRaises(bodyfmt.BodyError):
            bodyfmt.decode_body(huge_pw)

    def test_legacy_json_body_is_still_readable(self):
        legacy = bytearray(
            b'{"entries":[{"id":"aaaaaaaaaaaaaaaa","name":"Old","username":"u","password":"oldpass",'
            b'"url":"","notes":"","tags":[],"created":"c","modified":"m"}],"counter":3}')
        got, counter, owner = bodyfmt.decode_body(legacy)
        self.assertEqual((len(got), counter, owner), (1, 3, None))
        self.assertEqual(got[0]["password"].reveal_text(), "oldpass")
        for bad in (b"{", b'{"entries":[],"counter":"x"}', b'{"entries":[{}],"counter":1}', b"[]", b"garbage"):
            with self.assertRaises(bodyfmt.BodyError, msg=bad):
                bodyfmt.decode_body(bytearray(bad))

    def test_partial_secrets_are_wiped_when_decoding_fails(self):
        made = []

        class Recording(SecretBytes):
            __slots__ = ()

            def __init__(self, data=b""):
                super().__init__(data)
                made.append(self)

        buf = bodyfmt.encode_body([self.entry(1, b"first-secret"), self.entry(2, b"second-secret")], 1, OWNER)
        truncated = bytearray(buf[:-3])  # second password is cut short
        with mock.patch("pwmanager.body.SecretBytes", Recording):
            with self.assertRaises(bodyfmt.BodyError):
                bodyfmt.decode_body(truncated)
        self.assertEqual(len(made), 1)
        self.assertTrue(made[0]._wiped)


class SessionMemory(VaultTestCase):
    def setUp(self):
        super().setUp()
        self.s = self.make()
        self.s.add_entry("A", "u", "secret-one")
        self.s.add_entry("B", "u", "secret-two")

    def test_lock_zeroes_every_secret_and_the_key(self):
        bufs = [e["password"]._buf for e in self.s._entries]
        vk = self.s._vk
        self.s.lock()
        self.assertTrue(all(zeroed(b) for b in bufs))
        self.assertTrue(zeroed(vk))
        self.assertEqual(self.s._entries, [])

    def test_passwords_are_held_as_secretbytes_never_as_str(self):
        for e in self.s._entries:
            self.assertIsInstance(e["password"], SecretBytes)
            for value in e.values():
                if isinstance(value, str):
                    self.assertNotIn("secret-", value)

    def test_get_entry_returns_an_independent_copy(self):
        e = self.s.get_entry("A")
        self.assertNotIn("secret-one", repr(e))
        e["password"].wipe()
        self.assertEqual(secret_of(self.s, "A"), "secret-one")

    def test_delete_wipes_the_removed_password(self):
        target = next(e for e in self.s._entries if e["name"] == "A")["password"]._buf
        self.s.delete_entry("A")
        self.assertTrue(zeroed(target))

    def test_update_wipes_the_replaced_password(self):
        old = next(e for e in self.s._entries if e["name"] == "A")["password"]._buf
        self.s.update_entry("A", password="brand-new")
        self.assertTrue(zeroed(old))
        self.assertEqual(secret_of(self.s, "A"), "brand-new")

    def test_failed_save_wipes_the_new_secret_and_restores_the_old_state(self):
        created = []
        real = validation.password_secret

        def recording(*args, **kwargs):
            secret = real(*args, **kwargs)
            created.append(secret._buf)
            return secret

        with mock.patch("pwmanager.users.validation.password_secret", recording):
            with mock.patch("pwmanager.storage.os.replace", side_effect=OSError("boom")):
                with self.assertRaises(OSError):
                    self.s.add_entry("C", "u", "never-saved-secret")
                with self.assertRaises(OSError):
                    self.s.update_entry("A", password="never-saved-either")
        self.assertEqual(len(created), 2)
        self.assertTrue(all(zeroed(b) for b in created))
        self.assertEqual(secret_of(self.s, "A"), "secret-one")  # old secret restored
        self.assertEqual([r["name"] for r in self.s.list_entries()], ["A", "B"])

    def test_failed_delete_keeps_the_record_and_its_secret(self):
        with mock.patch("pwmanager.storage.os.replace", side_effect=OSError("boom")):
            with self.assertRaises(OSError):
                self.s.delete_entry("A")
        self.assertEqual(secret_of(self.s, "A"), "secret-one")

    def test_collected_session_wipes_without_an_explicit_lock(self):
        bufs = [e["password"]._buf for e in self.s._entries]
        vk = self.s._vk
        del self.s
        gc.collect()
        self.assertTrue(zeroed(vk))
        self.assertTrue(all(zeroed(b) for b in bufs))

    def test_plaintext_body_buffer_is_wiped_after_every_save(self):
        recorded = []
        real = bodyfmt.encode_body

        def recording(*args):
            buf = real(*args)
            recorded.append(buf)
            return buf

        with mock.patch("pwmanager.users.bodyfmt.encode_body", recording):
            self.s.add_entry("C", "u", "another-secret")
            self.s.change_password(pw(), pw("a brand new passphrase 99"))
        self.assertEqual(len(recorded), 2)
        self.assertTrue(all(zeroed(b) for b in recorded))

    def test_decrypted_body_buffer_is_wiped_after_unlock(self):
        self.s.lock()
        outputs = []
        real = crypto.decrypt

        def recording(*args):
            out = real(*args)
            outputs.append(out)
            return out

        with mock.patch("pwmanager.users.crypto.decrypt", recording):
            session = self.unlock()
        vault_key, plain = outputs
        self.assertFalse(zeroed(vault_key))  # the session still needs it
        self.assertTrue(zeroed(plain))       # the decrypted body is gone
        self.assertEqual(vault_key, session._vk)

    def test_failed_unlock_wipes_everything_it_created(self):
        self.s.lock()
        outputs = []
        real = crypto.decrypt

        def recording(*args):
            out = real(*args)
            outputs.append(out)
            return out

        with mock.patch("pwmanager.users.crypto.decrypt", recording):
            with mock.patch("pwmanager.users.bodyfmt.decode_body", side_effect=bodyfmt.BodyError("x")):
                with self.assertRaises(users.UnlockError):
                    self.unlock()
        self.assertTrue(all(zeroed(o) for o in outputs))  # vault key and body, both wiped


@unittest.skipUnless(hasattr(os, "openpty") and sys.platform != "win32", "needs a POSIX terminal")
class ReadSecretOnATerminal(unittest.TestCase):
    def setUp(self):
        import termios

        self.termios = termios
        self.master, self.slave = os.openpty()
        self.addCleanup(os.close, self.master)
        self.addCleanup(os.close, self.slave)
        self.fake_stdin = types.SimpleNamespace(fileno=lambda: self.slave, isatty=lambda: True)

    def read(self, data: bytes, **kwargs):
        result = {}

        def run():
            try:
                result["value"] = secure.read_secret("pw: ", **kwargs)
            except BaseException as exc:  # noqa: BLE001 - reported to the test below
                result["error"] = exc

        with mock.patch.object(sys, "stdin", self.fake_stdin), contextlib.redirect_stderr(io.StringIO()):
            thread = threading.Thread(target=run, daemon=True)
            thread.start()
            deadline = time.time() + 5
            while time.time() < deadline:  # wait until the function has switched echo off
                if not self.termios.tcgetattr(self.slave)[3] & self.termios.ECHO:
                    break
                time.sleep(0.005)
            else:
                self.fail("echo was never disabled")
            os.write(self.master, data)
            thread.join(5)
        self.assertFalse(thread.is_alive(), "read_secret did not return")
        return result

    def test_returns_a_bytearray_without_echo_and_restores_the_terminal(self):
        result = self.read(b"s3cr3t pass \xc3\xa4\n")
        self.assertIsInstance(result["value"], bytearray)
        self.assertEqual(result["value"], bytearray(b"s3cr3t pass \xc3\xa4"))
        ready, _, _ = __import__("select").select([self.master], [], [], 0.2)
        echoed = os.read(self.master, 1024) if ready else b""
        self.assertNotIn(b"s3cr3t", echoed)
        self.assertTrue(self.termios.tcgetattr(self.slave)[3] & self.termios.ECHO)  # restored

    def test_end_of_input_on_an_empty_line(self):
        result = self.read(b"\x04")
        self.assertIsInstance(result["error"], EOFError)

    def test_overlong_input_is_rejected_not_truncated(self):
        result = self.read(b"abcdefghij\n", max_len=4)
        self.assertIsInstance(result["error"], ValueError)
        self.assertTrue(self.termios.tcgetattr(self.slave)[3] & self.termios.ECHO)

    def test_empty_line_gives_an_empty_secret(self):
        self.assertEqual(self.read(b"\n")["value"], bytearray())


class ReadSecretFallback(unittest.TestCase):
    def test_non_terminal_input_falls_back_to_getpass_and_still_returns_a_bytearray(self):
        broken_stdin = types.SimpleNamespace(
            fileno=lambda: (_ for _ in ()).throw(io.UnsupportedOperation("no fileno")))
        with mock.patch.object(sys, "stdin", broken_stdin), \
                mock.patch("getpass.getpass", return_value="typed-secret") as getpass:
            result = secure.read_secret("pw: ")
        getpass.assert_called_once()
        self.assertIsInstance(result, bytearray)
        self.assertEqual(result, bytearray(b"typed-secret"))


class Hardening(unittest.TestCase):
    def test_private_umask_and_no_core_dumps(self):
        old = os.umask(0o022)
        try:
            applied = secure.harden_process()
            current = os.umask(old)
            self.assertEqual(current, 0o077)
            self.assertIn("umask", applied)
        finally:
            os.umask(old)
        if "no_core_dumps" in applied:
            import resource

            self.assertEqual(resource.getrlimit(resource.RLIMIT_CORE), (0, 0))


if __name__ == "__main__":
    unittest.main()
