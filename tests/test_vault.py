"""Vault behaviour: round trip, encryption at rest, authentication, tampering,
session lifecycle and the CLI never printing passwords.
Run with: python -m unittest discover -s tests -v"""
import json
import os
import unittest
from unittest import mock

try:
    from helpers import FAST, PW, VaultTestCase, edit_file, flip, pw, read_bytes, secret_of
except ImportError:  # run as a package: python -m unittest discover
    from tests.helpers import FAST, PW, VaultTestCase, edit_file, flip, pw, read_bytes, secret_of

from pwmanager import crypto, storage, users


class RoundTrip(VaultTestCase):
    def test_create_add_reopen(self):
        s = self.make()
        s.add_entry("GitHub", "alice", "s3cret-pass!", url="https://github.com", tags=["dev"])
        s.lock()
        s2 = self.unlock()
        e = s2.get_entry("github")  # case-insensitive
        with e["password"] as secret:
            self.assertEqual(secret.reveal_text(), "s3cret-pass!")
        self.assertEqual((e["username"], e["tags"]), ("alice", ["dev"]))

    def test_list_never_contains_passwords(self):
        s = self.make()
        s.add_entry("A", "u", "topsecretvalue")
        rows = s.list_entries()
        self.assertEqual(len(rows), 1)
        self.assertNotIn("password", rows[0])
        self.assertNotIn("topsecretvalue", json.dumps(rows))

    def test_update_and_delete(self):
        s = self.make()
        s.add_entry("A", "u", "p1")
        s.update_entry("A", password="p2")
        self.assertEqual(secret_of(self.unlock(), "A"), "p2")
        s.delete_entry("A")
        with self.assertRaises(users.EntryError):
            self.unlock().get_entry("A")

    def test_duplicate_name_rejected(self):
        s = self.make()
        s.add_entry("A", "u", "p")
        with self.assertRaises(users.EntryError):
            s.add_entry("a", "u", "p")

    def test_many_entries_survive_reopen(self):
        s = self.make()
        for i in range(25):
            s.add_entry(f"site{i}", f"user{i}", f"pass-{i}-value")
        s.lock()
        s2 = self.unlock()
        self.assertEqual(len(s2.list_entries()), 25)
        self.assertEqual(secret_of(s2, "site17"), "pass-17-value")


class AtRest(VaultTestCase):
    def test_file_contains_no_plaintext(self):
        s = self.make()
        s.add_entry("UniqueSiteName", "unique_user_name", "unique-password-value", notes="unique note text")
        raw = read_bytes(self.path)
        for needle in (b"UniqueSiteName", b"unique_user_name", b"unique-password-value", b"unique note text"):
            self.assertNotIn(needle, raw)

    def test_fresh_nonce_each_save(self):
        s = self.make()
        s.add_entry("A", "u", "p")
        n1 = storage.read_vault(self.path).body_nonce
        s.add_entry("B", "u", "p")
        n2 = storage.read_vault(self.path).body_nonce
        self.assertNotEqual(n1, n2)

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_permissions(self):
        self.make()
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(os.path.dirname(self.path)).st_mode & 0o777, 0o700)

    def test_backup_written_on_second_save(self):
        s = self.make()
        s.add_entry("A", "u", "p")
        self.assertTrue(os.path.exists(self.path + ".bak"))
        storage.parse(read_bytes(self.path + ".bak"))  # still a valid vault file

    def test_failed_write_keeps_old_file_and_memory_state(self):
        s = self.make()
        s.add_entry("A", "u", "p")
        before = read_bytes(self.path)
        with mock.patch("pwmanager.storage.os.replace", side_effect=OSError("boom")):
            with self.assertRaises(OSError):
                s.add_entry("B", "u", "p")
        self.assertEqual(read_bytes(self.path), before)
        self.assertEqual([e["name"] for e in s.list_entries()], ["A"])
        self.assertEqual(secret_of(s, "A"), "p")  # secrets restored after rollback
        leftovers = [f for f in os.listdir(os.path.dirname(self.path)) if f.endswith(".tmp")]
        self.assertEqual(leftovers, [])

    def test_refuses_to_overwrite_existing_vault(self):
        self.make()
        with self.assertRaises(users.VaultExistsError):
            users.create_vault(self.path, pw(), kdf=FAST)


class Authentication(VaultTestCase):
    def test_wrong_password(self):
        self.make()
        with self.assertRaises(users.UnlockError):
            self.unlock("this is not the password")

    def test_empty_and_huge_password_fail_closed(self):
        self.make()
        for bad in ("", "x" * 5000):
            with self.assertRaises(users.UnlockError):
                self.unlock(bad)

    def test_missing_file_is_distinct_for_cli_hint(self):
        with self.assertRaises(FileNotFoundError):
            self.unlock()

    def test_weak_passwords_rejected(self):
        for bad in ("short", "aaaaaaaaaaaaaaaa", "password123", "correcthorsebatterystaple",
                    "has\ncontrol chars in it", "x" * 1025):
            with self.assertRaises(users.WeakPasswordError, msg=bad[:10]):
                users.create_vault(self.path, pw(bad), kdf=FAST)
        self.assertFalse(os.path.exists(self.path))

    def test_invalid_utf8_master_password_rejected(self):
        with self.assertRaises(users.WeakPasswordError):
            users.create_vault(self.path, bytearray(b"\xff\xfe valid length though 12345"), kdf=FAST)

    def test_password_buffer_is_wiped(self):
        buf = pw()
        users.create_vault(self.path, buf, kdf=FAST)
        self.assertEqual(bytes(buf), bytes(len(buf)))
        buf2 = pw()
        users.unlock(self.path, buf2)
        self.assertEqual(bytes(buf2), bytes(len(buf2)))

    def test_password_buffer_is_wiped_on_failure_too(self):
        self.make()
        bad = pw("this is not the password")
        with self.assertRaises(users.UnlockError):
            users.unlock(self.path, bad)
        self.assertEqual(bytes(bad), bytes(len(bad)))
        weak = pw("short")
        with self.assertRaises(users.WeakPasswordError):
            users.create_vault(self.path + "2", weak, kdf=FAST)
        self.assertEqual(bytes(weak), bytes(len(weak)))

    def test_backoff_between_failed_attempts(self):
        self.make()
        sleeps = []
        u = users.Unlocker(self.path, sleep=sleeps.append)
        for _ in range(2):
            with self.assertRaises(users.UnlockError):
                u.unlock(pw("wrong wrong wrong"))
        u.unlock(pw())
        self.assertEqual(sleeps, [1, 2])
        self.assertEqual(u.failures, 0)

    def test_backoff_is_capped(self):
        self.make()
        sleeps = []
        u = users.Unlocker(self.path, sleep=sleeps.append)
        u.failures = 50
        u.unlock(pw())
        self.assertEqual(sleeps, [users.MAX_BACKOFF_S])


class Tamper(VaultTestCase):
    """Every modification must fail closed with the same generic error."""

    def setUp(self):
        super().setUp()
        s = self.make()
        s.add_entry("A", "u", "p")
        s.lock()

    def assert_fails(self, fn):
        edit_file(self.path, fn)
        os.chmod(self.path, 0o600)
        with self.assertRaises(users.UnlockError):
            self.unlock()

    def test_flip_salt(self):
        self.assert_fails(lambda d: d["kdf"].__setitem__("salt", flip(d["kdf"]["salt"])))

    def test_flip_wrapped_nonce(self):
        self.assert_fails(lambda d: d["wrapped_key"].__setitem__("nonce", flip(d["wrapped_key"]["nonce"])))

    def test_flip_wrapped_ct(self):
        self.assert_fails(lambda d: d["wrapped_key"].__setitem__("ct", flip(d["wrapped_key"]["ct"])))

    def test_flip_body_nonce(self):
        self.assert_fails(lambda d: d["body"].__setitem__("nonce", flip(d["body"]["nonce"])))

    def test_flip_body_ct(self):
        self.assert_fails(lambda d: d["body"].__setitem__("ct", flip(d["body"]["ct"])))

    def test_change_kdf_time_cost(self):
        self.assert_fails(lambda d: d["kdf"].__setitem__("t", d["kdf"]["t"] + 1))

    def test_downgrade_below_minimum(self):
        self.assert_fails(lambda d: d["kdf"].__setitem__("m_kib", 1024))

    def test_absurd_memory_cost_rejected(self):
        self.assert_fails(lambda d: d["kdf"].__setitem__("m_kib", 1 << 30))

    def test_bad_version_and_magic(self):
        self.assert_fails(lambda d: d.__setitem__("version", 2))
        self.assert_fails(lambda d: d.__setitem__("magic", "NOPE"))

    def test_extra_or_missing_fields(self):
        self.assert_fails(lambda d: d.__setitem__("extra", 1))

    def test_garbage_file(self):
        with open(self.path, "wb") as f:
            f.write(b"\x00\xff not json")
        os.chmod(self.path, 0o600)
        with self.assertRaises(users.UnlockError):
            self.unlock()

    def test_truncated_file(self):
        raw = read_bytes(self.path)
        with open(self.path, "wb") as f:
            f.write(raw[: len(raw) // 2])
        os.chmod(self.path, 0o600)
        with self.assertRaises(users.UnlockError):
            self.unlock()

    def test_error_text_identical_for_wrong_password_and_corruption(self):
        with self.assertRaises(users.UnlockError) as wrong:
            self.unlock("this is not the password")
        edit_file(self.path, lambda d: d["body"].__setitem__("ct", flip(d["body"]["ct"])))
        os.chmod(self.path, 0o600)
        with self.assertRaises(users.UnlockError) as corrupt:
            self.unlock()
        self.assertEqual(str(wrong.exception), str(corrupt.exception))


class SessionLifecycle(VaultTestCase):
    def test_lock_wipes_key_and_blocks_access(self):
        s = self.make()
        s.add_entry("A", "u", "p")
        vk = s._vk
        s.lock()
        self.assertEqual(bytes(vk), bytes(len(vk)))
        self.assertTrue(s.locked)
        with self.assertRaises(users.SessionLocked):
            s.list_entries()
        with self.assertRaises(users.SessionLocked):
            s.add_entry("B", "u", "p")

    def test_idle_timeout_locks(self):
        now = [0.0]
        s = self.make(idle_timeout=10, clock=lambda: now[0])
        s.add_entry("A", "u", "p")
        now[0] = 5
        s.list_entries()  # activity resets the timer
        now[0] = 14
        s.list_entries()
        now[0] = 100
        with self.assertRaises(users.SessionLocked):
            s.list_entries()

    def test_change_master_password(self):
        s = self.make()
        s.add_entry("A", "u", "keepme")
        s.change_password(pw(), pw("a brand new passphrase 99"))
        with self.assertRaises(users.UnlockError):
            self.unlock()
        self.assertEqual(secret_of(self.unlock("a brand new passphrase 99"), "A"), "keepme")

    def test_change_master_password_checks_old_and_strength(self):
        s = self.make()
        with self.assertRaises(users.UnlockError):
            s.change_password(pw("not the old password"), pw("a brand new passphrase 99"))
        with self.assertRaises(users.WeakPasswordError):
            s.change_password(pw(), pw("short"))
        self.unlock()  # unchanged

    def test_context_manager_locks(self):
        with self.make() as s:
            s.add_entry("A", "u", "p")
        self.assertTrue(s.locked)


class Generator(unittest.TestCase):
    def test_length_and_classes(self):
        for _ in range(50):
            p = crypto.generate_password(20)
            self.assertEqual(len(p), 20)
            self.assertTrue(any(c.islower() for c in p) and any(c.isupper() for c in p))
            self.assertTrue(any(c.isdigit() for c in p) and any(not c.isalnum() for c in p))

    def test_no_symbols_option(self):
        self.assertTrue(crypto.generate_password(30, symbols=False).isalnum())

    def test_bounds(self):
        for bad in (4, 7, 129, True, "20", 20.0):
            with self.assertRaises(ValueError, msg=repr(bad)):
                crypto.generate_password(bad)
        crypto.generate_password(8)
        crypto.generate_password(128)

    def test_secret_variant_is_masked_and_wipeable(self):
        s = crypto.generate_password_secret(24)
        self.assertEqual(len(s), 24)
        self.assertNotIn(s.reveal_text(), repr(s))
        buf = s._buf
        s.wipe()
        self.assertEqual(bytes(buf), bytes(24))


class CliNeverPrintsPasswords(VaultTestCase):
    def test_flow(self):
        entry_pw = "entry-pass-VALUE-1234"
        self.assertEqual(self.run_cli(["init"], [PW, PW])[0], 0)
        self.assertEqual(self.run_cli(["add", "Site", "--username", "bob"], [PW, entry_pw])[0], 0)

        code, out, err = self.run_cli(["list"], [PW])
        self.assertEqual(code, 0)
        self.assertIn("Site", out)
        self.assertNotIn(entry_pw, out + err)

        code, out, err = self.run_cli(["get", "Site"], [PW])
        self.assertEqual(code, 0)
        self.assertNotIn(entry_pw, out + err)
        self.assertIn("********", out)

        code, out, _ = self.run_cli(["get", "Site", "--show"], [PW])
        self.assertIn(entry_pw, out)

    def test_wrong_master_password_prints_nothing_sensitive(self):
        self.run_cli(["init"], [PW, PW])
        code, out, err = self.run_cli(["list"], ["wrong one 1", "wrong one 2", "wrong one 3"])
        self.assertEqual(code, 1)
        self.assertIn("cannot unlock", err)
        self.assertEqual(out, "")

    def test_generated_password_not_printed(self):
        self.run_cli(["init"], [PW, PW])
        code, out, err = self.run_cli(["add", "Gen"], [PW, ""])
        self.assertEqual(code, 0)
        stored = secret_of(self.unlock(), "Gen")
        self.assertEqual(len(stored), 20)
        self.assertNotIn(stored, out + err)

    def test_init_mismatch_and_weak(self):
        code, _, err = self.run_cli(["init"], [PW, "different password 1",
                                               PW, PW])
        self.assertEqual(code, 0)  # second attempt succeeds
        self.assertIn("do not match", err)
        self.assertTrue(os.path.exists(self.path))

    def test_passwd_via_cli(self):
        self.run_cli(["init"], [PW, PW])
        new = "another long passphrase 77"
        code, out, err = self.run_cli(["passwd"], [PW, PW, new, new])
        self.assertEqual(code, 0, err)
        self.assertEqual(self.unlock(new).list_entries(), [])
        self.assertNotIn(new, out + err)


if __name__ == "__main__":
    unittest.main()
