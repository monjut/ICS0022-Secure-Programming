"""Per-user access control: every record operation is gated, and a vault is
bound to its owner."""
import json
import os
import unittest
from unittest import mock

try:
    from helpers import FAST, PW, VaultTestCase, pw, read_bytes, secret_of
except ImportError:
    from tests.helpers import FAST, PW, VaultTestCase, pw, read_bytes, secret_of

from pwmanager import audit, body as bodyfmt, crypto, secure, storage, users
from pwmanager.secure import SecretBytes

OTHER = "0123456789abcdef"


def foreign_entry(secret=b"foreign-secret"):
    return {
        "id": "f" * 16, "name": "Foreign", "username": "x", "url": "", "notes": "", "tags": [],
        "created": "2026-01-01T00:00:00+00:00", "modified": "2026-01-01T00:00:00+00:00",
        "owner": OTHER, "password": SecretBytes(secret),
    }


class EveryOperationIsGated(VaultTestCase):
    def operations(self, s):
        return {
            "list": lambda: s.list_entries(),
            "get": lambda: s.get_entry("A"),
            "add": lambda: s.add_entry("B", "u", "p"),
            "update": lambda: s.update_entry("A", username="z"),
            "delete": lambda: s.delete_entry("A"),
            "passwd": lambda: s.change_password(pw(), pw("a brand new passphrase 99")),
        }

    def test_locked_session_refuses_all_operations(self):
        s = self.make()
        s.add_entry("A", "u", "p")
        ops = self.operations(s)
        s.lock()
        before = read_bytes(self.path)
        for name, op in ops.items():
            with self.assertRaises(users.SessionLocked, msg=name):
                op()
        self.assertEqual(read_bytes(self.path), before)
        self.unlock()  # master password unchanged by the refused passwd

    def test_idle_expired_session_refuses_all_operations(self):
        now = [0.0]
        s = self.make(idle_timeout=30, clock=lambda: now[0])
        s.add_entry("A", "u", "p")
        ops = self.operations(s)
        now[0] = 1000
        for name, op in ops.items():
            with self.assertRaises(users.SessionLocked, msg=name):
                op()

    def test_denials_are_audited(self):
        audit.configure(self.log)
        s = self.make()
        s.lock()
        with self.assertRaises(users.SessionLocked):
            s.list_entries()
        text = self.read_log()
        self.assertIn('"event": "access_denied"', text)
        self.assertIn('"reason": "locked"', text)

    def test_session_locked_is_an_access_denied(self):
        self.assertTrue(issubclass(users.SessionLocked, users.AccessDenied))


class RecordOwnership(VaultTestCase):
    def setUp(self):
        super().setUp()
        self.s = self.make()
        self.s.add_entry("Mine", "me", "my-secret")
        self.foreign = foreign_entry()
        self.s._entries.append(self.foreign)  # simulate a record that is not ours

    def test_foreign_record_is_not_listed(self):
        self.assertEqual([r["name"] for r in self.s.list_entries()], ["Mine"])

    def test_foreign_record_cannot_be_read_updated_or_deleted_by_id(self):
        for op in (lambda: self.s.get_entry("f" * 16),
                   lambda: self.s.update_entry("f" * 16, username="hacked"),
                   lambda: self.s.update_entry("f" * 16, password="hacked"),
                   lambda: self.s.delete_entry("f" * 16)):
            with self.assertRaises(users.AccessDenied):
                op()
        self.assertEqual(self.foreign["username"], "x")
        self.assertEqual(self.foreign["password"].reveal_text(), "foreign-secret")
        self.assertIn(self.foreign, self.s._entries)

    def test_foreign_record_is_invisible_by_name(self):
        with self.assertRaises(users.EntryError):
            self.s.get_entry("Foreign")

    def test_foreign_name_does_not_block_owner_names(self):
        self.s.add_entry("Foreign", "mine", "p")  # same label as someone else's record is fine
        self.assertEqual(secret_of(self.s, "Foreign"), "p")

    def test_denial_is_audited_without_data(self):
        audit.configure(self.log)
        with self.assertRaises(users.AccessDenied):
            self.s.get_entry("f" * 16)
        text = self.read_log()
        self.assertIn('"reason": "foreign_owner"', text)
        self.assertNotIn("foreign-secret", text)
        self.assertNotIn("Foreign", text)

    def test_new_records_carry_the_session_owner(self):
        self.s.add_entry("New", "u", "p")
        owners = {e["owner"] for e in self.s._entries if e["name"] in ("Mine", "New")}
        self.assertEqual(owners, {self.s.user_id})


class VaultIsBoundToItsOwner(VaultTestCase):
    def test_owner_is_stable_across_sessions(self):
        s = self.make()
        owner = s.user_id
        s.lock()
        self.assertEqual(self.unlock().user_id, owner)

    def test_two_vaults_have_different_owners(self):
        a = self.make()
        other = users.create_vault(self.path + "2", pw(), kdf=FAST)
        self.assertNotEqual(a.user_id, other.user_id)

    def test_body_with_foreign_owner_entry_is_rejected_at_unlock(self):
        s = self.make()
        s.add_entry("A", "u", "p")
        s._entries[0]["owner"] = OTHER  # tampered-but-validly-encrypted body
        s._save()
        s.lock()
        with self.assertRaises(users.UnlockError):
            self.unlock()

    def test_owner_survives_master_password_change(self):
        s = self.make()
        owner = s.user_id
        s.add_entry("A", "u", "p")
        s.change_password(pw(), pw("a brand new passphrase 99"))
        self.assertEqual(self.unlock("a brand new passphrase 99").user_id, owner)


@unittest.skipIf(os.name == "nt", "POSIX permissions")
class FileLevelAccess(VaultTestCase):
    def test_world_readable_vault_is_refused_before_any_key_derivation(self):
        self.make().lock()
        os.chmod(self.path, 0o644)
        with mock.patch("pwmanager.crypto.derive_kek", side_effect=AssertionError("KDF ran")):
            with self.assertRaises(users.InsecureVaultError):
                self.unlock()

    def test_group_readable_vault_is_refused(self):
        self.make().lock()
        os.chmod(self.path, 0o640)
        with self.assertRaises(users.InsecureVaultError):
            self.unlock()

    def test_vault_owned_by_someone_else_is_refused(self):
        self.make().lock()
        real = os.lstat(self.path)
        fake = mock.Mock(st_mode=real.st_mode, st_uid=real.st_uid + 1)
        with mock.patch("pwmanager.storage.os.lstat", return_value=fake):
            with self.assertRaises(users.InsecureVaultError):
                self.unlock()

    def test_symlinked_vault_is_refused(self):
        self.make().lock()
        link = self.path + ".link"
        os.symlink(self.path, link)
        with self.assertRaises(Exception) as ctx:
            users.unlock(link, pw())
        self.assertEqual(type(ctx.exception).__name__, "ValidationError")

    def test_writing_through_a_symlink_is_refused(self):
        s = self.make()
        s.lock()
        target = os.path.join(self._tmp.name, "victim")
        open(target, "w").close()
        os.remove(self.path)
        os.symlink(target, self.path)
        vf = storage.VaultFile(19456, 2, 1, b"s" * 16, b"n" * 12, b"c" * 48, b"n" * 12, b"c" * 16)
        with self.assertRaises(storage.InsecureVaultError):
            storage.write_vault(self.path, vf)
        self.assertEqual(os.path.getsize(target), 0)

    def test_refusal_is_audited(self):
        audit.configure(self.log)
        self.make().lock()
        os.chmod(self.path, 0o644)
        with self.assertRaises(users.InsecureVaultError):
            self.unlock()
        self.assertIn('"event": "insecure_vault"', self.read_log())


class LegacyVaultMigration(VaultTestCase):
    """A Checkpoint 2 vault (JSON body, no owner) still opens and is upgraded."""

    def build_legacy(self):
        m, t, p = FAST
        salt = crypto.random_salt()
        kek = crypto.derive_kek(pw(), salt, m, t, p)
        aad = crypto.header_aad(m, t, p, salt)
        vk = crypto.random_key()
        w_nonce, w_ct = crypto.encrypt(kek, vk, aad)
        body = json.dumps({"entries": [{
            "id": "a" * 16, "name": "Old", "username": "u", "password": "oldpass", "url": "",
            "notes": "n", "tags": ["x"], "created": "2026-11-05T19:03:27+00:00",
            "modified": "2026-11-05T19:03:27+00:00"}], "counter": 3}).encode()
        b_nonce, b_ct = crypto.encrypt(vk, body, aad)
        os.makedirs(os.path.dirname(self.path), mode=0o700, exist_ok=True)
        storage.write_vault(self.path, storage.VaultFile(m, t, p, salt, w_nonce, w_ct, b_nonce, b_ct))

    def test_opens_assigns_owner_and_upgrades_format_on_save(self):
        self.build_legacy()
        s = self.unlock()
        self.assertEqual([r["name"] for r in s.list_entries()], ["Old"])
        self.assertEqual(secret_of(s, "Old"), "oldpass")
        self.assertRegex(s.user_id, r"^[0-9a-f]{16}$")
        s.add_entry("New", "u", "p")  # first save rewrites the body in the new format
        vf = storage.read_vault(self.path)
        plain = crypto.decrypt(s._vk, vf.body_nonce, vf.body_ct,
                               crypto.header_aad(vf.m_kib, vf.t, vf.p, vf.salt))
        self.assertEqual(bytes(plain[:4]), bodyfmt.MAGIC)
        owner = s.user_id
        s.lock()
        again = self.unlock()
        self.assertEqual(again.user_id, owner)  # stable from now on
        self.assertEqual(sorted(r["name"] for r in again.list_entries()), ["New", "Old"])


if __name__ == "__main__":
    unittest.main()
