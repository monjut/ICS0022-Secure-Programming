"""User management component.

Lifecycle of the master credential (create, unlock, change, lock) and the
unlocked session. Orchestrates crypto, storage, validation and audit logging but
never touches the file format or the ciphers itself.

Access control model: a vault belongs to exactly one user (its ``owner`` id,
fixed at creation and stored inside the encrypted body). A ``Session`` is that
user's authenticated handle. EVERY record operation goes through
``Session._require`` (unlocked and not idle-expired) and, when it touches a
record, ``Session._authorize`` (the record must belong to the session's owner).
Anything else is denied and audited.
"""
from __future__ import annotations

import copy  # noqa: F401  (kept out of use on purpose: SecretBytes refuses deep copies)
import hmac
import secrets
import time
from dataclasses import replace
from datetime import datetime, timezone

from . import audit, body as bodyfmt, crypto, secure, storage, validation
from .secure import SecretBytes
from .validation import ValidationError  # re-exported for callers

IDLE_TIMEOUT_S = 120
MAX_BACKOFF_S = 30
MIN_PASSWORD_LEN = 12
MAX_MASTER_BYTES = 1024

# Small built-in deny list; swap in a larger list file later.
COMMON_PASSWORDS = {
    "password", "password1", "password123", "123456789012", "1234567890123",
    "qwertyuiop12", "qwertyuiopas", "iloveyou1234", "letmein12345",
    "administrator", "welcome12345", "changeme1234", "passwordpassword",
    "correcthorsebatterystaple", "000000000000", "111111111111",
}


class UnlockError(Exception):
    """Generic failure: wrong password and corruption are indistinguishable by design."""


class WeakPasswordError(Exception):
    pass


class VaultExistsError(Exception):
    pass


class AccessDenied(Exception):
    """The caller may not perform this operation on this record."""


class SessionLocked(AccessDenied):
    """The session is locked (manually or by the idle timeout)."""


class EntryError(Exception):
    pass


InsecureVaultError = storage.InsecureVaultError


def check_strength(password) -> None:
    raw, owned = secure.own_bytes(password)
    try:
        if len(raw) > MAX_MASTER_BYTES:
            raise WeakPasswordError("master password is too long")
        if any(b < 0x20 or b == 0x7F for b in raw):
            raise WeakPasswordError("master password must not contain control characters")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise WeakPasswordError("master password must be valid UTF-8") from None
        if len(text) < MIN_PASSWORD_LEN:
            raise WeakPasswordError(f"master password must be at least {MIN_PASSWORD_LEN} characters")
        if text.lower() in COMMON_PASSWORDS or len(set(text)) < 4:
            raise WeakPasswordError("master password is too common or too repetitive")
    finally:
        if owned:
            secure.wipe_bytes(raw)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Session:
    """Unlocked vault. Plaintext secrets and the vault key live only here."""

    def __init__(self, path, vault_key: bytearray, header: storage.VaultFile,
                 entries: list[dict], counter: int, owner: str,
                 idle_timeout: float = IDLE_TIMEOUT_S, clock=time.monotonic):
        self._path = path
        self._vk = vault_key
        self._vk_locked = secure.lock_pages(vault_key)
        self._hdr = header
        self._entries = entries
        self._counter = counter
        self._owner = owner
        self._idle_timeout = idle_timeout
        self._clock = clock
        self._last = clock()
        self._locked = False

    # ---- state -------------------------------------------------------
    @property
    def locked(self) -> bool:
        return self._locked

    @property
    def user_id(self) -> str:
        return self._owner

    @property
    def idle_timeout(self) -> float:
        return self._idle_timeout

    def _wipe_all(self) -> None:
        for e in self._entries:
            e["password"].wipe()
        self._entries.clear()
        secure.wipe(self._vk)
        if self._vk_locked:
            secure.unlock_pages(self._vk)
            self._vk_locked = False
        self._locked = True

    def lock(self, reason: str = "manual") -> None:
        """Wipe the vault key and every secret. Safe to call twice."""
        if self._locked:
            return
        self._wipe_all()
        audit.log_event("session_locked", reason=reason)

    def __enter__(self) -> "Session":
        return self

    def __exit__(self, *exc) -> None:
        self.lock()

    def __del__(self) -> None:
        try:
            if not self._locked:
                self._wipe_all()
        except Exception:
            pass

    # ---- access control ----------------------------------------------
    def _require(self, action: str) -> None:
        """Gate for every operation: authenticated (unlocked) and not idle-expired."""
        if not self._locked and self._clock() - self._last > self._idle_timeout:
            self.lock(reason="idle")
        if self._locked:
            audit.log_event("access_denied", "warning", action=action, reason="locked")
            raise SessionLocked("session is locked")
        self._last = self._clock()

    def _authorize(self, action: str, entry: dict) -> None:
        """Gate for every operation on a record: it must belong to this user."""
        if entry.get("owner") != self._owner:
            audit.log_event("access_denied", "warning", action=action,
                            entry_id=entry.get("id", ""), reason="foreign_owner")
            raise AccessDenied("access denied")

    # ---- lookup ------------------------------------------------------
    def _resolve(self, ref) -> dict:
        ref = validation.validate_ref(ref)
        for e in self._entries:  # an id may point at any record: _authorize decides
            if e["id"] == ref:
                return e
        key = validation.name_key(ref)  # names are only matched among the owner's records
        matches = [e for e in self._entries
                   if e["owner"] == self._owner and validation.name_key(e["name"]) == key]
        if len(matches) == 1:
            return matches[0]
        raise EntryError("no such entry")

    def _own_entries(self) -> list[dict]:
        return [e for e in self._entries if e["owner"] == self._owner]

    # ---- reading -----------------------------------------------------
    def list_entries(self) -> list[dict]:
        """Summaries of the owner's records. The password is never included."""
        self._require("list")
        return [
            {k: e[k] for k in ("id", "name", "username", "url", "modified")}
            for e in sorted(self._own_entries(), key=lambda e: e["name"].casefold())
        ]

    def get_entry(self, ref) -> dict:
        """Full record. ``password`` is a fresh SecretBytes the caller must wipe."""
        self._require("read")
        e = self._resolve(ref)
        self._authorize("read", e)
        audit.log_event("entry_read", entry_id=e["id"])
        return {
            "id": e["id"], "name": e["name"], "username": e["username"], "url": e["url"],
            "notes": e["notes"], "tags": list(e["tags"]), "created": e["created"],
            "modified": e["modified"], "password": e["password"].copy(),
        }

    # ---- mutating ----------------------------------------------------
    @staticmethod
    def _clone(e: dict) -> dict:
        return {**e, "tags": list(e["tags"]), "password": e["password"].copy()}

    @staticmethod
    def _discard(entries: list[dict]) -> None:
        for e in entries:
            e["password"].wipe()

    def _mutate(self, change, retire: list | None = None) -> None:
        """Apply ``change`` and save; on any failure restore the previous state.
        Secrets that were replaced or removed (``retire``) and the rollback
        snapshot are always wiped."""
        retire = retire if retire is not None else []
        snapshot = [self._clone(e) for e in self._entries]
        try:
            change()
            self._save()
        except BaseException:
            self._discard(self._entries)
            self._entries[:] = snapshot
            raise
        else:
            self._discard(snapshot)
        finally:
            for secret in retire:
                secret.wipe()

    def _name_taken(self, name: str, except_id: str | None = None) -> bool:
        key = validation.name_key(name)
        return any(validation.name_key(e["name"]) == key and e["id"] != except_id
                   for e in self._own_entries())

    def add_entry(self, name, username, password, url="", notes="", tags=None) -> str:
        self._require("create")
        fields = validation.validate_entry_fields(
            name=name, username=username, url=url, notes=notes, tags=tags)
        if self._name_taken(fields["name"]):
            raise EntryError("an entry with that name already exists")
        if len(self._entries) >= bodyfmt.MAX_ENTRIES:
            raise EntryError("the vault is full")
        secret = validation.password_secret(password)
        stamp = _now()
        entry = {
            "id": secrets.token_hex(8), **fields, "password": secret,
            "created": stamp, "modified": stamp, "owner": self._owner,
        }
        try:
            self._mutate(lambda: self._entries.append(entry))
        except BaseException:
            secret.wipe()
            raise
        audit.log_event("entry_added", entry_id=entry["id"])
        return entry["id"]

    def update_entry(self, ref, **fields) -> None:
        self._require("update")
        target = self._resolve(ref)
        self._authorize("update", target)
        allowed = {"name", "username", "password", "url", "notes", "tags"}
        if not fields or set(fields) - allowed:
            raise EntryError("nothing valid to update")
        password = fields.pop("password", None)
        clean = validation.validate_update(fields)
        if "name" in clean and self._name_taken(clean["name"], except_id=target["id"]):
            raise EntryError("an entry with that name already exists")
        new_secret = validation.password_secret(password) if password is not None else None
        retire: list = []

        def change():
            target.update(clean)
            if new_secret is not None:
                retire.append(target["password"])
                target["password"] = new_secret
            target["modified"] = _now()

        try:
            self._mutate(change, retire)
        except BaseException:
            if new_secret is not None:
                new_secret.wipe()
            raise
        audit.log_event("entry_updated", entry_id=target["id"])

    def delete_entry(self, ref) -> None:
        self._require("delete")
        target = self._resolve(ref)
        self._authorize("delete", target)
        entry_id = target["id"]
        retire: list = []

        def change():
            self._entries.remove(target)
            retire.append(target["password"])

        self._mutate(change, retire)
        audit.log_event("entry_deleted", entry_id=entry_id)

    def _save(self) -> None:
        h = self._hdr
        plain = bodyfmt.encode_body(self._entries, self._counter + 1, self._owner)
        try:
            aad = crypto.header_aad(h.m_kib, h.t, h.p, h.salt)
            nonce, ct = crypto.encrypt(self._vk, plain, aad)  # fresh nonce on every save
        finally:
            secure.wipe(plain)
        new_hdr = replace(h, body_nonce=nonce, body_ct=ct)
        storage.write_vault(self._path, new_hdr)
        self._hdr = new_hdr
        self._counter += 1

    # ---- master password change -------------------------------------
    def change_password(self, old_password: bytearray, new_password: bytearray) -> None:
        """Re-derive the KEK and re-wrap the same vault key.

        The vault key itself does not change. The header (including the salt) is
        bound as AAD to the body, so the body is re-encrypted too; this is cheap
        because the entries are already in memory. Both password buffers are
        wiped whatever the outcome.
        """
        kek_old = kek_new = vk_check = None
        try:
            self._require("change_password")
            h = self._hdr
            try:
                kek_old = crypto.derive_kek(old_password, h.salt, h.m_kib, h.t, h.p)
                aad_old = crypto.header_aad(h.m_kib, h.t, h.p, h.salt)
                vk_check = crypto.decrypt(kek_old, h.wrapped_nonce, h.wrapped_ct, aad_old)
            except crypto.CryptoError:
                audit.log_event("master_password_change_failed", "warning", reason="bad_current_password")
                raise UnlockError("cannot unlock") from None
            if not hmac.compare_digest(vk_check, self._vk):
                audit.log_event("master_password_change_failed", "warning", reason="bad_current_password")
                raise UnlockError("cannot unlock")
            try:
                check_strength(new_password)
            except WeakPasswordError:
                audit.log_event("master_password_change_failed", reason="weak_password")
                raise

            m, t, p = crypto.DEFAULT_KDF
            salt = crypto.random_salt()
            kek_new = crypto.derive_kek(new_password, salt, m, t, p)
            aad_new = crypto.header_aad(m, t, p, salt)
            w_nonce, w_ct = crypto.encrypt(kek_new, self._vk, aad_new)

            plain = bodyfmt.encode_body(self._entries, self._counter + 1, self._owner)
            try:
                b_nonce, b_ct = crypto.encrypt(self._vk, plain, aad_new)
            finally:
                secure.wipe(plain)

            new_hdr = storage.VaultFile(m, t, p, salt, w_nonce, w_ct, b_nonce, b_ct)
            storage.write_vault(self._path, new_hdr)
            self._hdr = new_hdr
            self._counter += 1
            audit.log_event("master_password_changed")
        finally:
            for secret in (old_password, new_password, kek_old, kek_new, vk_check):
                secure.wipe(secret)


def create_vault(path: str, password: bytearray, kdf: tuple[int, int, int] = crypto.DEFAULT_KDF,
                 **session_kwargs) -> Session:
    """Create a new vault owned by a fresh user id. The password buffer is wiped
    before returning, whatever the outcome."""
    kek = vk = None
    session = None
    try:
        path = validation.validate_vault_path(path, "vault path")
        if storage.exists(path):
            raise VaultExistsError("a vault already exists at that path")
        try:
            check_strength(password)
        except WeakPasswordError:
            audit.log_event("vault_create_failed", reason="weak_password")
            raise
        m, t, p = kdf
        salt = crypto.random_salt()
        kek = crypto.derive_kek(password, salt, m, t, p)
        aad = crypto.header_aad(m, t, p, salt)
        vk = crypto.random_key()
        w_nonce, w_ct = crypto.encrypt(kek, vk, aad)
        header = storage.VaultFile(m, t, p, salt, w_nonce, w_ct,
                                   b"\x00" * crypto.NONCE_LEN, b"\x00" * 16)
        session = Session(path, vk, header, [], 0, secrets.token_hex(8), **session_kwargs)
        session._save()  # writes the real (empty) body
        audit.log_event("vault_created")
        return session
    except BaseException:
        if session is not None:
            session._wipe_all()
        else:
            secure.wipe(vk)
        raise
    finally:
        secure.wipe(password)
        secure.wipe(kek)


def unlock(path: str, password: bytearray, **session_kwargs) -> Session:
    """Open an existing vault. Wrong password, tampering and corruption are all
    the same generic UnlockError. A missing file raises FileNotFoundError so the
    CLI can suggest `init`; a vault that other users could read or replace raises
    InsecureVaultError before any key derivation. The password buffer is wiped
    before returning."""
    kek = vk = None
    entries: list[dict] = []
    ok = False
    try:
        path = validation.validate_vault_path(path, "vault path")
        try:
            storage.check_private(path)
            vf = storage.read_vault(path)
            crypto.check_kdf_params(vf.m_kib, vf.t, vf.p)  # enforced minimums: no downgrade
            kek = crypto.derive_kek(password, vf.salt, vf.m_kib, vf.t, vf.p)
            aad = crypto.header_aad(vf.m_kib, vf.t, vf.p, vf.salt)
            vk = crypto.decrypt(kek, vf.wrapped_nonce, vf.wrapped_ct, aad)
            plain = crypto.decrypt(vk, vf.body_nonce, vf.body_ct, aad)
            try:
                entries, counter, owner = bodyfmt.decode_body(plain)  # authenticate first, parse after
            finally:
                secure.wipe(plain)
        except FileNotFoundError:
            raise
        except InsecureVaultError:
            audit.log_event("insecure_vault", "warning")
            raise
        except (storage.StorageError, crypto.CryptoError, bodyfmt.BodyError, OSError):
            audit.log_event("unlock_failure", "warning", reason="cannot_unlock")
            raise UnlockError("cannot unlock") from None

        if owner is None:  # Checkpoint 2 vault: adopt a fresh owner id, saved on the next write
            owner = secrets.token_hex(8)
            for e in entries:
                e["owner"] = owner
            audit.log_event("vault_migrated", count=len(entries))
        session = Session(path, vk, vf, entries, counter, owner, **session_kwargs)
        ok = True
        audit.log_event("unlock_success")
        return session
    finally:
        secure.wipe(password)
        secure.wipe(kek)
        if not ok:
            secure.wipe(vk)
            for e in entries:
                e["password"].wipe()


class Unlocker:
    """Exponential back-off between failed unlock attempts within one run."""

    def __init__(self, path: str, sleep=None):
        self.path = path
        self.failures = 0
        self._sleep = sleep

    def unlock(self, password: bytearray, **session_kwargs) -> Session:
        if self.failures:
            delay = min(2 ** (self.failures - 1), MAX_BACKOFF_S)
            audit.log_event("unlock_backoff", attempt=self.failures, delay_s=delay)
            (self._sleep or time.sleep)(delay)
        try:
            session = unlock(self.path, password, **session_kwargs)
        except UnlockError:
            self.failures += 1
            raise
        self.failures = 0
        return session
