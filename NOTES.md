# Progress notes

Created by: Monju Tanakajima
Secure Programming ICS0022

# Checkpoint 3 progress note (Week 12)

## Done (against the Checkpoint 3 list)
- **Secure memory handling:** entry passwords live in `SecretBytes` (a mutable, `mlock`-ed, self-masking buffer that cannot be pickled or copied by accident). A new vault body format (`body.py`) moves passwords between the decrypted buffer and `SecretBytes` without ever creating a `str`. Every buffer is wiped on lock, delete, update, failed save and garbage collection; the temporary `bytes` copies that the crypto libraries force on us are wiped too (CPython, layout-checked). Master password input is read straight from the terminal into a `bytearray` (`secure.read_secret`). The process disables core dumps, ptrace dumping (Linux) and sets a private umask. Verified by 48 tests in `test_memory.py`.
- **Input validation and sanitisation:** `validation.py` covers every field (name, username, password, URL, notes, tags, entry reference, generator length, vault/log path). Allow-lists and length caps; control, bidi and zero-width characters rejected; Unicode normalised (NFC) with casefolded duplicate detection; URLs restricted to `http(s)` without credentials; paths may not be symlinks or directories. Rules are enforced in `Session` (not just the CLI). Stored text is escaped before it is printed. Shell metacharacters and `../` strings are treated as plain text and are tested never to reach a subprocess. 34 tests in `test_validation.py`.
- **Structured logging and secure errors:** `audit.py` writes JSON lines (mode 0600, rotated). Only a fixed list of events and fields is accepted and every value must be a short safe token, so secrets cannot be logged even by mistake. The CLI maps every exception to a generic message; unexpected errors print "operation failed" and log only the exception type. Tests run a full lifecycle (API and CLI) with sentinel secrets and assert none appears in the log or on screen. 15 tests in `test_logging.py`.
- **Per-user access control:** each vault has an owner id stored in the encrypted body. Every operation passes `Session._require` (unlocked, not idle-expired) and every record operation passes `Session._authorize` (record owner equals session owner); denials are audited. A body whose records do not match its owner is rejected at unlock. The vault file must be a regular file owned by the user with mode 600, otherwise it is refused before key derivation; symlinks are refused for reads and writes. 21 tests in `test_access.py`.
- **Feature completion:** new `edit` command and interactive `shell` mode with an idle auto-lock (the shell waits with a timeout and locks, wipes and clears the screen when it expires); `get --copy` now locks the vault before the clipboard timer starts.
- **Tests:** 218 tests, all passing: `test_vault` 47, `test_validation` 34, `test_access` 21, `test_memory` 48, `test_logging` 15, `test_cli` 39, `test_static` 14 (checks the source for `eval`, `shell=True`, pickle, string-built commands, hidden invisible or bidi characters ("Trojan Source"), and that each component respects the "must never" column of the Checkpoint 1 architecture table).
- **Draft report:** `REPORT.md` (Introduction, Implementation, Security Analysis, Conclusion).

## Differences from the Checkpoint 1 design
- **Per-user access control:** Checkpoint 1 describes a single-user vault. I kept that scope: "per-user" means every vault belongs to exactly one owner and each operation is checked against it; separate OS users have separate vault files protected by file ownership and mode checks. A multi-user vault file was not built.
- **Vault body format version 2:** a binary container (JSON metadata without passwords followed by length-prefixed password bytes) replaces the single JSON body so that passwords never become Python strings. The outer file format (version 1, header AAD, wrapped key) is unchanged, and version 1 bodies still open and are upgraded on the next save.
- **Lazy decryption:** entries are still decrypted together at unlock, but passwords stay in `SecretBytes` and only a copy of the requested one is handed out, which gives most of the intended effect.
- Master password change re-encrypts the body as well (the salt is part of the AAD), as noted in Checkpoint 2.

## Known limits (also in the report)
- Python cannot guarantee that every copy of a secret is erased. Remaining copies: the text from `getpass` when input is not a terminal (pipes, IDE consoles, Windows), the `str` shown by `get --show`, the immutable copies inside the crypto libraries, and anything the OS pages out despite `mlock`.
- The Windows paths (no `termios`, no `select` timeout in the shell, no ownership check) are untested; the shell then enforces the idle timeout on the next command instead of while waiting.
- Rollback to an older valid vault file is still not prevented (Checkpoint 1 R4).
- Argon2 timing: a malformed header fails faster than a wrong password, which can tell a local attacker the file is malformed (not whether a guess was close).

## Still open
- Open questions from Checkpoint 1: recovery key, persisted failed-attempt counter, a non-Python crypto core.
- Larger common-password list; crash-during-write test with a real process kill.

---

# Checkpoint 2 progress note (Week 9)

## Done
- **Vault storage:** single JSON file, version 1, exactly as specified in Checkpoint 1 section 3.3. Strict schema validation, size limit, atomic write (temp file, fsync, `.bak`, rename), mode 0600 in a 0700 directory.
- **Encryption at rest:** random 32-byte vault key encrypts the whole body with AES-256-GCM (fresh nonce per save). The vault key is wrapped under a key derived from the master password with Argon2id (64 MiB, t=3, p=1). The header is bound as AAD to both the wrapped key and the body.
- **Master password authentication:** the vault unlocks only if the GCM tag on the wrapped key and the body verify. Wrong password and corruption give the same generic "cannot unlock" error. Minimum KDF parameters are enforced on load (downgrade protection). Master password strength check at `init` and `passwd`. Exponential back-off between failed attempts; 3 attempts per run.
- **Interface:** CLI (`init`, `add`, `list`, `get`, `rm`, `passwd`, `gen`). Secrets are prompted without echo, `list` and `get` never show passwords unless `get --show` is given, `get --copy` uses the clipboard with a 20 s auto-clear.
- **Memory hygiene (best effort):** keys and password buffers are `bytearray`s and are wiped; `lock()` wipes the vault key and drops entries; idle timeout in the session object; core dumps disabled.
- **Tests:** round trip, no plaintext in the file, permissions, backup, failed-write rollback, wrong password, weak password, tampering of every header field / wrapped key / body, KDF downgrade, back-off, lock and idle timeout, master password change and that the CLI does not print passwords.

## Differences from the Checkpoint 1 design
- **Master password change** re-derives the KEK and re-wraps the same vault key, but also re-encrypts the body, because the header (including the salt) is the AAD of the body. The vault key does not change.
- Entries are decrypted all at once on unlock instead of lazily (listed as a V2 limitation).
