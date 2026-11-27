"""Encryption component.

Argon2id KDF, AES-256-GCM, RNG, key wiping and password generation.
Never reads or writes files.

Memory note: the libraries need immutable ``bytes`` for keys and plaintext. Every
such copy made here is wiped (best effort, CPython only) as soon as the call
returns, and everything returned to callers is a mutable bytearray.
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import string

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .secure import SecretBytes, own_bytes, wipe, wipe_bytes  # noqa: F401  (wipe re-exported)

MAGIC = "PWM-VAULT"
VERSION = 1

KEY_LEN = 32
SALT_LEN = 16
NONCE_LEN = 12

# Defaults from the design: m = 64 MiB, t = 3, p = 1.
DEFAULT_KDF = (65536, 3, 1)
# Minimum accepted on load (downgrade protection) and sanity maximums
# (a hostile file must not be able to demand gigabytes of RAM).
MIN_M_KIB, MIN_T, MIN_P = 19456, 2, 1
MAX_M_KIB, MAX_T, MAX_P = 1 << 20, 16, 16


class CryptoError(Exception):
    """Any cryptographic failure. Deliberately carries no detail."""


def check_kdf_params(m_kib: int, t: int, p: int) -> None:
    if not (MIN_M_KIB <= m_kib <= MAX_M_KIB and MIN_T <= t <= MAX_T and MIN_P <= p <= MAX_P):
        raise CryptoError("unsupported KDF parameters")


def derive_kek(password, salt: bytes, m_kib: int, t: int, p: int) -> bytearray:
    """Argon2id(password, salt) -> 32-byte key-encryption key."""
    check_kdf_params(m_kib, t, p)
    if len(salt) != SALT_LEN:
        raise CryptoError("bad salt")
    secret, owned = own_bytes(password)
    raw = None
    try:
        raw = hash_secret_raw(
            secret=secret,
            salt=salt,
            time_cost=t,
            memory_cost=m_kib,
            parallelism=p,
            hash_len=KEY_LEN,
            type=Type.ID,
        )
        return bytearray(raw)
    finally:
        if owned:
            wipe_bytes(secret)
        if raw is not None:
            wipe_bytes(raw)


def header_aad(m_kib: int, t: int, p: int, salt: bytes) -> bytes:
    """AAD = magic || version || canonical KDF block (design section 3.3)."""
    kdf = {
        "alg": "argon2id",
        "m_kib": m_kib,
        "t": t,
        "p": p,
        "salt": base64.b64encode(salt).decode("ascii"),
    }
    canon = json.dumps(kdf, sort_keys=True, separators=(",", ":"))
    return f"{MAGIC}|{VERSION}|{canon}".encode("utf-8")


def encrypt(key, plaintext, aad: bytes) -> tuple[bytes, bytes]:
    """AES-256-GCM with a fresh random 96-bit nonce. Returns (nonce, ciphertext+tag)."""
    nonce = os.urandom(NONCE_LEN)
    k, k_owned = own_bytes(key)
    p, p_owned = own_bytes(plaintext)
    try:
        ct = AESGCM(k).encrypt(nonce, p, aad)
    finally:
        if k_owned:
            wipe_bytes(k)
        if p_owned:
            wipe_bytes(p)
    return nonce, ct


def decrypt(key, nonce: bytes, ct: bytes, aad: bytes) -> bytearray:
    """Authenticate and decrypt. Returns the plaintext as a bytearray the caller must wipe."""
    k, k_owned = own_bytes(key)
    try:
        plain = AESGCM(k).decrypt(nonce, ct, aad)
    except (InvalidTag, ValueError):
        raise CryptoError("decryption failed") from None
    finally:
        if k_owned:
            wipe_bytes(k)
    try:
        return bytearray(plain)
    finally:
        wipe_bytes(plain)


def random_key() -> bytearray:
    return bytearray(os.urandom(KEY_LEN))


def random_salt() -> bytes:
    return os.urandom(SALT_LEN)


_SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?"


def _classes(symbols: bool) -> list[str]:
    classes = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if symbols:
        classes.append(_SYMBOLS)
    return classes


def generate_password_secret(length: int = 20, symbols: bool = True) -> SecretBytes:
    """Uniform selection (secrets.randbelow); every character class is present.
    The password is built directly in a bytearray and never becomes a str."""
    if isinstance(length, bool) or not isinstance(length, int) or length < 8:
        raise ValueError("length must be at least 8")
    if length > 128:
        raise ValueError("length must be at most 128")
    classes = _classes(symbols)
    alphabet = "".join(classes).encode("ascii")
    class_sets = [set(c.encode("ascii")) for c in classes]
    buf = bytearray(length)
    while True:
        for i in range(length):
            buf[i] = alphabet[secrets.randbelow(len(alphabet))]
        if all(any(b in cls for b in buf) for cls in class_sets):
            return SecretBytes.adopt(buf)


def generate_password(length: int = 20, symbols: bool = True) -> str:
    """Convenience for the `gen` command, which prints the result by design."""
    with generate_password_secret(length, symbols) as secret:
        return secret.reveal_text()
