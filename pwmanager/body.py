"""Vault body plaintext format (it lives inside the AEAD ciphertext).

Version 2 keeps passwords out of ``str`` objects entirely:

    b"PWB2" | u32 meta_len | meta (JSON, no passwords) | per entry: u16 len | password bytes

Passwords are copied straight between this buffer and ``SecretBytes``.
Version 1 (Checkpoint 2, a single JSON document) is still readable and is
rewritten in version 2 on the next save.
"""
from __future__ import annotations

import json
import re

from .secure import SecretBytes
from .validation import MAX_PASSWORD_BYTES

MAGIC = b"PWB2"
MAX_BODY_BYTES = 16 * 1024 * 1024
MAX_ENTRIES = 5000

_HEX16 = re.compile(r"^[0-9a-f]{16}$")
_STR_FIELDS = ("id", "name", "username", "url", "notes", "created", "modified", "owner")


class BodyError(ValueError):
    """The decrypted body is malformed. Carries no detail by design."""


def encode_body(entries: list[dict], counter: int, owner: str) -> bytearray:
    meta = {
        "counter": counter,
        "owner": owner,
        "entries": [{**{k: e[k] for k in _STR_FIELDS}, "tags": list(e["tags"])} for e in entries],
    }
    meta_bytes = json.dumps(meta, separators=(",", ":")).encode("utf-8")
    total = 8 + len(meta_bytes) + sum(2 + len(e["password"]) for e in entries)
    out = bytearray(total)  # preallocated: no reallocation, so no stray copies of secrets
    out[0:4] = MAGIC
    out[4:8] = len(meta_bytes).to_bytes(4, "big")
    out[8:8 + len(meta_bytes)] = meta_bytes
    pos = 8 + len(meta_bytes)
    for e in entries:
        view = e["password"].reveal()
        try:
            n = len(view)
            out[pos:pos + 2] = n.to_bytes(2, "big")
            pos += 2
            out[pos:pos + n] = view
            pos += n
        finally:
            view.release()
    return out


def decode_body(buf: bytearray):
    """Return (entries, counter, owner). ``owner`` is None for a version 1 body.

    Each entry dict holds its password as a SecretBytes. Raises BodyError on any
    structural problem (and wipes any secrets it already created).
    """
    if len(buf) > MAX_BODY_BYTES:
        raise BodyError("too large")
    view = memoryview(buf)
    try:
        if bytes(view[:4]) == MAGIC:
            return _decode_v2(view)
        if len(buf) > 0 and buf[0] == 0x7B:  # '{' : Checkpoint 2 JSON body
            return _decode_v1(buf)
        raise BodyError("unknown format")
    finally:
        view.release()


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _check_entry_meta(m, owner) -> None:
    if not isinstance(m, dict) or set(m) != set(_STR_FIELDS) | {"tags"}:
        raise BodyError("bad entry")
    if not all(isinstance(m[k], str) for k in _STR_FIELDS):
        raise BodyError("bad entry")
    if not isinstance(m["tags"], list) or not all(isinstance(t, str) for t in m["tags"]):
        raise BodyError("bad entry")
    if not _HEX16.match(m["id"]) or m["owner"] != owner:
        raise BodyError("bad entry")


def _decode_v2(view: memoryview):
    if len(view) < 8:
        raise BodyError("truncated")
    meta_len = int.from_bytes(view[4:8], "big")
    end = 8 + meta_len
    if end > len(view):
        raise BodyError("truncated")
    try:
        meta = json.loads(bytes(view[8:end]))
    except ValueError:
        raise BodyError("bad metadata") from None
    if not isinstance(meta, dict) or set(meta) != {"counter", "owner", "entries"}:
        raise BodyError("bad metadata")
    counter, owner, entries_meta = meta["counter"], meta["owner"], meta["entries"]
    if not _is_int(counter) or counter < 0 or not isinstance(owner, str) or not _HEX16.match(owner):
        raise BodyError("bad metadata")
    if not isinstance(entries_meta, list) or len(entries_meta) > MAX_ENTRIES:
        raise BodyError("bad metadata")
    ids = set()
    for m in entries_meta:
        _check_entry_meta(m, owner)
        if m["id"] in ids:
            raise BodyError("duplicate id")
        ids.add(m["id"])

    entries: list[dict] = []
    pos = end
    try:
        for m in entries_meta:
            if pos + 2 > len(view):
                raise BodyError("truncated")
            n = int.from_bytes(view[pos:pos + 2], "big")
            pos += 2
            if n > MAX_PASSWORD_BYTES or pos + n > len(view):
                raise BodyError("bad length")
            entry = dict(m)
            entry["password"] = SecretBytes(view[pos:pos + n])
            entries.append(entry)
            pos += n
        if pos != len(view):
            raise BodyError("trailing data")
    except BaseException:
        for e in entries:
            e["password"].wipe()
        raise
    return entries, counter, owner


def _decode_v1(buf: bytearray):
    try:
        doc = json.loads(bytes(buf))
    except ValueError:
        raise BodyError("bad json") from None
    if not isinstance(doc, dict) or set(doc) != {"entries", "counter"}:
        raise BodyError("bad json")
    if not _is_int(doc["counter"]) or not isinstance(doc["entries"], list):
        raise BodyError("bad json")
    fields = {"id", "name", "username", "password", "url", "notes", "tags", "created", "modified"}
    entries: list[dict] = []
    try:
        for e in doc["entries"]:
            if not isinstance(e, dict) or set(e) != fields:
                raise BodyError("bad entry")
            if not all(isinstance(e[k], str) for k in fields - {"tags"}):
                raise BodyError("bad entry")
            if not isinstance(e["tags"], list) or not all(isinstance(t, str) for t in e["tags"]):
                raise BodyError("bad entry")
            entry = {k: e[k] for k in fields - {"password"}}
            entry["password"] = SecretBytes(e["password"].encode("utf-8"))
            entries.append(entry)
    except BaseException:
        for e in entries:
            e["password"].wipe()
        raise
    return entries, doc["counter"], None
