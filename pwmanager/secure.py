"""Secure memory helpers.

Best effort only: CPython cannot give hard guarantees about where secret bytes
end up. What this module does is keep secrets in *mutable* buffers that can be
zeroed, keep them out of ``str`` objects wherever possible, ask the OS not to
swap them, and refuse to leak them through repr, pickling or copying.

- ``SecretBytes``: bytearray-backed secret, masked repr, no pickle/copy, wiped
  on ``wipe()``, on context exit and on garbage collection.
- ``wipe`` / ``wipe_bytes``: zero a bytearray, or (CPython only, layout checked)
  a fresh immutable ``bytes`` object that the caller owns exclusively.
- ``lock_pages`` / ``unlock_pages``: mlock / VirtualLock, best effort.
- ``read_secret``: no-echo prompt that returns a bytearray, never a ``str``,
  on POSIX terminals.
- ``harden_process``: no core dumps, not ptrace-dumpable on Linux, private umask.
"""
from __future__ import annotations

import ctypes
import hmac
import os
import sys

__all__ = [
    "SecretBytes", "wipe", "wipe_bytes", "own_bytes", "lock_pages",
    "unlock_pages", "read_secret", "harden_process",
]


# ---------------------------------------------------------------- page locking
def _addr_len(buf: bytearray):
    n = len(buf)
    if n == 0:
        return None
    arr = (ctypes.c_char * n).from_buffer(buf)
    addr = ctypes.addressof(arr)
    del arr  # release the buffer export so the bytearray stays usable
    return addr, n


def lock_pages(buf: bytearray) -> bool:
    """Ask the OS to keep this buffer out of swap. Returns False if unavailable."""
    try:
        found = _addr_len(buf)
        if found is None:
            return False
        addr, n = found
        if os.name == "nt":
            return bool(ctypes.windll.kernel32.VirtualLock(ctypes.c_void_p(addr), ctypes.c_size_t(n)))
        libc = ctypes.CDLL(None, use_errno=True)
        return libc.mlock(ctypes.c_void_p(addr), ctypes.c_size_t(n)) == 0
    except Exception:
        return False


def unlock_pages(buf: bytearray) -> bool:
    try:
        found = _addr_len(buf)
        if found is None:
            return False
        addr, n = found
        if os.name == "nt":
            return bool(ctypes.windll.kernel32.VirtualUnlock(ctypes.c_void_p(addr), ctypes.c_size_t(n)))
        libc = ctypes.CDLL(None, use_errno=True)
        return libc.munlock(ctypes.c_void_p(addr), ctypes.c_size_t(n)) == 0
    except Exception:
        return False


# --------------------------------------------------------------------- wiping
def wipe(buf) -> None:
    """Zero a bytearray or SecretBytes in place. Anything else is ignored."""
    if isinstance(buf, SecretBytes):
        buf.wipe()
    elif isinstance(buf, bytearray):
        buf[:] = bytes(len(buf))


# In CPython the payload of a bytes object starts right after the fixed header.
_BYTES_PAYLOAD_OFFSET = sys.getsizeof(b"") - 1


def wipe_bytes(data: bytes) -> bool:
    """Best-effort zeroing of an immutable ``bytes`` object (CPython only).

    Only call this on an object you created and no longer share. Objects shorter
    than two bytes are skipped because CPython caches them. The memory layout is
    verified before writing; if it does not match, nothing is written.
    """
    if sys.implementation.name != "cpython" or type(data) is not bytes or len(data) < 2:
        return False
    try:
        addr = id(data) + _BYTES_PAYLOAD_OFFSET
        if ctypes.string_at(addr, len(data)) != data:
            return False
        ctypes.memset(addr, 0, len(data))
        return True
    except Exception:
        return False


def own_bytes(value) -> tuple[bytes, bool]:
    """Return (bytes, owned). ``owned`` is True when the bytes are a fresh copy
    that the caller may wipe; False when it is the caller's own object."""
    if isinstance(value, SecretBytes):
        return value.reveal_bytes(), True
    if type(value) is bytes:
        return value, False
    return bytes(value), True


# ---------------------------------------------------------------- SecretBytes
class SecretBytes:
    """A secret held in a mutable, lockable, wipeable buffer.

    It never prints its contents, cannot be pickled or copied by accident, and
    zeroes itself when wiped, when used as a context manager, or when collected.
    Call ``reveal*`` only at the moment the plaintext is really needed.
    """

    __slots__ = ("_buf", "_locked", "_wiped")

    def __init__(self, data=b""):
        if isinstance(data, SecretBytes):
            data._check()
            data = data._buf
        self._buf = bytearray(data)
        self._wiped = False
        self._locked = lock_pages(self._buf)

    @classmethod
    def adopt(cls, buf: bytearray) -> "SecretBytes":
        """Take ownership of an existing bytearray without copying it."""
        self = cls.__new__(cls)
        self._buf = buf
        self._wiped = False
        self._locked = lock_pages(buf)
        return self

    def _check(self) -> None:
        if self._wiped:
            raise ValueError("secret has been wiped")

    # -- access ----------------------------------------------------------
    def reveal(self) -> memoryview:
        """Read-only view of the live buffer (no copy). Release it when done."""
        self._check()
        return memoryview(self._buf).toreadonly()

    def reveal_bytes(self) -> bytes:
        """Immutable copy. The caller should ``wipe_bytes`` it when finished."""
        self._check()
        return bytes(self._buf)

    def reveal_text(self) -> str:
        """Text copy for display. Python strs cannot be wiped; use sparingly."""
        self._check()
        return self._buf.decode("utf-8", errors="replace")

    def copy(self) -> "SecretBytes":
        self._check()
        return SecretBytes(self)

    def wipe(self) -> None:
        buf = getattr(self, "_buf", None)
        if buf is None:
            return
        buf[:] = bytes(len(buf))
        if self._locked:
            unlock_pages(buf)
            self._locked = False
        self._wiped = True

    # -- behaviour -------------------------------------------------------
    def __len__(self) -> int:
        return 0 if self._wiped else len(self._buf)

    def __bool__(self) -> bool:
        return len(self) > 0

    def __eq__(self, other):
        if isinstance(other, SecretBytes):
            if self._wiped or other._wiped:
                return False
            return hmac.compare_digest(self._buf, other._buf)
        return NotImplemented

    __hash__ = None  # type: ignore[assignment]

    def __repr__(self) -> str:
        return f"<SecretBytes len={len(self)}>"

    __str__ = __repr__

    def __format__(self, spec: str) -> str:
        return repr(self)

    def __reduce_ex__(self, protocol):
        raise TypeError("SecretBytes cannot be pickled")

    def __copy__(self):
        raise TypeError("use SecretBytes.copy() to copy a secret explicitly")

    def __deepcopy__(self, memo):
        raise TypeError("use SecretBytes.copy() to copy a secret explicitly")

    def __enter__(self) -> "SecretBytes":
        return self

    def __exit__(self, *exc) -> None:
        self.wipe()

    def __del__(self) -> None:
        try:
            self.wipe()
        except Exception:
            pass


# ----------------------------------------------------------------- terminal I/O
def read_secret(prompt: str, max_len: int = 4096) -> bytearray:
    """Read one line without echo.

    On a POSIX terminal the bytes go straight from the tty into a preallocated
    bytearray, so no ``str`` copy is created. Elsewhere (pipes, IDE consoles,
    Windows) it falls back to ``getpass`` and the str copy cannot be wiped.
    """
    fd = None
    try:
        import termios  # noqa: F401  (POSIX only)

        candidate = sys.stdin.fileno()
        if os.isatty(candidate):
            fd = candidate
    except Exception:
        fd = None
    if fd is not None:
        return _read_tty(fd, prompt, max_len)

    import getpass

    text = getpass.getpass(prompt)
    out = bytearray(text.encode("utf-8"))
    del text
    return out


def _read_tty(fd: int, prompt: str, max_len: int) -> bytearray:
    import termios

    saved = termios.tcgetattr(fd)
    quiet = termios.tcgetattr(fd)
    quiet[3] &= ~termios.ECHO
    buf = bytearray(max_len)
    n = 0
    too_long = False
    result = None
    sys.stderr.write(prompt)
    sys.stderr.flush()
    try:
        termios.tcsetattr(fd, termios.TCSADRAIN, quiet)
        while True:
            ch = os.read(fd, 1)
            if ch == b"":
                if n == 0:
                    raise EOFError
                break
            if ch in (b"\n", b"\r"):
                break
            if n >= max_len:
                too_long = True
                continue  # keep draining the line, but store nothing more
            buf[n] = ch[0]
            n += 1
        if too_long:
            raise ValueError("input too long")
        result = bytearray(n)
        result[:] = memoryview(buf)[:n]
        return result
    except BaseException:
        if result is not None:
            wipe(result)
        raise
    finally:
        wipe(buf)
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)
        sys.stderr.write("\n")
        sys.stderr.flush()


# -------------------------------------------------------------- process hardening
def harden_process() -> list[str]:
    """Apply process-level protections. Returns the names of those that worked."""
    applied: list[str] = []
    try:
        os.umask(0o077)
        applied.append("umask")
    except OSError:
        pass
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        applied.append("no_core_dumps")
    except (ImportError, ValueError, OSError):
        pass
    if sys.platform.startswith("linux"):
        try:
            libc = ctypes.CDLL(None)
            if libc.prctl(4, 0, 0, 0, 0) == 0:  # PR_SET_DUMPABLE = 0
                applied.append("not_dumpable")
        except Exception:
            pass
    return applied
