"""Protect small secrets at rest with the Windows Data Protection API (DPAPI).

Secrets are bound to the Windows account the server runs as: a copied database is
useless on another machine or under another account. Off Windows (development only)
values are stored with a `plain:` prefix and a warning is logged.
"""

from __future__ import annotations

import base64
import logging
import sys

log = logging.getLogger(__name__)

# Extra entropy: other programs running as the same account can't decrypt our blobs
# by simply calling CryptUnprotectData without knowing this value.
_ENTROPY = b"Nuvora secret v1"
_PREFIX = "dpapi:"
_PLAIN = "plain:"


class SecretUnavailable(Exception):
    """The value can't be decrypted (e.g. the server now runs under another account)."""


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    class _Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    _crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_Blob), wintypes.LPCWSTR, ctypes.POINTER(_Blob), ctypes.c_void_p,
        ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_Blob)]
    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.POINTER(_Blob), ctypes.c_void_p,
        ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_Blob)]
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _UI_FORBIDDEN = 0x1

    def _blob(data: bytes) -> tuple[_Blob, ctypes.Array]:
        buf = ctypes.create_string_buffer(data, len(data))
        return _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf

    def _call(fn, data: bytes) -> bytes:
        src, _src_buf = _blob(data)
        ent, _ent_buf = _blob(_ENTROPY)
        out = _Blob()
        if not fn(ctypes.byref(src), None, ctypes.byref(ent), None, None, _UI_FORBIDDEN,
                  ctypes.byref(out)):
            raise OSError(ctypes.get_last_error(), "DPAPI call failed")
        try:
            return ctypes.string_at(out.pbData, out.cbData)
        finally:
            _kernel32.LocalFree(out.pbData)

    def _protect(data: bytes) -> bytes:
        return _call(_crypt32.CryptProtectData, data)

    def _unprotect(data: bytes) -> bytes:
        return _call(_crypt32.CryptUnprotectData, data)


def protect(data: bytes) -> str:
    if sys.platform == "win32":
        return _PREFIX + base64.b64encode(_protect(data)).decode()
    log.warning("DPAPI unavailable on this platform: storing a secret unencrypted")
    return _PLAIN + base64.b64encode(data).decode()


def unprotect(value: str) -> bytes:
    try:
        if value.startswith(_PREFIX) and sys.platform == "win32":
            return _unprotect(base64.b64decode(value[len(_PREFIX):]))
        if value.startswith(_PLAIN):
            return base64.b64decode(value[len(_PLAIN):])
    except (OSError, ValueError) as exc:
        raise SecretUnavailable(str(exc)) from exc
    raise SecretUnavailable("unrecognised secret format")
