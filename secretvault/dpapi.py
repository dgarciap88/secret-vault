"""DPAPI de Windows: cifra datos ligados a la cuenta de usuario actual."""

import ctypes
import sys
from ctypes import wintypes

_UI_FORBIDDEN = 0x1
_ENTROPY = b"secretvault/unseal/v1"


class _Blob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _blob(data: bytes) -> _Blob:
    buf = ctypes.create_string_buffer(data, len(data))
    return _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))


def _call(function_name: str, data: bytes, salt: bytes) -> bytes:
    if sys.platform != "win32":
        raise OSError("El desbloqueo automático usa DPAPI y solo funciona en Windows")
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    source, entropy, result = _blob(data), _blob(salt), _Blob()
    ok = getattr(crypt32, function_name)(
        ctypes.byref(source), None, ctypes.byref(entropy), None, None,
        _UI_FORBIDDEN, ctypes.byref(result),
    )
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(result.pbData, result.cbData)
    finally:
        kernel32.LocalFree(result.pbData)


def protect(data: bytes, salt: bytes = _ENTROPY) -> bytes:
    return _call("CryptProtectData", data, salt)


def unprotect(data: bytes, salt: bytes = _ENTROPY) -> bytes:
    return _call("CryptUnprotectData", data, salt)
