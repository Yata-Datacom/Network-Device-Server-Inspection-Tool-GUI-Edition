"""Credential protection for Network Inspection Studio.

Profile passwords are encrypted at rest; the protection tier depends on the
platform and what is installed:

1. **Windows DPAPI** (current user) — token ``dpapi:1:<base64>``. Always
   available on Windows, no extra dependency.
2. **Keyfile + Fernet** (Linux / macOS, or anywhere DPAPI is unavailable) —
   token ``file:1:<base64>``. Uses the optional ``cryptography`` package with a
   random 256-bit key stored at ``~/.config/network_inspection_studio/vault.key``
   with 0600 permissions (created on first use). This is *not* as strong as
   DPAPI (anyone who can read the home directory can read the key too), but it
   is real encryption at rest instead of clear text, and it survives profile
   JSON backups leaking.
3. **Plain (downgrade)** — token ``plain:1:<base64>``. Only used when neither
   of the above is available (e.g. ``cryptography`` not installed on Linux).
   The UI clearly labels this as a downgrade.

``unprotect()`` never raises: tokens it cannot decrypt (e.g. a DPAPI token
opened on Linux, or a keyfile that went missing) come back as ``""`` so the
caller can treat the password as "needs re-entry"; ``protect()`` on Windows
never silently downgrades to plaintext — a DPAPI failure raises ``RuntimeError``.
"""

from __future__ import annotations

import base64
import ctypes
import os
import sys

DPAPI_PREFIX = "dpapi:1:"
FILE_PREFIX = "file:1:"
PLAIN_PREFIX = "plain:1:"

_VAULT_DIR = os.path.join(os.path.expanduser("~"), ".config",
                          "network_inspection_studio")
_VAULT_KEY = os.path.join(_VAULT_DIR, "vault.key")


class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32),
                ("pbData", ctypes.POINTER(ctypes.c_ubyte))]


def _make_blob(data: bytes):
    buf = ctypes.create_string_buffer(data, len(data))
    blob = _DataBlob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte)))
    return blob, buf


def _dpapi_available() -> bool:
    return sys.platform == "win32"


def _protect_dpapi(text: str) -> str | None:
    if not _dpapi_available():
        return None
    try:
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        crypt32.CryptProtectData.argtypes = [
            ctypes.POINTER(_DataBlob), ctypes.c_wchar_p,
            ctypes.POINTER(_DataBlob), ctypes.c_void_p, ctypes.c_void_p,
            ctypes.c_uint32, ctypes.POINTER(_DataBlob)]
        crypt32.CryptProtectData.restype = ctypes.c_bool
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        data = text.encode("utf-8")
        blob_in, _buf = _make_blob(data)
        blob_out = _DataBlob()
        ok = crypt32.CryptProtectData(
            ctypes.byref(blob_in), "Network Inspection Studio", None, None, None, 0x1,
            ctypes.byref(blob_out))
        if not ok:
            return None
        try:
            raw = ctypes.string_at(blob_out.pbData, blob_out.cbData)
        finally:
            kernel32.LocalFree(blob_out.pbData)
        return DPAPI_PREFIX + base64.b64encode(raw).decode("ascii")
    except Exception:
        return None


def _unprotect_dpapi(token: str) -> str | None:
    if not _dpapi_available():
        return None
    try:
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        crypt32.CryptUnprotectData.argtypes = [
            ctypes.POINTER(_DataBlob), ctypes.c_void_p,
            ctypes.POINTER(_DataBlob), ctypes.c_void_p, ctypes.c_void_p,
            ctypes.c_uint32, ctypes.POINTER(_DataBlob)]
        crypt32.CryptUnprotectData.restype = ctypes.c_bool
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        raw = base64.b64decode(token[len(DPAPI_PREFIX):])
        blob_in, _buf = _make_blob(raw)
        blob_out = _DataBlob()
        ok = crypt32.CryptUnprotectData(
            ctypes.byref(blob_in), None, None, None, None, 0x1,
            ctypes.byref(blob_out))
        if not ok:
            return None
        try:
            data = ctypes.string_at(blob_out.pbData, blob_out.cbData)
        finally:
            kernel32.LocalFree(blob_out.pbData)
        return data.decode("utf-8")
    except Exception:
        return None


# ── tier 2: keyfile + Fernet (non-Windows) ────────────────────────────────

def _fernet_module():
    """Import cryptography.fernet, or None when it is not installed."""
    try:
        from cryptography.fernet import Fernet  # noqa: F401
        return Fernet
    except Exception:
        return None


def vault_key_path() -> str:
    """Path of the local keyfile (overridable in tests)."""
    return _VAULT_KEY


def _load_or_create_fernet():
    """Return a Fernet instance backed by the 0600 keyfile, or None.

    Creates the keyfile (and its directory) on first use. Returns None when
    ``cryptography`` is not installed or the keyfile cannot be written —
    callers then fall back to the plain tier.
    """
    Fernet = _fernet_module()
    if Fernet is None:
        return None
    try:
        path = vault_key_path()
        if os.path.exists(path):
            with open(path, "rb") as fh:
                key = fh.read().strip()
        else:
            key = Fernet.generate_key()
            os.makedirs(os.path.dirname(path), exist_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(key)
        return Fernet(key)
    except Exception:
        return None


def _protect_file(text: str) -> str | None:
    fernet = _load_or_create_fernet()
    if fernet is None:
        return None
    try:
        token = fernet.encrypt(text.encode("utf-8"))
        return FILE_PREFIX + base64.urlsafe_b64encode(token).decode("ascii")
    except Exception:
        return None


def _unprotect_file(token: str) -> str | None:
    fernet = _load_or_create_fernet()
    if fernet is None:
        return None
    try:
        raw = base64.urlsafe_b64decode(token[len(FILE_PREFIX):])
        return fernet.decrypt(raw).decode("utf-8")
    except Exception:
        return None


# ── public API ────────────────────────────────────────────────────────────

def protect(text: str) -> str:
    text = "" if text is None else str(text)
    if _dpapi_available():
        token = _protect_dpapi(text)
        if token is None:
            # 宁可失败也不把 Windows 用户的密码静默降级成明文
            raise RuntimeError(
                "DPAPI 加密失败，已拒绝保存（不会降级为明文）。"
                "请确认当前 Windows 用户配置文件完好后重试。")
        return token
    token = _protect_file(text)
    if token:
        return token
    return PLAIN_PREFIX + base64.b64encode(text.encode("utf-8")).decode("ascii")


def unprotect(token: str) -> str:
    token = token or ""
    if token.startswith(DPAPI_PREFIX):
        value = _unprotect_dpapi(token)
        return value if value is not None else ""
    if token.startswith(FILE_PREFIX):
        value = _unprotect_file(token)
        return value if value is not None else ""
    if token.startswith(PLAIN_PREFIX):
        try:
            return base64.b64decode(token[len(PLAIN_PREFIX):]).decode("utf-8")
        except Exception:
            return ""
    return token


def protection_kind(token: str) -> str:
    if token.startswith(DPAPI_PREFIX):
        return "dpapi"
    if token.startswith(FILE_PREFIX):
        return "file"
    if token.startswith(PLAIN_PREFIX):
        return "plain"
    return "raw"


def protection_label() -> str:
    if _dpapi_available():
        return "Windows DPAPI（当前用户）"
    if _fernet_module() is not None:
        return "本机密钥文件加密（Fernet，~/.config 下 0600 密钥）"
    return "明文（当前平台无 DPAPI 且未安装 cryptography）"
