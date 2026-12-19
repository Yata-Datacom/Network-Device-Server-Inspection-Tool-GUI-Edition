"""Credential vault tests: DPAPI round-trip and no plaintext on disk."""
from __future__ import annotations

import sys
import tkinter as tk

import pytest

import net_inspect_v6 as v6
import netinspect_secrets as vault


def test_vault_roundtrip():
    token = vault.protect("demo-secret")
    assert token.startswith(("dpapi:1:", "plain:1:"))
    assert vault.unprotect(token) == "demo-secret"
    assert vault.unprotect("") == ""


def test_profiles_are_encrypted_on_disk(tmp_path, monkeypatch):
    root = tk.Tk()
    root.withdraw()
    try:
        app = v6.InspectionStudio(root)
        target = tmp_path / "profiles.json"
        monkeypatch.setattr(v6.base, "PROFILES_FILE", str(target))
        profiles = [
            {"name": "demo", "host": "192.0.2.10", "port": 22,
             "user": "demo", "password": "SECRET-VALUE", "devtype": "huawei"},
        ]
        app._write_profiles(profiles)
        text = target.read_text(encoding="utf-8")
        assert "SECRET-VALUE" not in text
        loaded = app._load_profiles()
        assert loaded[0]["password"] == "SECRET-VALUE"
    finally:
        root.destroy()


@pytest.mark.skipif(sys.platform == "win32", reason="DPAPI path on Windows")
def test_keyring_backend_roundtrip(monkeypatch):
    store = {}

    class FakeKeyring:
        @staticmethod
        def set_password(service, username, value):
            store[(service, username)] = value

        @staticmethod
        def get_password(service, username):
            return store.get((service, username))

    monkeypatch.setitem(sys.modules, "keyring", FakeKeyring)
    token = vault.protect("linux-secret", identity="demo")
    assert token == "keyring:1:demo"
    assert store[(vault.KEYRING_SERVICE, "demo")] == "linux-secret"
    assert vault.unprotect(token) == "linux-secret"
    assert vault.protection_kind(token) == "keyring"


@pytest.mark.skipif(sys.platform == "win32", reason="DPAPI path on Windows")
def test_keyring_decrypt_failure_returns_none(monkeypatch):
    class FakeKeyring:
        @staticmethod
        def set_password(service, username, value):
            pass

        @staticmethod
        def get_password(service, username):
            return None

    monkeypatch.setitem(sys.modules, "keyring", FakeKeyring)
    token = vault.protect("linux-secret", identity="demo")
    # 凭据丢失必须显式报 None，而不是静默当成空密码
    assert vault.unprotect(token) is None


@pytest.mark.skipif(sys.platform == "win32", reason="DPAPI path on Windows")
def test_keyring_unavailable_falls_back_to_plain(monkeypatch):
    monkeypatch.setitem(sys.modules, "keyring", None)
    token = vault.protect("linux-secret", identity="demo")
    assert token.startswith(vault.PLAIN_PREFIX)
    assert vault.unprotect(token) == "linux-secret"
