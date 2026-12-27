#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_platform_compat.py —— 跨平台兼容测试（v6.4.0 Linux 移植）

覆盖平台分支逻辑（只测命令构造 / 输出解析 / 凭据层级，不碰真实设备与网络）：
1. ``icmp_ping``     —— Windows(-n/-w + GBK) 与 Linux/macOS(-c/-W + UTF-8) 分支；
2. ``_arp_lookup``   —— Windows ``arp -a`` / Linux ``ip neigh`` / ``arp -an`` 回退；
3. ``detect_gateways`` —— Windows PowerShell 与 Linux ``ip -4 route`` 解析、去重；
4. ``netinspect_secrets`` —— Fernet 密钥文件层级往返、DPAPI token 在非 Windows
   下安全返回空串、无 cryptography 时的明文降级。

所有 subprocess 调用都用 monkeypatch 换成假实现；同一组用例分别跑在引擎的
两份镜像上：v3（net_inspect_gui）与 v5（net_inspect_gui_v5，V6 实际加载的一份）。
本文件在 Windows 与 Linux（含 CI 的 xvfb 环境）都应全绿。
"""
from __future__ import annotations

import os
import sys

import pytest

import net_inspect_v6  # noqa: F401  —— 导入副作用：把 v5/ 加进 sys.path
import net_inspect_gui as v3
import net_inspect_gui_v5 as v5

import netinspect_secrets as vault

ENGINE_MODULES = [
    pytest.param(v3, id="v3"),
    pytest.param(v5, id="v5"),
]


class _FakeCompleted:
    """subprocess.run 的假返回值（只需要 stdout / returncode）。"""

    def __init__(self, stdout: str = "", returncode: int = 0):
        self.stdout = stdout
        self.returncode = returncode


def _install_fake_run(monkeypatch, module, table: dict) -> list:
    """把 module.subprocess.run 换成按 argv 前缀分发的假实现。

    table 的键是命令前 1~2 个 argv 元素拼成的串（如 ``"ping"``、``"ip neigh"``、
    ``"arp -an"``），值是假 stdout。返回 calls 列表，元素为 (argv, kwargs)。
    """
    calls: list = []

    def run(cmd, **kwargs):
        calls.append((list(cmd), kwargs))
        parts = [str(c) for c in cmd]
        for n in (2, 1):
            key = " ".join(parts[:n])
            if key in table:
                return _FakeCompleted(table[key])
        return _FakeCompleted("")

    monkeypatch.setattr(module.subprocess, "run", run)
    return calls


# ── icmp_ping ─────────────────────────────────────────────────────────────

LINUX_PING_OK = (
    "PING 192.0.2.1 (192.0.2.1) 56(84) bytes of data.\n"
    "64 bytes from 192.0.2.1: icmp_seq=1 ttl=64 time=1.23 ms\n"
    "64 bytes from 192.0.2.1: icmp_seq=2 ttl=64 time=2.5 ms\n"
    "\n"
    "--- 192.0.2.1 ping statistics ---\n"
    "2 packets transmitted, 2 received, 0% packet loss, time 3001ms\n"
)

WINDOWS_PING_OK = (
    "正在 Ping 192.0.2.1 具有 32 字节的数据:\n"
    "来自=192.0.2.1 的回复: 字节=32 时间=1ms TTL=64\n"
    "来自=192.0.2.1 的回复: 字节=32 时间=3ms TTL=64\n"
)


@pytest.mark.parametrize("module", ENGINE_MODULES)
def test_icmp_ping_linux_branch(module, monkeypatch):
    monkeypatch.setattr(os, "name", "posix")
    calls = _install_fake_run(monkeypatch, module, {"ping": LINUX_PING_OK})
    reachable, rtts, err = module.icmp_ping("192.0.2.1", count=2, timeout=1.5)
    assert reachable is True and err is None
    assert rtts == [1.23, 2.5]
    argv, kwargs = calls[0]
    assert argv == ["ping", "-c", "2", "-W", "1.5", "192.0.2.1"]
    assert kwargs.get("encoding") == "utf-8"
    assert "creationflags" not in kwargs


@pytest.mark.parametrize("module", ENGINE_MODULES)
def test_icmp_ping_windows_branch(module, monkeypatch):
    monkeypatch.setattr(os, "name", "nt")
    calls = _install_fake_run(monkeypatch, module, {"ping": WINDOWS_PING_OK})
    reachable, rtts, err = module.icmp_ping("192.0.2.1", count=2, timeout=2.0)
    assert reachable is True and err is None
    assert rtts == [1.0, 3.0]
    argv, kwargs = calls[0]
    assert argv == ["ping", "-n", "2", "-w", "2000", "192.0.2.1"]
    assert "creationflags" in kwargs


@pytest.mark.parametrize("module", ENGINE_MODULES)
def test_icmp_ping_unreachable_linux(module, monkeypatch):
    monkeypatch.setattr(os, "name", "posix")
    out = (
        "PING 198.51.100.10 (198.51.100.10) 56(84) bytes of data.\n"
        "\n"
        "--- 198.51.100.10 ping statistics ---\n"
        "4 packets transmitted, 0 received, 100% packet loss, time 3064ms\n"
    )
    _install_fake_run(monkeypatch, module, {"ping": out})
    reachable, rtts, err = module.icmp_ping("198.51.100.10", count=4, timeout=1.0)
    assert reachable is False and err is None


# ── _arp_lookup ───────────────────────────────────────────────────────────

@pytest.mark.parametrize("module", ENGINE_MODULES)
def test_arp_lookup_linux_ip_neigh(module, monkeypatch):
    monkeypatch.setattr(os, "name", "posix")
    table = {"ip neigh": "192.0.2.1 dev eth0 lladdr a4:bb:cc:dd:ee:ff REACHABLE\n"}
    _install_fake_run(monkeypatch, module, table)
    assert module._arp_lookup("192.0.2.1") == "a4:bb:cc:dd:ee:ff"


@pytest.mark.parametrize("module", ENGINE_MODULES)
def test_arp_lookup_linux_arp_fallback(module, monkeypatch):
    monkeypatch.setattr(os, "name", "posix")
    table = {
        "ip neigh": "",
        "arp -an": "? (192.0.2.1) at a4:bb:cc:dd:ee:ff [ether] on eth0\n",
    }
    _install_fake_run(monkeypatch, module, table)
    assert module._arp_lookup("192.0.2.1") == "a4:bb:cc:dd:ee:ff"


@pytest.mark.parametrize("module", ENGINE_MODULES)
def test_arp_lookup_windows(module, monkeypatch):
    monkeypatch.setattr(os, "name", "nt")
    table = {"arp -a": (
        "接口: 192.0.2.10 --- 0xa\n"
        "  Internet 地址         物理地址              类型\n"
        "  192.0.2.1           aa-bb-cc-dd-ee-ff     静态\n"
    )}
    _install_fake_run(monkeypatch, module, table)
    assert module._arp_lookup("192.0.2.1") == "aa:bb:cc:dd:ee:ff"


# ── detect_gateways ───────────────────────────────────────────────────────

IP_ROUTE_OUT = (
    "default via 192.168.1.1 dev eth0 proto dhcp metric 100\n"
    "default via 192.168.1.1 dev wlan0 metric 50\n"
    "default via 10.10.0.1 dev tun0 metric 25\n"
)


@pytest.mark.parametrize("module", ENGINE_MODULES)
def test_detect_gateways_linux(module, monkeypatch):
    monkeypatch.setattr(module.platform, "system", lambda: "Linux")
    _install_fake_run(monkeypatch, module, {"ip -4": IP_ROUTE_OUT})
    results = module.detect_gateways()
    # 同一网关 192.168.1.1 出现在两块网卡 → 只保留第一条；10.10.0.1 保留
    assert results == [("192.168.1.1  (eth0)", "192.168.1.1"),
                       ("10.10.0.1  (tun0)", "10.10.0.1")]


@pytest.mark.parametrize("module", ENGINE_MODULES)
def test_detect_gateways_windows(module, monkeypatch):
    monkeypatch.setattr(module.platform, "system", lambda: "Windows")
    calls = _install_fake_run(monkeypatch, module, {"powershell": "192.168.1.1|WLAN\n"})
    results = module.detect_gateways()
    assert results == [("192.168.1.1  (WLAN)", "192.168.1.1")]
    argv, kwargs = calls[0]
    assert argv[0] == "powershell"
    assert "creationflags" in kwargs


# ── netinspect_secrets ────────────────────────────────────────────────────

def test_secrets_file_tier_roundtrip(tmp_path, monkeypatch):
    """非 Windows + 装有 cryptography：Fernet 密钥文件层级可往返，密钥 0600。"""
    if vault._fernet_module() is None:
        pytest.skip("cryptography 未安装")
    monkeypatch.setattr(vault, "_dpapi_available", lambda: False)
    key_file = tmp_path / "vault.key"
    monkeypatch.setattr(vault, "_VAULT_KEY", str(key_file))
    token = vault.protect("s3cret-value")
    assert token.startswith("file:1:")
    assert "s3cret-value" not in token
    assert vault.unprotect(token) == "s3cret-value"
    assert key_file.exists()
    if os.name != "nt":
        assert key_file.stat().st_mode & 0o777 == 0o600


def test_secrets_dpapi_token_unreadable_off_windows(monkeypatch):
    """DPAPI token 拿到非 Windows 上解不开 → 安全返回空串（UI 当"需重输"处理）。"""
    monkeypatch.setattr(sys, "platform", "linux")
    assert vault.unprotect("dpapi:1:Zm9v") == ""
    assert vault.protection_kind("dpapi:1:Zm9v") == "dpapi"


def test_secrets_plain_fallback(monkeypatch):
    """无 DPAPI 且无 cryptography：降级明文层级，仍可往返（UI 会标注降级）。"""
    monkeypatch.setattr(vault, "_dpapi_available", lambda: False)
    monkeypatch.setattr(vault, "_fernet_module", lambda: None)
    token = vault.protect("hello")
    assert token.startswith("plain:1:")
    assert vault.unprotect(token) == "hello"
    assert "明文" in vault.protection_label()
