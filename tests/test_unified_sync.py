"""阶段 2 双写钩子测试：env 未设/库缺失 → no-op；钩子调用形状（仅元数据、不含凭据）。"""

from __future__ import annotations

import json
import os
import sys
import types

import pytest

import net_inspect_v6 as v6


class _FakeStore:
    """记录 sync_local_tool 调用，替代真实共享文件。"""

    def __init__(self):
        self.calls: list[tuple[str, dict]] = []
        self.impl = None  # 可选覆盖：模拟共享文件异常等场景

    def sync_local_tool(self, tool, local_data, shared_path=None, **kwargs):
        if self.impl is not None:
            return self.impl(tool, local_data)
        self.calls.append((tool, local_data))
        return types.SimpleNamespace(added=[], updated=[], skipped=[])


@pytest.fixture
def fake_store(monkeypatch):
    fake = _FakeStore()
    module = types.ModuleType("inventory_store")
    module.sync_local_tool = fake.sync_local_tool
    monkeypatch.setitem(sys.modules, "inventory_store", module)
    return fake


@pytest.fixture
def profiles_file(monkeypatch, tmp_path):
    """把 PROFILES_FILE 指到 tmp，避免写仓库目录。"""
    path = tmp_path / "profiles.json"
    monkeypatch.setattr(v6.base, "PROFILES_FILE", str(path))
    return path


def _write(profiles: list) -> None:
    # _write_profiles 的函数体不读 self（只依赖 base.PROFILES_FILE），
    # 直接非绑定调用，避免为写盘拖起整个 Tk 界面
    v6.InspectionStudio._write_profiles(None, profiles)  # type: ignore[attr-defined]


_SAMPLE = [{"name": "fw-01", "host": "10.2.0.1", "port": 22,
            "devtype": "huawei", "user": "adminuser", "password": "s3cr3t"}]


def test_write_without_env_is_noop(monkeypatch, profiles_file):
    monkeypatch.delenv("UNIFIED_INVENTORY_DIR", raising=False)
    _write(_SAMPLE)  # 不得抛异常
    assert os.path.isfile(profiles_file)
    assert not (profiles_file.parent / "unified_inventory.json").exists()


def test_write_with_env_but_library_missing_is_noop(monkeypatch, profiles_file):
    monkeypatch.setenv("UNIFIED_INVENTORY_DIR", str(profiles_file.parent / "shared"))
    # sys.modules 置 None → import inventory_store 抛 ImportError
    monkeypatch.setitem(sys.modules, "inventory_store", None)
    _write(_SAMPLE)  # 不得抛异常
    assert os.path.isfile(profiles_file)


def test_write_error_never_blocks_save(monkeypatch, profiles_file, fake_store):
    monkeypatch.setenv("UNIFIED_INVENTORY_DIR", str(profiles_file.parent / "shared"))

    def _boom(tool, local_data, shared_path=None, **kwargs):
        raise RuntimeError("shared file exploded")

    fake_store.impl = _boom
    _write(_SAMPLE)  # 不得抛异常
    assert os.path.isfile(profiles_file)


def test_hook_call_shape_without_credentials(monkeypatch, profiles_file, fake_store):
    monkeypatch.setenv("UNIFIED_INVENTORY_DIR", str(profiles_file.parent / "shared"))
    _write(_SAMPLE)

    assert len(fake_store.calls) == 1
    tool, snapshot = fake_store.calls[0]
    assert tool == "perch"
    prof = snapshot["profiles"][0]
    # 白名单快照：只带元数据，user/password 绝不进
    assert prof == {"name": "fw-01", "host": "10.2.0.1", "port": 22, "devtype": "huawei"}
    blob = json.dumps(snapshot, ensure_ascii=False)
    assert "s3cr3t" not in blob
    assert "adminuser" not in blob