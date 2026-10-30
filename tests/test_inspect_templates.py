# -*- coding: utf-8 -*-
"""内置巡检方案库（BUILTIN_INSPECT_TEMPLATES + inspect_templates.json 合并）测试。"""

from __future__ import annotations

import json
import os
import sys

import pytest

# v5 目录 append 到 sys.path 末尾（不能 insert(0)：根目录 ring_parsers 同名模块优先，
# 否则会污染 test_ring_parsers 对根模块的导入）
V5_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "v5")
if V5_DIR not in sys.path:
    sys.path.append(V5_DIR)

import net_inspect_gui_v5 as gui  # noqa: E402

EXPECTED_TEMPLATES = {"硬件健康", "链路与拓扑", "路由协议", "安全基线", "服务与DHCP", "Linux 深度巡检"}
DEVICE_TYPES = {"huawei", "cisco", "h3c", "ruijie", "linux"}


@pytest.fixture(scope="module")
def templates() -> dict:
    return gui.load_inspect_templates()


def test_builtin_templates_present(templates):
    assert EXPECTED_TEMPLATES <= set(templates)


def test_every_command_nonempty(templates):
    for name, tpl in templates.items():
        assert isinstance(tpl.get("desc"), str), name
        for devtype, cmds in (tpl.get("commands") or {}).items():
            assert cmds, f"{name}/{devtype} 命令集为空"
            for title, cmd in cmds.items():
                assert title.strip() and cmd.strip(), f"{name}/{devtype}/{title} 标题或命令为空"
                assert "::" not in title, f"{name}/{devtype}/{title} 标题不能包含 ::"


def test_known_vendors_covered(templates):
    covered = set()
    for tpl in templates.values():
        covered |= set(tpl.get("commands") or {})
    assert {"huawei", "cisco", "h3c"} <= covered, "至少覆盖华为/思科/新华三"


def test_commands_use_display_or_show_by_vendor(templates):
    """华为/H3C 用 display，思科/锐捷用 show —— 抓命令写串的低级错误。"""
    for name, tpl in templates.items():
        for devtype, cmds in (tpl.get("commands") or {}).items():
            for title, cmd in cmds.items():
                low = cmd.lower()
                if devtype in ("huawei", "h3c"):
                    assert low.startswith(("display", "undo")), f"{name}/{devtype}/{title}: {cmd}"
                elif devtype in ("cisco", "ruijie"):
                    assert low.startswith("show"), f"{name}/{devtype}/{title}: {cmd}"


def test_user_json_overrides_builtin(tmp_path, monkeypatch):
    """inspect_templates.json 同名方案整体覆盖内置；损坏文件静默回退内置。"""
    user = {
        "templates": {
            "硬件健康": {"desc": "custom", "commands": {"huawei": {"自定义命令": "display clock"}}},
            "现场专用": {"desc": "site", "commands": {"cisco": {"Ping 网关": "ping 192.0.2.254"}}},
            "坏方案": {"desc": "x", "commands": "not-a-dict"},
        }
    }
    f = tmp_path / "inspect_templates.json"
    f.write_text(json.dumps(user, ensure_ascii=False), encoding="utf-8")
    monkeypatch.setattr(gui, "INSPECT_TEMPLATES_FILE", str(f))
    merged = gui.load_inspect_templates()
    assert merged["硬件健康"]["desc"] == "custom"
    assert merged["硬件健康"]["commands"] == {"huawei": {"自定义命令": "display clock"}}
    assert merged["现场专用"]["commands"]["cisco"]["Ping 网关"] == "ping 192.0.2.254"
    assert "坏方案" not in merged  # commands 非 dict 的条目被丢弃
    assert "链路与拓扑" in merged   # 未覆盖的内置方案保留


def test_missing_user_file_falls_back(tmp_path, monkeypatch):
    monkeypatch.setattr(gui, "INSPECT_TEMPLATES_FILE", str(tmp_path / "nope.json"))
    merged = gui.load_inspect_templates()
    assert EXPECTED_TEMPLATES <= set(merged)


def test_corrupt_user_file_falls_back(tmp_path, monkeypatch):
    f = tmp_path / "inspect_templates.json"
    f.write_text("{not json", encoding="utf-8")
    monkeypatch.setattr(gui, "INSPECT_TEMPLATES_FILE", str(f))
    merged = gui.load_inspect_templates()
    assert EXPECTED_TEMPLATES <= set(merged)
