"""ring_rules 回归测试：覆盖审查发现的 M1/M2 修复。

M1: D12 判据 B 在「正常电源数归零」时必须仍报告警（旧代码 `if n1 and n2 and n2 < n1`
    中 n2=0 为 falsy，双电源全挂时静默）。
M2: broadcast_group_tolerance_pct 显式配 0 时不得被静默改回默认 20。
"""
from __future__ import annotations

import ring_rules


def _snap(power_states):
    return {"device": "SW1", "power": [{"id": str(i + 1), "status": s}
                                        for i, s in enumerate(power_states)]}


def test_d12_all_power_down_reports_redundancy_loss():
    s1 = _snap(["Normal", "Normal"])
    s2 = _snap(["", ""])  # 状态字段丢失/为空：判据 A 不触发，判据 B 必须兜底
    alerts = ring_rules.rule_d12_power(s1, s2)
    assert any("变为 0" in a.get("evidence", "") for a in alerts), alerts


def test_d12_partial_loss_still_reports():
    s1 = _snap(["Normal", "Normal"])
    s2 = _snap(["Normal", "Fault"])
    alerts = ring_rules.rule_d12_power(s1, s2)
    assert len(alerts) >= 2  # 判据 A（Fault）+ 判据 B（冗余丢失）


def _storm_snap(bcast_1, bcast_2, ts):
    return {"device": "SW1", "ts": ts, "interfaces": [
        {"name": "GE0/0/1", "bcast": bcast_1, "mcast": 0},
        {"name": "GE0/0/2", "bcast": bcast_2, "mcast": 0},
    ]}


def test_d4_zero_tolerance_not_grouped():
    # pps 500 vs 580（差 16%）：默认 ±20% 会成组；tol=0 必须分成两条
    s1 = _storm_snap(0, 0, 0)
    s2 = _storm_snap(500, 580, 1)
    strict = ring_rules.rule_d4_broadcast_storm(
        s1, s2, rules={"broadcast_pps": 100, "broadcast_group_tolerance_pct": 0},
        interval_seconds=1)
    assert strict and all(not a.get("grouped") for a in strict), strict
    assert len(strict) == 2


def test_merged_tc_partial_user_dict_keeps_defaults():
    # 用户只配 core 档时，其余档位应保留内置默认，而不是回退硬编码 5
    merged = ring_rules._merged_tc({"tc_per_minute": {"core": 99}})
    assert merged["core"] == 99
    defaults = ring_rules.DEFAULTS["tc_per_minute"]
    assert merged["aggregation"] == defaults["aggregation"]
    assert merged["access"] == defaults["access"]


def test_d4_default_tolerance_groups_similar_rates():
    s1 = _storm_snap(0, 0, 0)
    s2 = _storm_snap(500, 580, 1)
    loose = ring_rules.rule_d4_broadcast_storm(
        s1, s2, rules={"broadcast_pps": 100}, interval_seconds=1)
    grouped = [a for a in loose if a.get("grouped")]
    assert len(grouped) == 1 and grouped[0]["port_count"] == 2, loose
