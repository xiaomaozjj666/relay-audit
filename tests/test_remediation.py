"""Tests for deterministic remediation (`Fix:`) guidance & audit rule inventory telemetry."""

from __future__ import annotations

import ast
import json
from pathlib import Path

from relay_audit import audit_bundle, reporter, serve
from relay_audit.models import ChatResult, Finding, ScanConfig, ScanResult, Severity
from relay_audit.remediation import (
    AUDIT_RULE_COUNT,
    AUDIT_RULE_GROUPS,
    AUDIT_RULES,
    CATEGORY_DEFAULT_FIXES,
    get_finding_fix,
    get_finding_rule_id,
    get_rule_inventory,
    resolve_finding_rule,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_audit_rule_inventory_invariants() -> None:
    assert AUDIT_RULE_COUNT == len(AUDIT_RULES)
    assert AUDIT_RULE_COUNT == sum(AUDIT_RULE_GROUPS.values())
    assert AUDIT_RULE_COUNT >= 82
    assert set(AUDIT_RULE_GROUPS) == {
        "model",
        "identity",
        "security",
        "quality",
        "performance",
        "incomplete",
    }

    rule_ids = [r.rule_id for r in AUDIT_RULES]
    assert len(rule_ids) == len(set(rule_ids))
    for rule in AUDIT_RULES:
        assert rule.fix.startswith("Fix: ")
        assert len(rule.fix) > 12

    inv = get_rule_inventory()
    assert inv == {"rule_count": AUDIT_RULE_COUNT, "rule_groups": dict(AUDIT_RULE_GROUPS)}
    # Returned dict is a fresh copy (mutating it cannot corrupt global constants)
    inv["rule_groups"]["security"] = -1
    assert AUDIT_RULE_GROUPS["security"] > 0


def test_every_static_finding_in_analysis_and_scanner_maps_to_explicit_rule() -> None:
    """AST guard: every Finding title emitted by analysis.py & scanner.py has a dedicated rule."""
    unmatched: list[str] = []
    checked = 0
    for rel in ("relay_audit/analysis.py", "relay_audit/scanner.py"):
        tree = ast.parse((REPO_ROOT / rel).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            fn = node.func
            fn_name = (
                fn.id
                if isinstance(fn, ast.Name)
                else (fn.attr if isinstance(fn, ast.Attribute) else "")
            )
            if fn_name != "Finding" or len(node.args) < 2:
                continue
            title_node = node.args[1]
            # Extract static string literals (including simple conditional strings and f-string prefixes)
            candidates: list[str] = []
            if isinstance(title_node, ast.Constant) and isinstance(title_node.value, str):
                candidates.append(title_node.value)
            elif isinstance(title_node, ast.IfExp):
                for branch in (title_node.body, title_node.orelse):
                    if isinstance(branch, ast.Constant) and isinstance(branch.value, str):
                        candidates.append(branch.value)
            elif isinstance(title_node, ast.JoinedStr):
                sample = "".join(
                    part.value
                    if isinstance(part, ast.Constant) and isinstance(part.value, str)
                    else "probe"
                    for part in title_node.values
                )
                candidates.append(sample)

            cat = "general"
            if (
                len(node.args) >= 4
                and isinstance(node.args[3], ast.Constant)
                and isinstance(node.args[3].value, str)
            ):
                cat = node.args[3].value

            for title in candidates:
                checked += 1
                if resolve_finding_rule(title, cat) is None:
                    unmatched.append(f"{rel}:{node.lineno} ({cat}): {title!r}")

    assert checked >= 60
    assert not unmatched, "Unmapped Finding titles:\n" + "\n".join(unmatched)


def test_remediation_resolution_and_fallbacks() -> None:
    # Exact rule match
    assert (
        get_finding_rule_id("System Prompt 被静默剥离或篡改", "security")
        == "security.system_prompt_stripped"
    )
    assert "system 消息" in get_finding_fix("System Prompt 被静默剥离或篡改", "security")

    # Cross-group fallback when caller passes a different category
    assert (
        get_finding_rule_id("疑似假流式 / 整包缓冲输出", "general")
        == "performance.fake_stream_buffered"
    )

    # Empty title -> None rule, falls back to category default
    assert resolve_finding_rule("", "security") is None
    assert get_finding_rule_id("自定义未知发现", "identity") == "identity.general"
    assert get_finding_fix("自定义未知发现", "identity") == CATEGORY_DEFAULT_FIXES["identity"]
    assert get_finding_rule_id("自定义未知发现", "") == "general.general"
    assert get_finding_fix("自定义未知发现", "unknown_cat") == CATEGORY_DEFAULT_FIXES["general"]

    # Explicit fix override preserves/normalizes "Fix:" prefix
    assert get_finding_fix("任何", "general", "重启网关") == "Fix: 重启网关"
    assert get_finding_fix("任何", "general", "Fix: 直接修复") == "Fix: 直接修复"

    # Dynamic-gateway 2026 rules resolve deterministically without legacy collisions
    dynamic_cases = [
        ("会话中途返回模型漂移", "identity", "identity.route_drift_model"),
        ("会话中途 system_fingerprint 漂移", "identity", "identity.route_drift_fingerprint"),
        ("会话中途响应 ID 前缀家族切换", "identity", "identity.route_drift_id_family"),
        ("会话中途上游路由头漂移", "identity", "identity.route_drift_headers"),
        ("检测到网关静默回退（Fallback）标记", "identity", "identity.silent_fallback_header"),
        ("疑似静默降级至免费/受限配额池", "identity", "identity.free_tier_degradation"),
        ("并发/多轮负载下出现能力或指纹降级", "quality", "quality.load_capability_drop"),
        ("网关触发上游重试/通道切换", "performance", "performance.gateway_upstream_retry"),
        ("错误信息暴露上游配额池/回退故障", "performance", "performance.fallback_pool_error"),
        ("识别到多上游网关/聚合器特征", "model", "model.gateway_aggregator_fingerprint"),
        ("检测到共享配额池动态轮换信号", "performance", "performance.shared_pool_rotation"),
        ("检测到共享配额池/渠道池标识", "performance", "performance.shared_pool_marker"),
    ]
    for title, category, expected_rule_id in dynamic_cases:
        assert get_finding_rule_id(title, category) == expected_rule_id
        assert get_finding_fix(title, category).startswith("Fix: ")


def test_remediation_and_rule_inventory_in_json_html_serve_and_bundle(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(serve, "REPORTS_DIR", tmp_path)

    finding_known = Finding(
        Severity.HIGH,
        "System Prompt 被静默剥离或篡改",
        "响应未包含 [SYS-ACK-91]",
        "security",
        "中转可能静默丢弃 system 消息",
    )
    finding_custom = Finding(
        Severity.MEDIUM,
        "自定义告警",
        "detail",
        "quality",
        fix="检查密钥 sk-abcdefghijklmnop123456 对应的上游策略",
    )
    chat = ChatResult(
        "基础对话", "gpt-4o", True, 120, 200, "gpt-4o", "OK", {}, "id1", 1_700_000_000
    )
    result = ScanResult(
        config=ScanConfig(base_url="https://api.example.com", model="gpt-4o"),
        findings=[finding_known, finding_custom],
        results=[chat],
        models=[],
        started_at="2026-12-06T06:00:00+00:00",
        duration_s=2.0,
        probe_suite="2026.12.1",
    )

    # 1. ScanResult.to_dict() exposes audit_rules + per-finding rule_id & redacted fix
    data = result.to_dict()
    assert data["audit_rules"] == get_rule_inventory()
    assert data["findings"][0]["rule_id"] == "security.system_prompt_stripped"
    assert data["findings"][0]["fix"].startswith("Fix: ")
    assert data["findings"][1]["rule_id"] == "quality.general"
    assert "sk-abcdefghijklmnop123456" not in data["findings"][1]["fix"]
    assert "[REDACTED]" in data["findings"][1]["fix"]

    # 2. HTML report renders Fix: guidance, data-rule-id, and rule count telemetry
    html = reporter.generate_html(result)
    assert 'data-rule-id="security.system_prompt_stripped"' in html
    assert '<span class="fix-label">Fix:</span>' in html
    assert f"审计规则 {AUDIT_RULE_COUNT} 条" in html
    assert "sk-abcdefghijklmnop123456" not in html

    # 3. serve.persist_result() persists audit_rules + rule_id + redacted fix
    saved_json = Path(serve.persist_result(result, "https://api.example.com"))
    persisted = json.loads(saved_json.read_text(encoding="utf-8"))
    assert persisted["audit_rules"] == get_rule_inventory()
    assert persisted["findings"][0]["rule_id"] == "security.system_prompt_stripped"
    assert persisted["findings"][0]["fix"].startswith("Fix: ")
    assert "sk-abcdefghijklmnop123456" not in persisted["findings"][1]["fix"]

    # 4. Audit bundle includes audit_rules and passes cryptographic manifest verification
    bundle_path = audit_bundle.export_audit_bundle(
        result, tmp_path / "bundle.json", "relay-audit --smoke", 1
    )
    bundle_payload = json.loads(Path(bundle_path).read_text(encoding="utf-8"))
    assert bundle_payload["audit_rules"] == get_rule_inventory()
    assert bundle_payload["findings"][0]["fix"].startswith("Fix: ")
    assert audit_bundle.verify_audit_bundle(bundle_path)["ok"] is True
