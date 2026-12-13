"""对抗 fixture 的 false-acceptance 与诚实端点误报门禁。"""

from __future__ import annotations

import json

import pytest

from relay_audit import cli, scanner
from relay_audit.adversarial import evaluate_fixture, load_fixture_cases, run_fixture_suite


@pytest.mark.parametrize("case", load_fixture_cases(), ids=lambda case: case["id"])
def test_fixture_verdict_matrix(case) -> None:
    outcome = evaluate_fixture(case)
    assert outcome["ok"], outcome
    assert outcome["actual"] == case["expected"]
    if "expected_risk" in case:
        assert outcome["risk"] == case["expected_risk"], outcome
    if case["id"].startswith("malicious-"):
        assert outcome["actual"] == "fail", "false acceptance：作恶样本必须失败"
        assert outcome["findings"], "作恶样本必须有可解释检测证据"
    if case["id"].startswith("honest-"):
        assert outcome["actual"] == "pass", "诚实端点不得误判 fail"


def test_fixture_suite_is_deterministic() -> None:
    first = run_fixture_suite()
    second = run_fixture_suite()
    assert first == second
    assert first["verdict"] == "pass"
    assert first["exit_code"] == 0
    assert first["failed"] == 0


def test_pipeline_gate_calls_run_scan_and_checks_aggregation_and_three_reports(
    monkeypatch,
) -> None:
    original_run_scan = scanner.run_scan
    calls = []

    async def spy_run_scan(config):
        calls.append(config)
        return await original_run_scan(config)

    monkeypatch.setattr(scanner, "run_scan", spy_run_scan)
    suite = run_fixture_suite()
    pipeline = {case["id"]: case for case in suite["cases"] if case["id"].startswith("pipeline-")}

    assert len(calls) == 3
    assert len(pipeline) == 3
    assert all(case["aggregation"] for case in pipeline.values())
    assert all(
        case["reports"] == {"json": True, "rich": True, "html": True} for case in pipeline.values()
    )
    malicious = pipeline["pipeline-malicious-scan-and-reports"]
    assert malicious["actual"] == "fail"
    assert "并发测试部分失败" in malicious["findings"]
    errors = pipeline["pipeline-inconclusive-error-aggregation"]
    assert errors["actual"] == "inconclusive"
    assert errors["risk"] == "LOW"


def test_claim_alias_does_not_change_verified_verdict() -> None:
    honest = next(case for case in load_fixture_cases() if case["id"] == "honest-basic")
    aliased = next(case for case in load_fixture_cases() if case["id"] == "honest-claim-name-alias")
    assert evaluate_fixture(honest)["actual"] == evaluate_fixture(aliased)["actual"] == "pass"


def test_evidence_gap_fixtures_do_not_raise_risk() -> None:
    """截断/限流/invalid_audit 只算未完成，不得把风险抬到中/高。"""
    for case in load_fixture_cases():
        if not case["id"].startswith(("evidence-", "audit-")):
            continue
        outcome = evaluate_fixture(case)
        assert outcome["risk"] == "LOW", outcome


@pytest.mark.parametrize(
    "payload",
    [
        [],
        {"schema_version": 2, "cases": []},
        {"schema_version": 1, "cases": []},
        {"schema_version": 1, "cases": ["not-an-object"]},
        {"schema_version": 1, "cases": [{"id": "", "expected": "pass", "result": {}}]},
        {
            "schema_version": 1,
            "cases": [
                {"id": "x", "expected": "unknown", "result": {}},
            ],
        },
        {
            "schema_version": 1,
            "cases": [
                {"id": "x", "expected": "pass", "expected_risk": "CRITICAL", "result": {}},
            ],
        },
        {
            "schema_version": 1,
            "cases": [
                {"id": "x", "expected": "pass", "result": {}},
                {"id": "x", "expected": "pass", "result": {}},
            ],
        },
        {
            "schema_version": 1,
            "cases": [
                {"id": "x", "expected": "pass", "results": []},
            ],
        },
        {
            "schema_version": 1,
            "cases": [
                {"id": "x", "expected": "pass", "results": ["not-a-dict"]},
            ],
        },
        {
            "schema_version": 1,
            "cases": [
                {"id": "x", "expected": "pass", "result": "not-a-dict"},
            ],
        },
        {
            "schema_version": 1,
            "cases": [
                {"id": "x", "expected": "pass", "result": {}, "headers": ["bad"]},
            ],
        },
        {
            "schema_version": 1,
            "cases": [
                {"id": "x", "expected": "pass", "result": {}, "headers": {"x-p": 123}},
            ],
        },
    ],
)
def test_invalid_fixture_schema_rejected(tmp_path, payload) -> None:
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError):
        load_fixture_cases(path)


def test_dynamic_gateway_adversarial_scenarios() -> None:
    by_id = {case["id"]: evaluate_fixture(case) for case in load_fixture_cases()}

    honest = by_id["honest-multiturn-stable"]
    assert honest["actual"] == "pass"
    assert honest["risk"] == "LOW"

    drift = by_id["malicious-route-drift"]
    assert drift["actual"] == "fail"
    assert drift["risk"] == "HIGH"
    assert "会话中途返回模型漂移" in drift["findings"]
    assert "会话中途 system_fingerprint 漂移" in drift["findings"]
    assert "会话中途响应 ID 前缀家族切换" in drift["findings"]
    assert "会话中途上游路由头漂移" in drift["findings"]

    fallback = by_id["malicious-silent-fallback"]
    assert fallback["actual"] == "fail"
    assert fallback["risk"] == "HIGH"
    assert "检测到网关静默回退（Fallback）标记" in fallback["findings"]
    assert "疑似静默降级至免费/受限配额池" in fallback["findings"]
    assert "并发/多轮负载下出现能力或指纹降级" in fallback["findings"]
    assert "检测到共享配额池动态轮换信号" in fallback["findings"]

    stealth = by_id["malicious-stealth-fingerprint-drift"]
    assert stealth["actual"] == "fail"
    assert stealth["risk"] == "HIGH"
    assert "会话中途响应 ID 前缀家族切换" in stealth["findings"]
    assert "并发/多轮负载下出现能力或指纹降级" in stealth["findings"]


def test_cli_adversarial_text_and_json(capsys) -> None:
    assert cli.main(["--adversarial"]) == 0
    text = capsys.readouterr().out
    assert "malicious-model-substitution" in text
    assert "malicious-fake-stream" in text
    assert "malicious-json-strip" in text
    assert "malicious-tool-strip" in text
    assert "malicious-system-strip" in text
    assert "honest-multiturn-stable" in text
    assert "malicious-route-drift" in text
    assert "malicious-silent-fallback" in text
    assert "malicious-stealth-fingerprint-drift" in text
    assert "pipeline-malicious-scan-and-reports" in text
    assert "pipeline-inconclusive-error-aggregation" in text
    assert "26/26 通过" in text

    assert cli.main(["--adversarial", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "pass"
    assert payload["total"] == 26


def test_cli_adversarial_invalid_fixture(monkeypatch, capsys) -> None:
    def broken():
        raise ValueError("bad fixture")

    monkeypatch.setattr("relay_audit.adversarial.run_fixture_suite", broken)
    assert cli.main(["--adversarial"]) == 14
    assert "fixture 无效" in capsys.readouterr().err


def test_cli_adversarial_false_acceptance_exit_three(monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        "relay_audit.adversarial.run_fixture_suite",
        lambda: {
            "verdict": "fail",
            "exit_code": 3,
            "total": 1,
            "failed": 1,
            "cases": [{"id": "malicious-test", "expected": "fail", "actual": "pass", "ok": False}],
        },
    )
    assert cli.main(["--adversarial"]) == 3
    assert "0/1 通过" in capsys.readouterr().out
