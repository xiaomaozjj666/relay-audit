"""确定性对抗 fixture 门禁：false acceptance 与诚实端点误报均失败。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .analysis import (
    analyze_chat,
    analyze_gateway_fingerprint,
    analyze_route_drift,
    analyze_silent_fallback,
)
from .models import ChatResult, Finding, ScanConfig, ScanResult, Verdict

FIXTURE_PATH = Path(__file__).with_name("data") / "audit_fixtures.json"


def load_fixture_cases(path: Path | None = None) -> list[dict[str, Any]]:
    """读取并严格校验本地 fixture，拒绝缺字段或未知四态。"""
    fixture_path = path or FIXTURE_PATH
    with fixture_path.open(encoding="utf-8") as handle:
        payload = json.load(handle)
    if not isinstance(payload, dict) or payload.get("schema_version") != 1:
        raise ValueError("不支持的 fixture schema")
    cases = payload.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("fixture cases 必须是非空列表")
    ids: set[str] = set()
    expected_states = {state.value for state in Verdict}
    expected_risks = {"LOW", "MEDIUM", "HIGH"}
    for case in cases:
        if not isinstance(case, dict):
            raise ValueError("fixture case 必须是对象")
        case_id = case.get("id")
        expected = case.get("expected")
        result = case.get("result")
        results_seq = case.get("results")
        headers = case.get("headers")
        if not isinstance(case_id, str) or not case_id or case_id in ids:
            raise ValueError("fixture id 缺失或重复")
        if expected not in expected_states:
            raise ValueError(f"fixture {case_id} 的 expected 非法")
        if results_seq is not None:
            if (
                not isinstance(results_seq, list)
                or not results_seq
                or not all(isinstance(item, dict) for item in results_seq)
            ):
                raise ValueError(f"fixture {case_id} 的 results 必须是非空对象列表")
        elif not isinstance(result, dict):
            raise ValueError(f"fixture {case_id} 的 expected/result 非法")
        if headers is not None and (
            not isinstance(headers, dict)
            or not all(isinstance(k, str) and isinstance(v, str) for k, v in headers.items())
        ):
            raise ValueError(f"fixture {case_id} 的 headers 必须是字符串映射")
        if "expected_risk" in case and case["expected_risk"] not in expected_risks:
            raise ValueError(f"fixture {case_id} 的 expected_risk 非法")
        ids.add(case_id)
    return cases


def _dedup_findings(findings: list[Finding]) -> list[Finding]:
    seen: dict[tuple[str, str, str], Finding] = {}
    for finding in findings:
        key = (finding.title, finding.category, finding.model_name)
        if key not in seen or finding.severity.rank > seen[key].severity.rank:
            seen[key] = finding
    return sorted(seen.values(), key=lambda item: item.severity.rank, reverse=True)


def evaluate_fixture(case: dict[str, Any]) -> dict[str, Any]:
    """通过真实 ChatResult 与完整分析管线复核单个或多轮对抗 fixture。"""
    raw_items = case["results"] if "results" in case else [case["result"]]
    default_kind = case.get("kind", "quality")
    headers = case.get("headers") or {}
    chat_results: list[ChatResult] = []
    findings: list[Finding] = []
    for raw in raw_items:
        item = dict(raw)
        item_kind = item.pop("kind", default_kind)
        values = {
            "latency_ms": 1,
            "status": 200,
            "model_ret": "",
            "content": "",
            "usage": {},
            "raw_id": "",
            "created": 0,
            **item,
        }
        res = ChatResult(**values)
        chat_results.append(res)
        findings.extend(analyze_chat(res, item_kind))

    findings.extend(analyze_route_drift(chat_results))
    findings.extend(analyze_silent_fallback(chat_results, headers))
    findings.extend(analyze_gateway_fingerprint(headers, chat_results))
    deduped = _dedup_findings(findings)

    scan = ScanResult(
        config=ScanConfig(base_url="https://fixture.local", model=chat_results[0].model_req),
        findings=deduped,
        results=chat_results,
        models=[],
        started_at="1970-01-01T00:00:00+00:00",
        duration_s=0.0,
        probe_suite="fixture-v1",
    )
    actual = scan.verdict.value
    expected = case["expected"]
    expected_risk = case.get("expected_risk")
    risk = scan.risk_level
    return {
        "id": case["id"],
        "expected": expected,
        "actual": actual,
        "risk": risk,
        "expected_risk": expected_risk,
        "ok": actual == expected and (expected_risk is None or risk == expected_risk),
        "findings": [finding.title for finding in deduped],
    }


def run_fixture_suite(path: Path | None = None) -> dict[str, Any]:
    """执行全部门禁；任一 false acceptance 或误报使汇总失败。"""
    cases = [evaluate_fixture(case) for case in load_fixture_cases(path)]
    failed = [case for case in cases if not case["ok"]]
    return {
        "verdict": Verdict.FAIL.value if failed else Verdict.PASS.value,
        "exit_code": 3 if failed else 0,
        "total": len(cases),
        "failed": len(failed),
        "cases": cases,
    }
