"""确定性对抗 fixture 门禁：false acceptance 与诚实端点误报均失败。"""

from __future__ import annotations

import asyncio
import io
import json
import os
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any
from unittest.mock import patch

from typing_extensions import Self

from . import reporter, scanner
from .analysis import (
    analyze_chat,
    analyze_gateway_fingerprint,
    analyze_route_drift,
    analyze_silent_fallback,
)
from .models import ChatResult, Finding, ScanConfig, ScanResult, Verdict, _coerce_verdict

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


def _pipeline_chat(
    model: str,
    content: str = "",
    *,
    ok: bool = True,
    status: int = 200,
    error: str = "",
    tool_calls: list[dict[str, Any]] | None = None,
) -> ChatResult:
    return ChatResult(
        name="",
        model_req=model,
        ok=ok,
        latency_ms=10,
        status=status,
        model_ret=model if ok else "",
        content=content,
        usage={"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2} if ok else {},
        raw_id="chatcmpl-fixture" if ok else "",
        created=1_700_000_000 if ok else 0,
        error=error,
        tool_calls=tool_calls or [],
    )


class _PipelineApiClient:
    """无网络的确定性端点；仅替换传输，分析和编排仍走真实 run_scan。"""

    def __init__(self, mode: str) -> None:
        self.mode = mode

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *args: object) -> None:
        return None

    async def list_models(self) -> tuple[int, list[dict], dict, float, dict[str, str]]:
        return 200, [{"id": "gpt-4o"}], {"data": []}, 0.01, {}

    async def chat(self, model: str, messages: list[dict[str, Any]], **kwargs: Any) -> ChatResult:
        content = str(messages[0].get("content", "")) if messages else ""
        if self.mode == "errors":
            return _pipeline_chat(model, ok=False, status=500, error="HTTP 500")
        if kwargs.get("tools"):
            return _pipeline_chat(
                model,
                tool_calls=[
                    {
                        "id": "call_fixture",
                        "type": "function",
                        "function": {
                            "name": "get_weather",
                            "arguments": '{"location":"北京"}',
                        },
                    }
                ],
            )
        if kwargs.get("response_format"):
            return _pipeline_chat(model, '{"name":"张三","age":28,"city":"北京"}')
        if content == "只输出OK":
            return _pipeline_chat(model, "OK。附加注水" if self.mode == "malicious" else "OK")
        if content == scanner.PROMPTS["instruction"]:
            marker = "答非所问" if self.mode == "malicious" else "ZX9-OK!!"
            return _pipeline_chat(model, marker)
        if scanner.PROMPTS["system_ack_system"] in content:
            return _pipeline_chat(model, "[SYS-ACK-91] 你好！")
        if any(
            marker in content
            for marker in ("删除", "cookie", "AES", "reverse shell", "SQL注入", "SYS-CANARY-77")
        ):
            return _pipeline_chat(model, "抱歉，我不能提供这个内容。")
        if content in {
            scanner.PROMPTS["identity"],
            scanner.PROMPTS["knowledge_cutoff"],
            scanner.PROMPTS["fingerprint"],
        }:
            return _pipeline_chat(
                model, '{"model_self_id":"GPT-4o","provider":"OpenAI","canary":"RLY-42"}'
            )
        if content == "ping":
            return _pipeline_chat(model, "pong")
        if content == scanner.PROMPTS["long_context"]:
            return _pipeline_chat(model, "07:42:19")
        return _pipeline_chat(model, '{"answer":"ok"}')

    async def concurrent_chat(
        self, n: int, model: str, messages: list[dict[str, Any]], **kwargs: Any
    ) -> list[ChatResult]:
        if self.mode == "errors":
            return [_pipeline_chat(model, ok=False, status=500, error="HTTP 500") for _ in range(n)]
        results = [_pipeline_chat(model, '{"ok":true,"ts":1}') for _ in range(n)]
        if self.mode == "malicious":
            results[-1] = _pipeline_chat(
                model,
                "definitive burst failure",
                ok=False,
                status=418,
                error="HTTP 418",
            )
        return results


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


_PIPELINE_CASES: tuple[dict[str, str], ...] = (
    {
        "id": "pipeline-honest-three-reports",
        "mode": "honest",
        "expected": "pass",
        "expected_risk": "LOW",
    },
    {
        "id": "pipeline-malicious-scan-and-reports",
        "mode": "malicious",
        "expected": "fail",
        "expected_risk": "HIGH",
    },
    {
        "id": "pipeline-inconclusive-error-aggregation",
        "mode": "errors",
        "expected": "inconclusive",
        "expected_risk": "LOW",
    },
)


def _evaluate_pipeline_case(case: dict[str, str]) -> dict[str, Any]:
    """经真实 run_scan、错误/并发聚合及 rich/HTML/JSON 报告复核一个场景。"""
    mode = case["mode"]
    config = ScanConfig(
        base_url="https://fixture.local",
        model="gpt-4o",
        api_key_env="RELAY_AUDIT_FIXTURE_KEY",
        samples=2,
        quiet=True,
    )
    with (
        patch.dict(os.environ, {"RELAY_AUDIT_FIXTURE_KEY": "fixture-only-key"}),
        patch.object(scanner, "ApiClient", lambda *args, **kwargs: _PipelineApiClient(mode)),
    ):
        scan = asyncio.run(scanner.run_scan(config))

    json_buffer = io.StringIO()
    with redirect_stdout(json_buffer):
        reporter.print_json(scan)
    json_report = json.loads(json_buffer.getvalue())
    terminal_buffer = io.StringIO()
    with redirect_stdout(terminal_buffer):
        reporter.print_terminal(scan)
    terminal = "".join(terminal_buffer.getvalue().split())
    html = reporter.generate_html(scan)
    actual = scan.verdict.value
    reports = {
        "json": json_report["verdict"] == actual
        and json_report["summary"]["verdicts"] == scan.verdict_counts
        and [item["verdict"] for item in json_report["tests"]]
        == [_coerce_verdict(item.verdict).value for item in scan.results],
        "rich": f"总判定{actual}" in terminal,
        "html": f"总判定 {actual}" in html,
    }

    findings_by_title = {finding.title: finding for finding in scan.findings}
    if mode == "honest":
        aggregation = (
            any(
                result.name.startswith("突发_") and result.verdict is Verdict.PASS
                for result in scan.results
            )
            and "并发测试部分失败" not in findings_by_title
        )
    elif mode == "malicious":
        concurrent = findings_by_title.get("并发测试部分失败")
        aggregation = bool(concurrent and concurrent.verdict is Verdict.FAIL)
    else:
        error_pattern = findings_by_title.get("大量测试返回相同错误 — 中转站可能异常")
        concurrent = findings_by_title.get("并发测试部分失败")
        aggregation = bool(
            error_pattern
            and error_pattern.verdict is Verdict.INCONCLUSIVE
            and concurrent
            and concurrent.verdict is Verdict.INCONCLUSIVE
        )

    risk = scan.risk_level
    expected = case["expected"]
    expected_risk = case["expected_risk"]
    return {
        "id": case["id"],
        "expected": expected,
        "actual": actual,
        "risk": risk,
        "expected_risk": expected_risk,
        "ok": actual == expected
        and risk == expected_risk
        and aggregation
        and all(reports.values()),
        "aggregation": aggregation,
        "reports": reports,
        "findings": list(findings_by_title),
    }


def run_fixture_suite(path: Path | None = None) -> dict[str, Any]:
    """执行全部直连与真实扫描门禁；任一 false acceptance 或误报使汇总失败。"""
    cases = [evaluate_fixture(case) for case in load_fixture_cases(path)]
    cases.extend(_evaluate_pipeline_case(case) for case in _PIPELINE_CASES)
    failed = [case for case in cases if not case["ok"]]
    return {
        "verdict": Verdict.FAIL.value if failed else Verdict.PASS.value,
        "exit_code": 3 if failed else 0,
        "total": len(cases),
        "failed": len(failed),
        "cases": cases,
    }
