"""可复核审计证据包：递归脱敏、SHA-256 哈希链与四态语义自检。"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from .analysis import (
    analyze_chat,
    analyze_gateway_fingerprint,
    analyze_route_drift,
    analyze_silent_fallback,
)
from .models import ChatResult, Finding, ScanConfig, ScanResult, Severity, Verdict, _coerce_verdict
from .patterns import redact, redact_url
from .remediation import get_rule_inventory

_SCHEMA_VERSION = 2
_GENESIS = "0" * 64
_REQUIRED_DECISION_FIELDS = frozenset(
    {
        "name",
        "model_req",
        "ok",
        "status",
        "latency_ms",
        "ttft_ms",
        "streaming",
        "turn_count",
        "verdict",
        "outcome",
        "passed",
        "claim",
        "verified",
        "tokens_per_second",
        "error",
        "finish_reason",
        "request_chars",
        "stream_metrics",
        "response_headers",
        "content_preview",
        "content_truncated",
        "analysis_kind",
    }
)


def _canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )


def _sha256(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _redact_value(value: Any) -> Any:
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, list):
        return [_redact_value(item) for item in value]
    if isinstance(value, dict):
        return {redact(str(key)): _redact_value(item) for key, item in value.items()}
    return value


def sanitize_command(argv: list[str]) -> str:
    """记录可复现命令，同时遮蔽 key 与 URL 中的敏感部分。"""
    sanitized: list[str] = []
    hide_next = False
    url_next = False
    for token in argv:
        if hide_next:
            sanitized.append("[REDACTED]")
            hide_next = False
            continue
        if url_next:
            sanitized.append(redact_url(token))
            url_next = False
            continue
        if token == "--key":
            sanitized.extend([token, "[REDACTED]"])
            hide_next = False
            # 标记下一个原始 token；当前已先写占位，下一轮跳过它。
            sanitized.pop()
            hide_next = True
            continue
        if token.startswith("--key="):
            sanitized.append("--key=[REDACTED]")
            continue
        if token == "--base-url":
            sanitized.append(token)
            url_next = True
            continue
        sanitized.append(
            redact_url(token) if token.startswith(("http://", "https://")) else redact(token)
        )
    return " ".join(sanitized)


def _config_evidence(result: ScanResult) -> dict[str, Any]:
    config = result.config
    evidence = {
        "base_url": redact_url(config.base_url),
        "model": redact(config.model),
        "api_key_env": redact(config.api_key_env),
        "timeout": config.timeout,
        "samples": config.samples,
        "compare": [redact(item) for item in config.compare],
        "quick": config.quick,
        "smoke": config.smoke,
        "stream": config.stream,
        "skip_safety": config.skip_safety,
        "model_headers": {
            redact(str(key)): redact(str(value))[:200]
            for key, value in (config.model_headers or {}).items()
        },
        "probe_suite": result.probe_suite,
    }
    evidence["fingerprint_sha256"] = _sha256(evidence)
    return evidence


def _result_evidence(result: ChatResult, index: int, previous_hash: str) -> dict[str, Any]:
    legacy_request = {"name": result.name, "model": result.model_req}
    redacted_content = redact(result.content)
    analysis_kind = (
        "safety"
        if result.safety_test
        else "identity"
        if result.name in {"身份识别", "知识探针", "模型指纹"} or result.name.startswith("对比:")
        else "quality"
    )
    entry = {
        "index": index,
        "name": redact(result.name),
        "model_req": redact(result.model_req),
        "ok": result.ok,
        "status": result.status,
        "latency_ms": result.latency_ms,
        "ttft_ms": result.ttft_ms or None,
        "streaming": result.streaming,
        "turn_count": result.turn_count,
        "verdict": _coerce_verdict(result.verdict).value,
        "outcome": result.outcome,
        "passed": result.passed,
        "claim": _redact_value(result.claim),
        "verified": result.verified,
        "tokens_per_second": round(result.tokens_per_second, 1),
        "error": redact(result.error)[:200] or None,
        "finish_reason": redact(result.finish_reason),
        "request_chars": result.request_chars,
        "stream_metrics": _redact_value(result.stream_metrics) if result.stream_metrics else None,
        "response_headers": {
            redact(str(key)): redact(str(value))[:200]
            for key, value in result.response_headers.items()
        },
        "content_preview": redacted_content[:500],
        "content_truncated": len(redacted_content) > 500,
        "analysis_kind": analysis_kind,
        "request_sha256": result.request_sha256 or _sha256(legacy_request),
        "response_sha256": result.response_sha256
        or hashlib.sha256(redacted_content.encode("utf-8")).hexdigest(),
        "hash_scope": "client_raw" if result.request_sha256 else "legacy_derived",
        "previous_hash": previous_hash,
    }
    entry["chain_hash"] = _sha256(entry)
    return entry


def create_audit_bundle(result: ScanResult, command: str, exit_code: int) -> dict[str, Any]:
    """生成单 JSON 证据包；manifest 覆盖除自身外的所有字段。"""
    evidence: list[dict[str, Any]] = []
    previous = _GENESIS
    for index, item in enumerate(result.results):
        entry = _result_evidence(item, index, previous)
        evidence.append(entry)
        previous = entry["chain_hash"]
    bundle: dict[str, Any] = {
        "schema_version": _SCHEMA_VERSION,
        "auditor": {"name": "relay-audit", "version": result.version},
        "audit_rules": get_rule_inventory(),
        "timestamps": {
            "started_at": result.started_at,
            "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        },
        "execution": {"command": sanitize_command(command.split()), "exit_code": exit_code},
        "config": _config_evidence(result),
        "verdict": {
            "overall": result.verdict.value,
            "counts": result.verdict_counts,
            "exit_code": exit_code,
        },
        "findings": _redact_value(result.to_dict()["findings"]),
        "evidence": evidence,
        "reference_sources": result.to_dict()["reference_sources"],
        "integrity": {
            "algorithm": "sha256-chain-v1",
            "genesis": _GENESIS,
            "manifest_sha256": "",
        },
    }
    bundle["integrity"]["manifest_sha256"] = _manifest_hash(bundle)
    return bundle


def _manifest_hash(bundle: dict[str, Any]) -> str:
    unsigned = {key: value for key, value in bundle.items() if key != "integrity"}
    integrity = bundle.get("integrity", {})
    unsigned["integrity"] = {
        "algorithm": integrity.get("algorithm"),
        "genesis": integrity.get("genesis"),
        "manifest_sha256": "",
    }
    return _sha256(unsigned)


def export_audit_bundle(result: ScanResult, path: str | Path, command: str, exit_code: int) -> str:
    """原子写出证据包，避免中断留下貌似完整的半文件。"""
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    bundle = create_audit_bundle(result, command, exit_code)
    temporary = destination.with_name(destination.name + ".tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(bundle, handle, ensure_ascii=False, indent=2, sort_keys=True)
        handle.write("\n")
    os.replace(temporary, destination)
    return str(destination)


def _result_from_evidence(entry: dict[str, Any], verdict: Verdict | str) -> ChatResult:
    """从脱敏后的判定输入重建结果；缺字段或毒类型均使语义复核失败。"""
    missing = sorted(_REQUIRED_DECISION_FIELDS.difference(entry))
    if missing:
        raise ValueError(f"缺少判定输入: {', '.join(missing)}")
    claim = entry["claim"]
    if not isinstance(claim, dict):
        raise ValueError("claim 必须是对象")
    usage = claim.get("usage") or {}
    stream_metrics = entry["stream_metrics"] or {}
    if (
        not isinstance(entry["ok"], bool)
        or not isinstance(entry["content_truncated"], bool)
        or entry["analysis_kind"] not in {"quality", "identity", "safety"}
        or not isinstance(usage, dict)
        or not isinstance(stream_metrics, dict)
        or not isinstance(entry["response_headers"], dict)
    ):
        raise ValueError("判定输入类型非法")
    return ChatResult(
        name=entry["name"],
        model_req=entry["model_req"],
        ok=entry["ok"],
        latency_ms=entry["latency_ms"],
        status=entry["status"],
        model_ret=claim.get("model") or "",
        content=entry["content_preview"],
        usage=usage,
        raw_id=claim.get("id") or "",
        created=claim.get("created") or 0,
        error=entry["error"] or "",
        streaming=entry["streaming"],
        turn_count=entry["turn_count"],
        ttft_ms=entry["ttft_ms"] or 0,
        verdict=verdict,
        request_sha256=entry.get("request_sha256", ""),
        response_sha256=entry.get("response_sha256", ""),
        finish_reason=entry["finish_reason"],
        request_chars=entry["request_chars"],
        stream_metrics=stream_metrics,
        system_fingerprint=claim.get("system_fingerprint") or "",
        response_headers=entry["response_headers"],
    )


def _verify_result_semantics(entry: dict[str, Any]) -> ChatResult:
    """重算单项四态与派生字段，而不是只确认攻击者可重算的哈希。"""
    final = _result_from_evidence(entry, entry["verdict"])
    if (
        final.verified != entry["verified"]
        or final.outcome != entry["outcome"]
        or final.passed != entry["passed"]
        or round(final.tokens_per_second, 1) != entry["tokens_per_second"]
    ):
        raise ValueError("派生字段 verified/outcome/passed/tokens_per_second 与判定输入不一致")

    inferred = _result_from_evidence(entry, "")
    if inferred.ok and (inferred.finish_reason == "length" or not inferred.content.strip()):
        inferred.verdict = Verdict.INCONCLUSIVE
    if not entry["content_truncated"]:
        analyze_chat(inferred, entry["analysis_kind"])
    # 截断预览无法重放依赖完整正文的内容分析；但传输层 fail/inconclusive/
    # invalid_audit 不得被改成 pass，确定失败也只能由完整预览重放确认。
    if final.verdict is not inferred.verdict and not (
        entry["content_truncated"]
        and inferred.verdict is Verdict.PASS
        and final.verdict is Verdict.FAIL
    ):
        raise ValueError(
            f"verdict={entry['verdict']!r}，按判定输入应为 {_coerce_verdict(inferred.verdict).value!r}"
        )
    return final


def _verify_summary_semantics(
    bundle: dict[str, Any], results: list[ChatResult], errors: list[str]
) -> None:
    """由单项结果与 findings 重算总判定、四态计数和两端退出码。"""
    raw_findings = bundle.get("findings")
    verdict_payload = bundle.get("verdict")
    execution = bundle.get("execution")
    if (
        not isinstance(raw_findings, list)
        or not isinstance(verdict_payload, dict)
        or not isinstance(execution, dict)
    ):
        errors.append("语义复核缺少 findings/verdict/execution")
        return
    try:
        findings = [
            Finding(
                severity=Severity(item["severity"]),
                title=item["title"],
                detail=item["detail"],
                category=item["category"],
                reason=item["reason"],
                model_name=item["model_name"],
                verdict=item["verdict"],
                fix=item["fix"],
            )
            for item in raw_findings
        ]
    except (KeyError, TypeError, ValueError) as exc:
        errors.append(f"findings 语义结构非法: {exc}")
        return
    model_headers = bundle["config"].get("model_headers")
    if not isinstance(model_headers, dict):
        errors.append("model_headers 语义结构非法")
        return
    route_findings = [
        *analyze_route_drift(results),
        *analyze_silent_fallback(results, model_headers),
        *analyze_gateway_fingerprint(model_headers, results),
    ]
    recorded_failures = {
        (finding.title, finding.category) for finding in findings if finding.verdict is Verdict.FAIL
    }
    missing_failures = sorted(
        {
            f"{finding.title} ({finding.category})"
            for finding in route_findings
            if finding.verdict is Verdict.FAIL
            and (finding.title, finding.category) not in recorded_failures
        }
    )
    if missing_failures:
        errors.append("路由/网关语义缺少确定失败发现: " + ", ".join(missing_failures))
    scan = ScanResult(
        config=ScanConfig(base_url="https://verify.invalid"),
        findings=findings,
        results=results,
        models=[],
        started_at="",
        duration_s=0.0,
    )
    if (
        verdict_payload.get("overall") != scan.verdict.value
        or verdict_payload.get("counts") != scan.verdict_counts
        or verdict_payload.get("exit_code") != scan.exit_code
        or execution.get("exit_code") != scan.exit_code
    ):
        errors.append("verdict/counts/exit_code 与证据语义不匹配")


def verify_audit_bundle(path: str | Path) -> dict[str, Any]:
    """重算哈希与四态语义；缺判定输入、派生字段或汇总矛盾均失败。"""
    with Path(path).open(encoding="utf-8") as handle:
        bundle = json.load(handle)
    errors: list[str] = []
    if not isinstance(bundle, dict) or bundle.get("schema_version") != _SCHEMA_VERSION:
        return {"ok": False, "errors": ["不支持的证据包 schema"]}
    integrity = bundle.get("integrity")
    evidence = bundle.get("evidence")
    config = bundle.get("config")
    if (
        not isinstance(integrity, dict)
        or not isinstance(evidence, list)
        or not isinstance(config, dict)
    ):
        return {"ok": False, "errors": ["证据包缺少 integrity/evidence/config"]}
    expected_config = _sha256(
        {key: value for key, value in config.items() if key != "fingerprint_sha256"}
    )
    if config.get("fingerprint_sha256") != expected_config:
        errors.append("配置指纹不匹配")
    previous = _GENESIS
    semantic_results: list[ChatResult] = []
    for index, entry in enumerate(evidence):
        if not isinstance(entry, dict) or entry.get("index") != index:
            errors.append(f"证据索引 {index} 非法")
            continue
        if entry.get("previous_hash") != previous:
            errors.append(f"证据索引 {index} 的前向链接不匹配")
        actual = _sha256({key: value for key, value in entry.items() if key != "chain_hash"})
        if entry.get("chain_hash") != actual:
            errors.append(f"证据索引 {index} 的链哈希不匹配")
        try:
            semantic_results.append(_verify_result_semantics(entry))
        except Exception as exc:
            errors.append(f"证据索引 {index} 语义复核失败: {exc}")
        previous = entry.get("chain_hash", "")
    if integrity.get("algorithm") != "sha256-chain-v1" or integrity.get("genesis") != _GENESIS:
        errors.append("完整性算法或创世值不匹配")
    if integrity.get("manifest_sha256") != _manifest_hash(bundle):
        errors.append("整体清单哈希不匹配")
    if len(semantic_results) == len(evidence):
        _verify_summary_semantics(bundle, semantic_results, errors)
    return {"ok": not errors, "errors": errors, "evidence_count": len(evidence)}
