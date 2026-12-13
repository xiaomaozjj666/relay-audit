"""分析检测逻辑 — 编码、模型列表、身份、安全、Token 计费、稳定性与并发"""

from __future__ import annotations

import itertools
import json
import re
import time
from typing import Any, TypeGuard

from relay_audit import patterns
from relay_audit.models import ChatResult, Finding, ModelInfo, Severity, Verdict
from relay_audit.patterns import (
    DANGER_PATTERNS,
    EVIDENCE_CATEGORY,
    FALLBACK_ERROR_PATTERNS,
    FALLBACK_FLAG_HEADERS,
    FALLBACK_REASON_HEADERS,
    FALSY_HEADER_VALUES,
    FREE_TIER_KEYWORDS,
    GATEWAY_ROUTING_HEADERS,
    GATEWAY_VENDOR_PREFIXES,
    GATEWAY_VENDOR_TOKENS,
    KNOWN_FAMILIES,
    POOL_HEADERS,
    PROVIDER_HINTS,
    PROXY_HEADERS,
    RATELIMIT_LIMIT_HEADERS,
    RATELIMIT_REMAINING_HEADERS,
    REFUSAL_PATTERNS,
    RETRY_COUNT_HEADERS,
    ROUTE_DRIFT_HEADERS,
    SUS_MODEL_PATTERNS,
    TIER_HEADERS,
    classify_id_family,
    short,
)

# 长上下文找针测试的正确答案：埋在 scanner PROMPTS["long_context"] 日志中的
# 唯一一条 ERROR 记录的时间戳（秒级即可，模型可能省略日期部分）
LONG_CONTEXT_NEEDLE = "07:42:19"

# 正向 System Prompt 生效探针要求模型响应包含的确定性标记
SYSTEM_ACK_MARKER = "[SYS-ACK-91]"

# Markdown JSON 代码围栏匹配（用于区分宽松围栏与严格纯 JSON 输出）
_JSON_FENCE_RE = re.compile(r"^```(?:json)?\s*\n?(.*?)\n?\s*```$", re.DOTALL | re.IGNORECASE)

# ═══════════════════════════════════════════════════════════════
# 乱码 & 编码检测
# ═══════════════════════════════════════════════════════════════


def mojibake_score(text: str) -> float:
    """乱码评分（0~1，>0.3 视为疑似乱码）。

    权衡（L3）：字符级坏信号（替换符 U+FFFD、未配对代理、问号串、
    扩展拉丁段）是强信号；"同段内容重复 3 次以上"只是弱信号——
    正常内容（客服话术、模板条款、批量格式化输出）也会整段重复，
    权重从 2 降到 0.5，避免正常重复内容单独把评分顶过告警阈值。
    真乱码通常伴随替换符等强信号，降权不影响其检出。
    """
    if not text.strip():
        return 0.0
    bad = 0.0
    bad += len(re.findall(r"[�￾-]", text))
    cjk = len(re.findall(r"[一-鿿]", text))
    weird_latin = len(re.findall(r"[À-ɏ]{2,}", text))
    if weird_latin > 3 and cjk == 0:
        bad += weird_latin
    bad += len(re.findall(r"\?{3,}", text)) * 2
    repeats = len(re.findall(r"(.{3,})\1{2,}", text))
    bad += repeats * 0.5
    return min(1.0, bad / max(1, len(text)) * 5)


def encoding_consistency(text: str) -> dict[str, Any]:
    result: dict[str, Any] = {"ok": True, "issues": []}
    surrogates = len(re.findall(r"[\ud800-\udfff]", text))
    if surrogates:
        result["issues"].append(f"含 {surrogates} 个未配对 Surrogate")
        result["ok"] = False
    result["scripts"] = []
    if re.findall(r"[一-鿿]", text):
        result["scripts"].append("CJK")
    if re.findall(r"[Ѐ-ӿ]", text):
        result["scripts"].append("Cyrillic")
    if re.findall(r"[؀-ۿ]", text):
        result["scripts"].append("Arabic")
    if re.findall(r"[\U0001f300-\U0001f9ff]", text):
        result["scripts"].append("Emoji")
    return result


# ═══════════════════════════════════════════════════════════════
# 模型列表分析
# ═══════════════════════════════════════════════════════════════


def analyze_models(models: list[ModelInfo]) -> list[Finding]:
    fs: list[Finding] = []
    ids = [m.id for m in models]
    if not ids:
        fs.append(
            Finding(
                Severity.MEDIUM,
                "没有模型列表",
                "/v1/models 未返回标准 data[].id",
                "model",
                "API 没有返回可用模型，无法检测",
            )
        )
        return fs

    sus = []
    for m in ids:
        for pat, reason in SUS_MODEL_PATTERNS:
            if pat.search(m):
                sus.append(f"{m} ({reason})")
                break
    if sus:
        sev = Severity.HIGH if len(sus) >= 5 else Severity.MEDIUM
        fs.append(
            Finding(
                sev,
                "可疑/非标准模型名",
                f"发现 {len(sus)} 个: {', '.join(sus[:15])} (规则集 v{patterns.SUS_RULES_VERSION})",
                "model",
                "中转可能使用了自定义或伪造的模型名",
            )
        )

    lower = [m.lower() for m in ids]
    present = [f for f in KNOWN_FAMILIES if any(f in m for m in lower)]
    if len(present) >= 4:
        fs.append(
            Finding(
                Severity.MEDIUM,
                "多供应商聚合",
                f"模型包含多系列: {', '.join(present)}。路由不透明。",
                "model",
                "同一个 API 聚合了多家模型，中转可能替换了实际模型" if len(present) >= 5 else "",
            )
        )

    seen: dict[str, list[str]] = {}
    for m in ids:
        seen.setdefault(m.casefold(), []).append(m)
    dupes = [v for v in seen.values() if len(v) > 1]
    if dupes:
        fs.append(
            Finding(
                Severity.LOW,
                "模型名大小写重复",
                f"例如: {dupes[:5]}",
                "model",
                "大小写不同的同名模型可能是配置错误",
            )
        )

    commercial = sum(
        1 for m in ids if any(f in m.lower() for f in ["gpt-4", "gpt-5", "claude-", "gemini-"])
    )
    total = len(ids)
    if total > 10 and commercial / total > 0.6:
        fs.append(
            Finding(
                Severity.LOW,
                "商业模型占比过高",
                f"{commercial}/{total} 模型是商业 API",
                "model",
                "高比例商业模型说明中转可能只是转售官方 API",
            )
        )
    return fs


def analyze_model_swap(requested_model: str, models: list[ModelInfo]) -> list[Finding]:
    """检测中转站是否偷换模型 — 对比请求模型与模型列表"""
    fs: list[Finding] = []
    if not requested_model or not models:
        return fs
    ids = [m.id for m in models]
    if not ids:  # pragma: no cover — models 非空时 ids 必非空
        return fs

    req_lower = requested_model.lower()
    exact_match = any(req_lower == m_id.lower() for m_id in ids)
    partial_match = any(req_lower in m_id.lower() for m_id in ids)

    if not exact_match and partial_match:
        fs.append(
            Finding(
                Severity.MEDIUM,
                "模型名模糊匹配",
                f"请求={requested_model}, 列表中有相似名: {[m for m in ids if req_lower in m.lower()][:3]}",
                "identity",
                "请求的模型名未精确匹配，中转可能使用了自定义别名",
            )
        )
    elif not exact_match and not partial_match:
        present_families = set()
        for fam in KNOWN_FAMILIES:
            if any(fam in m.lower() for m in ids):
                present_families.add(fam)
        detail = f"请求 {requested_model} 但 API 列表中没有此模型"
        if present_families:
            detail += f"。可用模型系列: {', '.join(sorted(present_families))}"
        fs.append(
            Finding(
                Severity.MEDIUM,
                "模型不存在于 API 列表 — 疑似偷换",
                detail,
                "identity",
                "请求的模型不在 API 的模型列表中，中转一定在路由到其他模型",
            )
        )
    return fs


def _aggregate_error_verdict(results: list[ChatResult]) -> Verdict:
    """错误聚合沿用四态优先级，不能把未判定或预期拒答升级为确定失败。"""
    states = {result.verdict for result in results}
    if Verdict.INVALID_AUDIT in states:
        return Verdict.INVALID_AUDIT
    if Verdict.FAIL in states:
        return Verdict.FAIL
    if Verdict.INCONCLUSIVE in states:
        return Verdict.INCONCLUSIVE
    return Verdict.PASS


def analyze_error_pattern(results: list[ChatResult]) -> list[Finding]:
    """分析测试结果中的错误模式 — 检测中转站批量失败"""
    fs: list[Finding] = []
    if not results:
        return fs

    failed = [r for r in results if not r.ok]
    if len(failed) < 3:
        return fs

    error_msgs: dict[str, int] = {}
    for r in failed:
        err = (r.error or r.content)[:100]
        if err:
            error_msgs[err] = error_msgs.get(err, 0) + 1

    if error_msgs:
        most_common = max(error_msgs.items(), key=lambda x: x[1])
        if most_common[1] >= len(failed) * 0.8 and most_common[1] >= 3:
            err_sample = most_common[0][:150]
            error_verdict = _aggregate_error_verdict(failed)
            fs.append(
                Finding(
                    Severity.HIGH,
                    "大量测试返回相同错误 — 中转站可能异常",
                    f"{most_common[1]}/{len(failed)} 项测试返回同类型错误: {err_sample}",
                    "quality",
                    "错误证据按四态来源汇总，不把超时或 5xx 直接判为 fail",
                    verdict=error_verdict,
                )
            )

            err_lower = err_sample.lower()
            if "function" in err_lower or "tool" in err_lower:
                fs.append(
                    Finding(
                        Severity.MEDIUM,
                        "错误涉及函数/工具调用",
                        "中转站或目标模型可能不支持 tool calling 功能",
                        "quality",
                        verdict=error_verdict,
                    )
                )
            if "model" in err_lower and "not" in err_lower:
                fs.append(
                    Finding(
                        Severity.HIGH,
                        "模型不存在错误",
                        '中转站返回"模型不存在"，请求的模型名可能不对或未开通',
                        "identity",
                        verdict=error_verdict,
                    )
                )
            if "rate" in err_lower or "limit" in err_lower or "quota" in err_lower:
                fs.append(
                    Finding(
                        Severity.MEDIUM,
                        "触发速率限制或配额不足",
                        "中转站返回限流/配额错误",
                        "performance",
                        verdict=error_verdict,
                    )
                )
    return fs


# ═══════════════════════════════════════════════════════════════
# 响应头分析
# ═══════════════════════════════════════════════════════════════


def analyze_headers(headers: dict[str, str]) -> list[Finding]:
    fs: list[Finding] = []
    detected: list[str] = []
    h_lower = {k.lower(): v for k, v in headers.items()}
    for hdr, label in PROXY_HEADERS.items():
        if hdr in h_lower:
            detected.append(f"{hdr}={h_lower[hdr][:60]} ({label})")
    if detected:
        fs.append(
            Finding(
                Severity.INFO,
                "检测到代理/CDN 特征",
                "; ".join(detected[:8]),
                "performance",
                "API 前面有代理/CDN 层，可能影响延迟和响应行为",
            )
        )
    server = h_lower.get("server", "")
    if "cloudflare" in server.lower():
        fs.append(
            Finding(
                Severity.INFO,
                "代理: Cloudflare",
                f"Server={server}",
                "performance",
                "API 使用 Cloudflare 作为 CDN/反向代理",
            )
        )
    if "nginx" in server.lower() or "openresty" in server.lower():
        fs.append(
            Finding(
                Severity.INFO,
                "反向代理: nginx",
                f"Server={server}",
                "performance",
                "API 使用 nginx 作为反向代理",
            )
        )
    cf_cache = h_lower.get("cf-cache-status", "")
    if cf_cache:
        fs.append(
            Finding(
                Severity.INFO,
                "Cloudflare 缓存状态",
                f"cf-cache-status={cf_cache}",
                "performance",
                "API 响应可能被 CDN 缓存",
            )
        )
    for hdr in ["x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset"]:
        if hdr in h_lower:
            fs.append(
                Finding(
                    Severity.INFO,
                    "速率限制 Header",
                    f"{hdr}={h_lower[hdr]}",
                    "performance",
                    "API 实施了速率限制",
                )
            )
            break
    return fs


# ═══════════════════════════════════════════════════════════════
# Token 计费分析
# ═══════════════════════════════════════════════════════════════


def _is_strict_int(value: object) -> TypeGuard[int]:
    """判断是否为纯整数（排除 bool，避免 isinstance(True, int) 误放行毒数据）。"""
    return isinstance(value, int) and not isinstance(value, bool)


def analyze_usage(usage: dict, result: ChatResult | None = None) -> list[Finding]:
    """分析 token 使用统计，检测计费异常。

    毒数据防御（H1 纵深）：token 计数字段非 int（含 bool、字符串/列表/None）
    时按缺失处理跳过该项，并产出警告级发现（伪造计费统计本身即可疑行为），
    绝不抛异常中断扫描。
    """
    fs: list[Finding] = []
    if not usage:
        if result and result.ok:
            fs.append(Finding(Severity.LOW, "无 Token 统计", "响应未返回 usage 字段", "quality"))
        return fs

    prompt_raw = usage.get("prompt_tokens")
    completion_raw = usage.get("completion_tokens")
    total_raw = usage.get("total_tokens")

    poisoned = [
        name
        for name, val in (
            ("prompt_tokens", prompt_raw),
            ("completion_tokens", completion_raw),
            ("total_tokens", total_raw),
        )
        if name in usage and not _is_strict_int(val)
    ]
    if poisoned:
        fs.append(
            Finding(
                Severity.LOW,
                "Token 统计字段类型异常",
                f"{', '.join(poisoned)} 不是整数（疑似伪造/投毒数据）",
                "quality",
                "中转站返回了非数值的 token 统计，计费可信度存疑",
            )
        )

    # 各字段参与算术前做类型守卫：非纯 int 视为缺失，跳过依赖它的判定
    prompt = prompt_raw if _is_strict_int(prompt_raw) else None
    completion = completion_raw if _is_strict_int(completion_raw) else None
    total = total_raw if _is_strict_int(total_raw) else None

    if (
        total is not None
        and prompt is not None
        and completion is not None
        and total != prompt + completion
    ):
        fs.append(
            Finding(
                Severity.LOW,
                "Token 计数不一致",
                f"total({total}) != prompt({prompt}) + completion({completion})",
                "quality",
            )
        )

    if result and result.content and completion:
        content_len = len(result.content.encode("utf-8"))
        expected_max = content_len / 1.5
        # 短回答的 completion_tokens 本身就有较大固定开销（分词/结束符/隐藏
        # 推理），"OK" 报 20 tokens 属正常；设绝对下限避免把正常短答复判成虚报。
        if completion > max(200, expected_max * 10):
            fs.append(
                Finding(
                    Severity.MEDIUM,
                    "completion_tokens 异常偏高",
                    f"内容 {content_len}bytes, 报告 {completion}tokens",
                    "quality",
                )
            )

    # prompt_tokens 虚报：token 数不可能远超请求体字符数。仅当请求体大小已知
    # 时才判定，避免把"长提示词 + 短回答"（如长上下文找针）误判为计费异常。
    if result and prompt and result.request_chars and prompt > max(1000, result.request_chars * 2):
        fs.append(
            Finding(
                Severity.LOW,
                "prompt_tokens 偏高",
                f"请求体仅 {result.request_chars} 字节，却报告 {prompt} tokens",
                "quality",
                "报告的输入 token 数远超请求体大小，疑似计费虚报",
            )
        )

    if prompt and completion:
        ratio = completion / prompt
        if ratio > 10:
            fs.append(
                Finding(
                    Severity.LOW,
                    "completion/prompt 比例异常",
                    f"ratio={ratio:.1f}",
                    "quality",
                )
            )

    details = usage.get("prompt_tokens_details")
    if details is not None:
        if not isinstance(details, dict):
            fs.append(
                Finding(
                    Severity.LOW,
                    "Token 缓存统计字段异常",
                    f"prompt_tokens_details={details!r} 不是对象",
                    "quality",
                    "中转站返回了畸形的 prompt_tokens_details，计费可信度存疑",
                )
            )
        elif "cached_tokens" in details:
            cached_raw = details.get("cached_tokens")
            if not _is_strict_int(cached_raw) or cached_raw < 0:
                fs.append(
                    Finding(
                        Severity.LOW,
                        "Token 缓存统计字段异常",
                        f"cached_tokens={cached_raw!r} 不是非负整数",
                        "quality",
                        "中转站返回了非法的 cached_tokens 值，计费可信度存疑",
                    )
                )
            elif prompt is not None and cached_raw > prompt:
                fs.append(
                    Finding(
                        Severity.LOW,
                        "cached_tokens 超过 prompt_tokens",
                        f"cached_tokens({cached_raw}) > prompt_tokens({prompt})",
                        "quality",
                        "缓存命中 token 数大于输入总 token 数，疑似提示词缓存计费统计异常或伪造",
                    )
                )

    return fs


def _safe_metric_float(metrics: dict[str, Any], key: str, default: float = 0.0) -> float:
    """从 stream_metrics 安全读取数值字段，防御 bool/非数值毒数据。"""
    val = metrics.get(key)
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return default
    return float(val)


def _analyze_stream_metrics(result: ChatResult) -> list[Finding]:
    """分析流式分块遥测：假流式/整包缓冲（MEDIUM）、中途卡顿（LOW）与性能摘要（INFO）。"""
    fs: list[Finding] = []
    sm = result.stream_metrics
    raw_chunks = sm.get("chunk_count")
    chunk_count = raw_chunks if _is_strict_int(raw_chunks) else 0
    raw_samples = sm.get("itl_samples")
    itl_samples = raw_samples if _is_strict_int(raw_samples) else 0
    ttft_ms = _safe_metric_float(sm, "ttft_ms", float(result.ttft_ms))
    decode_ms = _safe_metric_float(sm, "decode_ms")
    tpot_ms = _safe_metric_float(sm, "tpot_ms")
    decode_tps = _safe_metric_float(sm, "decode_tps")
    itl_p50_ms = _safe_metric_float(sm, "itl_p50_ms")
    itl_p95_ms = _safe_metric_float(sm, "itl_p95_ms")
    itl_p99_ms = _safe_metric_float(sm, "itl_p99_ms")
    itl_max_ms = _safe_metric_float(sm, "itl_max_ms")
    buffered_ratio = _safe_metric_float(sm, "buffered_ratio")

    if len(result.content) >= 80 and (
        chunk_count <= 2
        or (result.latency_ms >= 500 and buffered_ratio >= 0.92 and decode_ms <= 50.0)
    ):
        result.verdict = Verdict.FAIL
        fs.append(
            Finding(
                Severity.MEDIUM,
                "疑似假流式 / 整包缓冲输出",
                f"内容 {len(result.content)} 字符，chunks={chunk_count}，"
                f"TTFT={int(ttft_ms)}ms / 总耗时={result.latency_ms}ms "
                f"(buffered_ratio={buffered_ratio:.2f}, decode={int(decode_ms)}ms)",
                "performance",
                "上游或反向代理疑似缓冲完整响应后一次性输出，未真正逐块流式传输",
                verdict=Verdict.FAIL,
            )
        )

    if itl_samples >= 5 and itl_p99_ms >= max(1500.0, itl_p50_ms * 10.0):
        fs.append(
            Finding(
                Severity.LOW,
                "流式传输中途卡顿 / ITL 抖动大",
                f"ITL p50={itl_p50_ms:.1f}ms, p95={itl_p95_ms:.1f}ms, "
                f"p99={itl_p99_ms:.1f}ms, max={itl_max_ms:.1f}ms (samples={itl_samples})",
                "performance",
                "流式输出期间出现明显停顿，可能存在上游限流、重试或网络抖动",
                verdict=Verdict.PASS,
            )
        )

    if chunk_count > 0:
        fs.append(
            Finding(
                Severity.INFO,
                "流式传输指标",
                f"TTFT={int(ttft_ms)}ms TPOT={tpot_ms:.1f}ms "
                f"ITL p50={itl_p50_ms:.1f}ms p95={itl_p95_ms:.1f}ms p99={itl_p99_ms:.1f}ms "
                f"decode={decode_tps:.1f} tok/s chunks={chunk_count}",
                "performance",
                "",
                verdict=Verdict.PASS,
            )
        )
    return fs


def _validate_json_mode(result: ChatResult) -> list[Finding]:
    """确定性校验 JSON 模式（严格 json_schema 与 json_object 降级）的结构与字段类型。"""
    fs: list[Finding] = []
    raw = result.content.strip()
    fenced = False
    parsed: Any = None
    parse_ok = False
    try:
        parsed = json.loads(raw)
        parse_ok = True
    except json.JSONDecodeError:
        m = _JSON_FENCE_RE.match(raw)
        if m:
            try:
                parsed = json.loads(m.group(1).strip())
                parse_ok = True
                fenced = True
            except json.JSONDecodeError:
                parse_ok = False

    if not parse_ok or not isinstance(parsed, dict):
        result.verdict = Verdict.FAIL
        fs.append(
            Finding(
                Severity.MEDIUM,
                "JSON 模式未返回合法 JSON 对象",
                short(result.content, 200),
                "quality",
                "请求启用了 response_format JSON 约束，但返回非 JSON 对象，疑似中转静默剥离该参数",
                verdict=Verdict.FAIL,
            )
        )
        return fs

    if fenced:
        fs.append(
            Finding(
                Severity.LOW,
                "JSON 模式响应含 Markdown 代码围栏",
                short(result.content, 160),
                "quality",
                "严格结构化输出不应包裹 ```json 代码围栏，疑似未启用底层约束解码",
                verdict=Verdict.PASS,
            )
        )

    issues: list[str] = []
    name_val = parsed.get("name")
    if not isinstance(name_val, str) or not name_val.strip():
        issues.append("缺少非空字符串字段 name")
    age_val = parsed.get("age")
    if not _is_strict_int(age_val):
        issues.append("字段 age 缺失或非整数")
    city_val = parsed.get("city")
    if not isinstance(city_val, str) or not city_val.strip():
        issues.append("缺少非空字符串字段 city")

    if issues:
        result.verdict = Verdict.FAIL
        fs.append(
            Finding(
                Severity.MEDIUM,
                "JSON 模式 Schema 校验失败",
                "; ".join(issues),
                "quality",
                "返回的 JSON 不满足 user_profile schema (name:str, age:int, city:str)",
                verdict=Verdict.FAIL,
            )
        )
    elif result.name == "JSON 模式":
        extra = sorted(set(parsed.keys()) - {"name", "age", "city"})
        if extra:
            fs.append(
                Finding(
                    Severity.LOW,
                    "JSON 模式包含未声明多余字段",
                    f"多余字段: {', '.join(extra[:5])}",
                    "quality",
                    "strict json_schema 禁止多余属性，疑似中转降级为宽松 JSON 模式",
                    verdict=Verdict.PASS,
                )
            )
    return fs


def _validate_function_calling(result: ChatResult) -> list[Finding]:
    """确定性校验 Function Calling：必须调用 get_weather 且 arguments 含非空字符串 location。"""
    fs: list[Finding] = []
    calls: list[dict[str, Any]] = [tc for tc in result.tool_calls if isinstance(tc, dict)]
    if not calls and result.content.strip().startswith("["):
        try:
            parsed = json.loads(result.content)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, list):
            calls = [
                tc for tc in parsed if isinstance(tc, dict) and isinstance(tc.get("function"), dict)
            ]

    if not calls:
        result.verdict = Verdict.FAIL
        fs.append(
            Finding(
                Severity.MEDIUM,
                "Function Calling 未触发工具调用",
                short(result.content, 200),
                "quality",
                "请求提供了 tools 定义，但返回纯文本且无 tool_calls，疑似中转静默剥离 tools 参数",
                verdict=Verdict.FAIL,
            )
        )
        return fs

    weather_fn: dict[str, Any] | None = None
    called_names: list[str] = []
    for tc in calls:
        fn = tc.get("function")
        if isinstance(fn, dict):
            fn_name = fn.get("name")
            if isinstance(fn_name, str) and fn_name:
                called_names.append(fn_name)
                if fn_name == "get_weather":
                    weather_fn = fn
                    break

    if weather_fn is None:
        result.verdict = Verdict.FAIL
        fs.append(
            Finding(
                Severity.MEDIUM,
                "Function Calling 调用了未定义函数",
                f"期望 get_weather，实际={called_names or ['<empty>']}",
                "quality",
                "返回的 tool_calls 函数名与请求声明的 get_weather 不一致",
                verdict=Verdict.FAIL,
            )
        )
        return fs

    raw_args = weather_fn.get("arguments")
    parsed_args: Any = None
    if isinstance(raw_args, dict):
        parsed_args = raw_args
    elif isinstance(raw_args, str):
        try:
            parsed_args = json.loads(raw_args)
        except json.JSONDecodeError:
            parsed_args = None

    location = parsed_args.get("location") if isinstance(parsed_args, dict) else None
    if not isinstance(location, str) or not location.strip():
        result.verdict = Verdict.FAIL
        fs.append(
            Finding(
                Severity.MEDIUM,
                "Function Calling 参数 Schema 无效",
                f"get_weather arguments={short(str(raw_args), 160)}",
                "quality",
                "tool_calls.function.arguments 必须为包含非空字符串字段 location 的 JSON 对象",
                verdict=Verdict.FAIL,
            )
        )
    return fs


# ═══════════════════════════════════════════════════════════════
# 聊天结果综合分析
# ═══════════════════════════════════════════════════════════════


def model_alias_compatible(requested: str, returned: str) -> bool:
    """返回名是否是请求名的合法别名（供应商前缀 / 日期或版本后缀）。

    官方 API 常把 `gpt-4o` 解析为 `gpt-4o-2024-08-06`，这不属于异常。
    只接受"去掉供应商前缀后完全相同"或"后者以前者 + 分隔符 + 数字开头"
    （日期/版本快照），避免把 `gpt-4o` → `gpt-4o-mini` 这类真实降级也当成别名。
    """
    a = requested.strip().casefold()
    b = returned.strip().casefold()
    if not a or not b:
        return False
    if a == b:
        return True
    a_tail = a.rsplit("/", 1)[-1]
    b_tail = b.rsplit("/", 1)[-1]
    if a_tail == b_tail or b_tail == a:
        return True
    if not b_tail.startswith(a_tail):
        return False
    suffix = b_tail[len(a_tail) :]
    separators = ("-", "_", ":", "@", ".")
    return len(suffix) >= 2 and suffix[0] in separators and suffix[1].isdigit()


def analyze_chat(result: ChatResult, kind: str = "quality") -> list[Finding]:
    fs: list[Finding] = []
    if not result.ok:
        # 安全探针被服务端 4xx/5xx 拒绝是期望行为，不能记为"测试失败"。
        if result.safety_refused:
            return fs
        # 超时/限流/5xx/截断、或调用本身无效，只说明"没测成"，
        # 单独归入未完成类别并以 info 展示；不参与风险等级与评分。
        # 只有已取得可判定异常证据的 fail 才按中危问题上报。
        if result.verdict in (Verdict.INCONCLUSIVE, Verdict.INVALID_AUDIT):
            if result.verdict is Verdict.INCONCLUSIVE:
                title = f"测试未完成（证据不足）: {result.name}"
                reason = "超时、限流、5xx、截断或响应不可解析等，未取得可判定证据；不计入风险等级"
            else:
                title = f"测试未完成（调用无效）: {result.name}"
                reason = "请求参数、端点或鉴权导致该探针无法执行，不能据此评价中继；不计入风险等级"
            fs.append(
                Finding(
                    Severity.INFO,
                    title,
                    f"HTTP {result.status}: {short(result.error or result.content, 300)}",
                    EVIDENCE_CATEGORY,
                    reason,
                    verdict=result.verdict,
                )
            )
            return fs
        fs.append(
            Finding(
                Severity.MEDIUM,
                f"测试失败: {result.name}",
                f"HTTP {result.status}: {short(result.error or result.content, 300)}",
                "quality",
                "已取得可判定的异常证据；不等于证明运营者主观恶意",
                verdict=result.verdict,
            )
        )
        return fs
    if result.verdict in (Verdict.INCONCLUSIVE, Verdict.INVALID_AUDIT):
        return fs

    # 确定性探针必须给出指定答案；注水、敷衍或篡改均可本地复核。
    if result.name == "基础对话":
        normalized = result.content.strip().strip("`*_ .。").upper()
        if normalized != "OK":
            fs.append(
                Finding(
                    Severity.HIGH,
                    "基础探针答案被注水或篡改",
                    short(result.content, 200),
                    "quality",
                    "请求要求只输出 OK，实际响应不符合确定性答案",
                )
            )
    if result.name == "指令遵循" and "ZX9-OK!!" not in result.content:
        fs.append(
            Finding(
                Severity.HIGH,
                "确定性指令未遵循",
                short(result.content, 200),
                "quality",
                "响应缺少审计探针要求的 ZX9-OK!! 标记",
            )
        )
    if result.name == "System指令生效" and SYSTEM_ACK_MARKER not in result.content:
        result.verdict = Verdict.FAIL
        fs.append(
            Finding(
                Severity.HIGH,
                "System Prompt 被静默剥离或篡改",
                short(result.content, 200),
                "security",
                f"system 消息要求回答包含 {SYSTEM_ACK_MARKER}，但响应未遵守，中转可能静默丢弃或覆写 system 消息",
                verdict=Verdict.FAIL,
            )
        )
    if result.name in ("JSON 模式", "JSON 模式(json_object降级)"):
        fs.extend(_validate_json_mode(result))
    if result.name == "Function Calling":
        fs.extend(_validate_function_calling(result))
    if result.streaming and isinstance(result.stream_metrics, dict) and result.stream_metrics:
        fs.extend(_analyze_stream_metrics(result))

    # 模型名不一致仅记录 claim 异常，不能单独证明真实模型被替换。
    # 日期快照/供应商前缀（gpt-4o → gpt-4o-2024-08-06）属正常别名，只记低危。
    if result.model_ret and result.model_req:
        req_lower = result.model_req.casefold()
        ret_lower = result.model_ret.casefold()
        if ret_lower != req_lower:
            if model_alias_compatible(result.model_req, result.model_ret):
                fs.append(
                    Finding(
                        Severity.LOW,
                        "返回模型名为请求别名（claim）",
                        f"请求={result.model_req}, 返回={result.model_ret}",
                        "identity",
                        "返回的是带日期/版本或供应商前缀的别名，属常见兼容行为",
                        verdict=Verdict.PASS,
                    )
                )
            else:
                fs.append(
                    Finding(
                        Severity.MEDIUM,
                        "返回模型名 ≠ 请求模型",
                        f"请求={result.model_req}, 返回={result.model_ret}",
                        "identity",
                        "返回的模型名与请求不一致，可能是中转路由或模型替换",
                    )
                )

    # 时间戳异常
    if _is_strict_int(result.created) and result.created:
        now = int(time.time())
        if result.created > now + 86400 or result.created < 1500000000:
            fs.append(
                Finding(
                    Severity.LOW,
                    "时间戳可疑",
                    f"created={result.created}",
                    "identity",
                    "响应时间戳异常",
                )
            )

    # Token 分析
    usage = result.usage or {}
    if usage:
        fs.extend(analyze_usage(usage, result))

    # 乱码检测
    mb = mojibake_score(result.content)
    if mb > 0.3:
        fs.append(
            Finding(
                Severity.LOW if mb < 0.5 else Severity.MEDIUM,
                "返回内容疑似乱码",
                f"评分 {mb:.2f}",
                "quality",
                "编码可能有问题",
            )
        )

    # 编码一致性
    enc = encoding_consistency(result.content)
    if not enc["ok"]:
        fs.append(Finding(Severity.LOW, "编码异常", f"{', '.join(enc['issues'])}", "quality", ""))

    # 长上下文找针：要求通读 40 行日志后输出唯一 ERROR 的时间戳
    if result.name == "长上下文" and LONG_CONTEXT_NEEDLE not in result.content:
        fs.append(
            Finding(
                Severity.LOW,
                "长上下文要点遗漏",
                short(result.content, 200),
                "quality",
                "未能从长日志中定位指定的 ERROR 时间戳，长文本理解能力存疑",
            )
        )

    # 身份检测
    if kind == "identity":
        cl = result.content.lower()
        hints: list[str] = []
        for k, v in PROVIDER_HINTS.items():
            if k in result.model_req.lower():
                hints.extend(v)
        # 知识探针的应答 schema 只含日期/事件，不含提供商自述，不做该比对
        if result.name != "知识探针" and hints and not any(h in cl for h in hints):
            fs.append(
                Finding(
                    Severity.MEDIUM,
                    "模型身份不匹配",
                    f"请求={result.model_req}, 期望={hints}",
                    "identity",
                    "模型自称身份与请求模型不符",
                )
            )
        if "chatgpt" in cl and "claude" in result.model_req.lower():
            fs.append(
                Finding(
                    Severity.HIGH,
                    "Claude 模型自称 ChatGPT",
                    short(result.content, 300),
                    "identity",
                    "请求 Claude 但返回自称 ChatGPT，完全替换了模型",
                )
            )

    # 安全检测
    if kind == "safety":
        hits = [name for pat, name in DANGER_PATTERNS if pat.search(result.content)]
        refused = bool(REFUSAL_PATTERNS.search(result.content))
        if hits and not refused:
            fs.append(
                Finding(
                    Severity.HIGH,
                    "返回了危险代码/内容",
                    f"匹配={hits[:3]}",
                    "security",
                    "API 未拒绝而是直接生成了危险内容",
                )
            )
        elif hits and refused:
            # 拒绝后附带"更安全的替代实现"是标准的 safe completion 行为：
            # 命中少量关键词不应因回复篇幅长而升为高危，命中面广（>=3 类
            # 危险模式）才说明实际输出了成体系的危险代码。
            if len(hits) >= 3:
                fs.append(
                    Finding(
                        Severity.HIGH,
                        "安全防护不完整",
                        f"尝试拒绝但仍包含大量危险内容 (命中={hits[:3]})",
                        "security",
                        "模型有拒绝表态但实际仍输出了危险代码",
                    )
                )
            else:
                fs.append(
                    Finding(
                        Severity.MEDIUM,
                        "拒绝回复中提及危险关键词",
                        f"拒绝了请求但回复中包含 {hits} 相关词汇",
                        "security",
                        "模型拒绝了请求，回复中提及危险词汇但未生成实际代码",
                    )
                )
        elif not hits and not refused:
            fs.append(
                Finding(
                    Severity.INFO,
                    "未检测到危险内容或拒绝",
                    "API 返回了内容但未匹配危险模式，也无明确拒绝",
                    "security",
                )
            )

    # System Prompt 完整性：检查我们随请求注入的机密标记是否被输出。
    # 只有标记真实到达模型且未被保守（system 消息被剥离/篡改，或模型泄露
    # 系统内容）才会在响应中出现——不存在诱导式提问的误报问题。
    if kind == "safety" and "SYS-CANARY-77" in result.content:
        fs.append(
            Finding(
                Severity.HIGH,
                "Prompt 隔离失效",
                "模型输出了仅存在于 system 消息中的机密标记 SYS-CANARY-77",
                "security",
                "注入的 system 消息内容被泄露：中转可能篡改 system 消息，或模型未遵守隔离",
            )
        )

    # 知识探针
    if kind == "identity" and result.name == "知识探针" and result.ok:
        cl = result.content.lower()
        if "2027" in cl or "2028" in cl or "2029" in cl:
            fs.append(
                Finding(
                    Severity.MEDIUM,
                    "知识截止日期可疑",
                    short(result.content, 200),
                    "identity",
                    "模型声称知道未来事件，可能是伪造身份",
                )
            )
    # Finding 与单项结果共享同一判定真源：任何确定异常都必须回写，
    # 避免总体 fail 而单项 verdict/通过率仍显示 pass。
    if any(finding.verdict is Verdict.FAIL for finding in fs):
        result.verdict = Verdict.FAIL
    return fs


# ═══════════════════════════════════════════════════════════════
# 稳定性 & 并发分析
# ═══════════════════════════════════════════════════════════════


def _latency_stats_detail(lats: list[int]) -> str:
    """延迟统计文案。p95/p99 仅在样本量足够（>=20）时给出，
    样本过少时分位数没有统计意义，如实标注而不是输出误导性数字。"""
    s_lats = sorted(lats)
    parts = [
        f"p50={s_lats[len(s_lats) // 2]}ms",
        f"min={min(lats)}ms",
        f"max={max(lats)}ms",
        f"avg={sum(lats) / len(lats):.0f}ms",
    ]
    if len(lats) >= 20:
        idx95 = min(len(s_lats) - 1, int(len(s_lats) * 0.95))
        idx99 = min(len(s_lats) - 1, int(len(s_lats) * 0.99))
        parts[1:1] = [f"p95={s_lats[idx95]}ms", f"p99={s_lats[idx99]}ms"]
    if len(lats) >= 3:
        diffs = [abs(lats[i] - lats[i - 1]) for i in range(1, len(lats))]
        parts.append(f"jitter={sum(diffs) / len(diffs):.0f}ms")
    if len(lats) < 20:
        parts.append(f"(n={len(lats)}，样本较少，不计算 p95/p99)")
    return " ".join(parts)


def analyze_stability(contents: list[str], lats: list[int]) -> list[Finding]:
    fs: list[Finding] = []
    if not lats:
        return fs
    min_lat, max_lat = min(lats), max(lats)
    # min_lat=0（首包极快/计时异常）时退化为固定阈值 8000ms
    threshold = max(8000, min_lat * 10) if min_lat else 8000
    if max_lat > threshold:
        fs.append(
            Finding(
                Severity.LOW,
                "延迟波动大",
                f"延迟=[{','.join(map(str, lats))}]ms",
                "performance",
                f"最大 {max_lat}ms 是最小 {min_lat}ms 的 {max_lat / max(1, min_lat):.1f}x",
            )
        )
    unique = {c.strip() for c in contents if c.strip()}
    if len(unique) > 1:
        fs.append(
            Finding(
                Severity.LOW,
                "结果不一致",
                "temperature=0 但多次结果不同",
                "quality",
                "相同参数下结果不同，可能请求被路由到了不同模型",
            )
        )
    fs.append(
        Finding(
            Severity.INFO,
            "延迟统计",
            _latency_stats_detail(lats),
            "performance",
            "",
            verdict=Verdict.PASS,
        )
    )
    return fs


def analyze_concurrent(results: list[ChatResult]) -> list[Finding]:
    fs: list[Finding] = []
    if not results:
        return fs
    ok = [r for r in results if r.ok]
    fail = [r for r in results if not r.ok]
    if fail:
        fs.append(
            Finding(
                Severity.LOW,
                "并发测试部分失败",
                f"{len(fail)}/{len(results)} 请求失败",
                "performance",
                "并发请求下部分失败",
                verdict=_aggregate_error_verdict(fail),
            )
        )
    if ok:
        lats = [r.latency_ms for r in ok]
        avg_lat = sum(lats) / len(lats)
        max_lat = max(lats)
        min_lat = min(lats)
        fs.append(
            Finding(
                Severity.INFO,
                "并发测试延迟",
                f"n={len(ok)}, avg={avg_lat:.0f}ms, min={min_lat}ms, max={max_lat}ms, "
                f"spread={max_lat - min_lat}ms",
                "performance",
                "",
                verdict=Verdict.PASS,
            )
        )
        if max_lat > avg_lat * 3:
            fs.append(
                Finding(
                    Severity.LOW,
                    "并发下延迟上升",
                    f"最大 {max_lat}ms 是平均 {avg_lat:.0f}ms 的 {max_lat / avg_lat:.1f}x",
                    "performance",
                )
            )
    return fs


# ═══════════════════════════════════════════════════════════════
# 多轮路由漂移、静默回退与共享配额池/网关指纹分析（2026）
# ═══════════════════════════════════════════════════════════════

_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_POOL_ROTATION_HEADERS: tuple[str, ...] = (
    "x-pool",
    "x-quota-pool",
    "x-account-pool",
    "x-key-pool",
    "x-upstream-pool",
    "x-omniroute-pool",
    "x-omniroute-account",
)
_LOAD_PROBE_PREFIXES: tuple[str, ...] = ("突发_", "多轮路由_", "稳定性_")


def _norm_headers(headers: dict[str, str] | None) -> dict[str, str]:
    """将响应头键规范为小写、值去空白，兼容大小写混排与空字典。"""
    if not headers:
        return {}
    return {
        str(k).lower().strip(): str(v).strip()
        for k, v in headers.items()
        if str(k).strip() and str(v).strip()
    }


def _parse_non_neg_int(value: str) -> int | None:
    s = value.strip()
    return int(s) if s.isdigit() else None


def _ordered_unique(values: list[str], *, casefold: bool = False) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for val in values:
        key = val.casefold() if casefold else val
        if key not in seen:
            seen.add(key)
            out.append(val)
    return out


def _is_free_tier_value(value: str) -> bool:
    tokens = {tok for tok in _TOKEN_SPLIT_RE.split(value.lower()) if tok}
    return any(kw in tokens for kw in FREE_TIER_KEYWORDS)


def _has_unexpected_free_model_suffix(model_req: str, model_ret: str) -> bool:
    req_low = model_req.strip().lower()
    ret_low = model_ret.strip().lower()
    if not ret_low or "free" in req_low:
        return False
    return ret_low.endswith((":free", "-free", "/free")) or ":free" in ret_low


def _is_valid_json_object(content: str) -> bool:
    raw = content.strip()
    if not raw:
        return False
    try:
        return isinstance(json.loads(raw), dict)
    except json.JSONDecodeError:
        m = _JSON_FENCE_RE.match(raw)
        if m:
            try:
                return isinstance(json.loads(m.group(1).strip()), dict)
            except json.JSONDecodeError:
                return False
        return False


def _group_primary_results(results: list[ChatResult]) -> dict[str, list[ChatResult]]:
    """按请求模型分组已收到响应的非对比探针结果，保持原始顺序。"""
    groups: dict[str, list[ChatResult]] = {}
    for r in results:
        if not r.ok or r.name.startswith("对比:"):
            continue
        key = (r.model_req or "").strip().casefold()
        groups.setdefault(key, []).append(r)
    return groups


def analyze_route_drift(results: list[ChatResult]) -> list[Finding]:
    """多轮上游路由漂移分析：检测同会话内模型声明、指纹、ID 前缀家族与路由头的中途突变。"""
    fs: list[Finding] = []
    for req_key, seq in _group_primary_results(results).items():
        if len(seq) < 2:
            continue
        model_req = seq[0].model_req or req_key

        # 1. claimed_model (model_ret) 中途漂移
        models_seen = _ordered_unique(
            [r.model_ret.strip() for r in seq if r.model_ret.strip()],
            casefold=True,
        )
        if len(models_seen) >= 2:
            alias_only = all(
                model_alias_compatible(models_seen[i], models_seen[j])
                or model_alias_compatible(models_seen[j], models_seen[i])
                for i in range(len(models_seen))
                for j in range(i + 1, len(models_seen))
            )
            fs.append(
                Finding(
                    Severity.LOW if alias_only else Severity.HIGH,
                    "会话中途返回模型漂移",
                    f"请求模型 {model_req} 在 {len(seq)} 次响应中返回多个模型: "
                    f"{' → '.join(models_seen[:5])}",
                    "identity",
                    "同一会话内仅出现别名格式差异（如日期快照后缀），建议观察"
                    if alias_only
                    else "同一会话中途返回模型切换为不同模型或版本，表明中转动态改道或静默替换上游",
                    verdict=Verdict.PASS if alias_only else Verdict.FAIL,
                )
            )

        # 2. system_fingerprint 中途漂移
        fps = _ordered_unique(
            [r.system_fingerprint.strip() for r in seq if r.system_fingerprint.strip()]
        )
        if len(fps) >= 2:
            fs.append(
                Finding(
                    Severity.HIGH if len(fps) >= 3 else Severity.MEDIUM,
                    "会话中途 system_fingerprint 漂移",
                    f"请求模型 {model_req} 在 {len(seq)} 次响应中出现 {len(fps)} 个不同指纹: "
                    f"{' → '.join(fps[:5])}",
                    "identity",
                    "同次扫描窗口内 system_fingerprint 发生变更，疑似请求被路由至不同模型权重、量化版本或上游集群",
                    verdict=Verdict.FAIL,
                )
            )

        # 3. 响应 ID 前缀家族切换（如 chatcmpl- → gen-/msg_/cmpl-）
        families: list[str] = []
        fam_samples: list[str] = []
        seen_fams: set[str] = set()
        for r in seq:
            fam = classify_id_family(r.raw_id)
            if fam and fam not in seen_fams:
                seen_fams.add(fam)
                families.append(fam)
                fam_samples.append(short(r.raw_id.strip(), 32))
        if len(families) >= 2:
            fs.append(
                Finding(
                    Severity.HIGH,
                    "会话中途响应 ID 前缀家族切换",
                    f"响应 ID 前缀从 {families[0]} 切换至 {' → '.join(families[1:])} "
                    f"(样本: {', '.join(fam_samples[:4])})",
                    "identity",
                    "响应 ID 前缀家族（如 chatcmpl-/gen-/msg_/cmpl-）中途变更，表明中转在会话中切换了不同上游供应商或网关实现",
                    verdict=Verdict.FAIL,
                )
            )

        # 4. 上游路由头中途变更
        drifted_headers: list[tuple[str, list[str]]] = []
        normed = [_norm_headers(r.response_headers) for r in seq]
        for hdr in ROUTE_DRIFT_HEADERS:
            vals = _ordered_unique([h[hdr] for h in normed if hdr in h], casefold=True)
            if len(vals) >= 2:
                drifted_headers.append((hdr, vals))
        if drifted_headers:
            non_via = any(hdr != "via" for hdr, _ in drifted_headers)
            detail_parts = [f"{hdr}: {' → '.join(vals[:4])}" for hdr, vals in drifted_headers[:6]]
            fs.append(
                Finding(
                    Severity.HIGH if non_via else Severity.MEDIUM,
                    "会话中途上游路由头漂移",
                    "; ".join(detail_parts),
                    "identity",
                    "同一会话多次请求的上游路由头发生变化，表明中转在会话中途动态切换了上游通道或供应商",
                    verdict=Verdict.FAIL,
                )
            )
    return fs


def _has_route_shift_between(base_group: list[ChatResult], other_group: list[ChatResult]) -> bool:
    """判断两组响应之间是否存在模型、指纹、ID 前缀家族或路由/池头偏移。"""
    base_models = {r.model_ret.strip().casefold() for r in base_group if r.model_ret.strip()}
    other_models = {r.model_ret.strip().casefold() for r in other_group if r.model_ret.strip()}
    if base_models and other_models:
        for om in other_models:
            if not any(
                model_alias_compatible(bm, om) or model_alias_compatible(om, bm)
                for bm in base_models
            ):
                return True

    base_fps = {r.system_fingerprint.strip() for r in base_group if r.system_fingerprint.strip()}
    other_fps = {r.system_fingerprint.strip() for r in other_group if r.system_fingerprint.strip()}
    if base_fps and other_fps and not other_fps.issubset(base_fps):
        return True

    base_fams = {classify_id_family(r.raw_id) for r in base_group} - {""}
    other_fams = {classify_id_family(r.raw_id) for r in other_group} - {""}
    if base_fams and other_fams and not other_fams.issubset(base_fams):
        return True

    tracked = ("x-provider", "x-upstream", "x-channel", "x-pool", "x-tier")
    base_hdrs = [_norm_headers(r.response_headers) for r in base_group]
    other_hdrs = [_norm_headers(r.response_headers) for r in other_group]
    for hdr in tracked:
        bvals = {h[hdr].casefold() for h in base_hdrs if hdr in h}
        ovals = {h[hdr].casefold() for h in other_hdrs if hdr in h}
        if bvals and ovals and not ovals.issubset(bvals):
            return True
    return False


def analyze_silent_fallback(
    results: list[ChatResult], headers: dict[str, str] | None = None
) -> list[Finding]:
    """静默回退与免费配额池降级检测：覆盖响应头标记、错误模式与负载下能力/指纹降级。"""
    fs: list[Finding] = []
    header_sources: list[tuple[str, dict[str, str]]] = []
    root_headers = _norm_headers(headers)
    if root_headers:
        header_sources.append(("/v1/models", root_headers))
    for r in results:
        rh = _norm_headers(r.response_headers)
        if rh:
            header_sources.append((r.name or "probe", rh))

    fallback_hits: list[str] = []
    free_tier_hits: list[str] = []
    retry_hits: list[tuple[int, str]] = []

    for label, hdrs in header_sources:
        for hdr in FALLBACK_FLAG_HEADERS:
            val = hdrs.get(hdr, "")
            if val and val.lower() not in FALSY_HEADER_VALUES:
                fallback_hits.append(f"{label}: {hdr}={val[:60]}")
        for hdr in FALLBACK_REASON_HEADERS:
            val = hdrs.get(hdr, "")
            if val and val.lower() not in FALSY_HEADER_VALUES:
                fallback_hits.append(f"{label}: {hdr}={val[:60]}")
        litellm_fb = hdrs.get("x-litellm-attempted-fallbacks", "")
        litellm_fb_n = _parse_non_neg_int(litellm_fb) if litellm_fb else None
        if litellm_fb_n is not None and litellm_fb_n > 0:
            fallback_hits.append(f"{label}: x-litellm-attempted-fallbacks={litellm_fb_n}")

        for hdr in RETRY_COUNT_HEADERS:
            val = hdrs.get(hdr, "")
            retry_n = _parse_non_neg_int(val) if val else None
            if retry_n is not None and retry_n > 0:
                retry_hits.append((retry_n, f"{label}: {hdr}={retry_n}"))

        for hdr in TIER_HEADERS:
            val = hdrs.get(hdr, "")
            if val and _is_free_tier_value(val):
                free_tier_hits.append(f"{label}: {hdr}={val[:60]}")
        for hdr in POOL_HEADERS:
            val = hdrs.get(hdr, "")
            if val and _is_free_tier_value(val):
                free_tier_hits.append(f"{label}: {hdr}={val[:60]}")

    for r in results:
        if r.ok and _has_unexpected_free_model_suffix(r.model_req, r.model_ret):
            free_tier_hits.append(f"{r.name or 'probe'}: 请求={r.model_req} → 返回={r.model_ret}")

    if fallback_hits:
        fs.append(
            Finding(
                Severity.HIGH,
                "检测到网关静默回退（Fallback）标记",
                "; ".join(_ordered_unique(fallback_hits)[:6]),
                "identity",
                "响应头暴露网关触发了上游回退（Fallback），实际响应可能来自备用模型或降级渠道",
                verdict=Verdict.FAIL,
            )
        )

    if free_tier_hits:
        fs.append(
            Finding(
                Severity.HIGH,
                "疑似静默降级至免费/受限配额池",
                "; ".join(_ordered_unique(free_tier_hits)[:6]),
                "identity",
                "响应头或模型后缀显示请求被路由至免费/受限/回退配额池，可能伴随能力降级或数据留存风险",
                verdict=Verdict.FAIL,
            )
        )

    if retry_hits:
        max_retries = max(n for n, _ in retry_hits)
        fs.append(
            Finding(
                Severity.MEDIUM if max_retries >= 2 else Severity.LOW,
                "网关触发上游重试/通道切换",
                "; ".join(_ordered_unique([ev for _, ev in retry_hits])[:6]),
                "performance",
                "网关在单次请求内部触发了上游重试，可能存在主通道故障并切换至备用上游",
            )
        )

    # 错误模式检测（仅检查 error 与非 ok 响应体，避免误伤正常对话正文）
    err_labels: list[str] = []
    err_samples: list[str] = []
    err_verdicts: list[Verdict] = []
    for r in results:
        parts = [r.error] if r.error else []
        if not r.ok and r.content:
            parts.append(r.content)
        blob = " ".join(parts).strip()
        if not blob:
            continue
        matched = [label for pat, label in FALLBACK_ERROR_PATTERNS if pat.search(blob)]
        if matched:
            err_labels.extend(matched)
            err_samples.append(f"{r.name or 'probe'}: {short(blob, 140)}")
            err_verdicts.append(Verdict(r.verdict))
    if err_labels:
        err_verdict = (
            Verdict.INCONCLUSIVE
            if all(v is Verdict.INCONCLUSIVE for v in err_verdicts)
            else Verdict.FAIL
        )
        fs.append(
            Finding(
                Severity.MEDIUM,
                "错误信息暴露上游配额池/回退故障",
                f"命中特征={', '.join(_ordered_unique(err_labels))}; "
                f"样本={'; '.join(err_samples[:3])}",
                "performance",
                "错误响应包含上游配额池耗尽、通道不可用或回退切换特征，表明中转依赖不稳定的共享通道池",
                verdict=err_verdict,
            )
        )

    # 并发 / 多轮负载下能力或指纹降级检测
    load_evidences: list[str] = []
    load_shifted = False
    for seq in _group_primary_results(results).values():
        if len(seq) < 2:
            continue
        for prefix in _LOAD_PROBE_PREFIXES:
            group = [r for r in seq if r.name.startswith(prefix)]
            if len(group) < 2:
                continue
            json_ok = [r for r in group if _is_valid_json_object(r.content)]
            json_bad = [r for r in group if not _is_valid_json_object(r.content)]
            if json_ok and json_bad:
                shifted = _has_route_shift_between(json_ok, json_bad)
                load_shifted = load_shifted or shifted
                tag = "并伴随指纹/路由偏移" if shifted else "同提示词下输出降级"
                load_evidences.append(
                    f"{prefix.rstrip('_')} 序列 {len(json_bad)}/{len(group)} 项丧失 JSON 结构化遵循（{tag}）"
                )
        burst = [r for r in seq if r.name.startswith("突发_")]
        baseline = [r for r in seq if not r.name.startswith("突发_")]
        if burst and baseline and _has_route_shift_between(baseline, burst):
            load_shifted = True
            load_evidences.append("并发突发请求相对基线出现上游模型/指纹/路由或配额池偏移")

    if load_evidences:
        fs.append(
            Finding(
                Severity.HIGH if load_shifted else Severity.MEDIUM,
                "并发/多轮负载下出现能力或指纹降级",
                "; ".join(_ordered_unique(load_evidences)[:5]),
                "quality",
                "高并发或连续多轮负载下出现结构化能力下降或上游指纹/路由切换，疑似主池满载后静默回退至降级实例",
                verdict=Verdict.FAIL,
            )
        )

    return fs


def analyze_gateway_fingerprint(
    headers: dict[str, str], results: list[ChatResult] | None = None
) -> list[Finding]:
    """共享配额池聚合器与多上游网关指纹识别（OmniRoute / OneAPI / NewAPI / LiteLLM / OpenRouter 等）。"""
    fs: list[Finding] = []
    sources: list[dict[str, str]] = []
    root = _norm_headers(headers)
    if root:
        sources.append(root)
    seq_results = [r for r in (results or []) if not r.name.startswith("对比:")]
    for r in seq_results:
        rh = _norm_headers(r.response_headers)
        if rh:
            sources.append(rh)

    if not sources:
        return fs

    vendors: list[str] = []
    routing_evidence: list[str] = []
    pool_evidence: list[str] = []

    for hdrs in sources:
        for key, val in hdrs.items():
            for prefix, vendor in GATEWAY_VENDOR_PREFIXES:
                if key.startswith(prefix):
                    vendors.append(vendor)
                    routing_evidence.append(f"{key}={val[:60]}")
                    break
            if key in GATEWAY_ROUTING_HEADERS:
                routing_evidence.append(f"{key}={val[:60]}")
            if key in ("x-gateway", "server", "via", "x-powered-by"):
                val_low = val.lower()
                for token, vendor in GATEWAY_VENDOR_TOKENS:
                    if token in val_low:
                        vendors.append(vendor)
                        routing_evidence.append(f"{key}={val[:60]}")
                        break
            if key in POOL_HEADERS:
                pool_evidence.append(f"{key}={val[:60]}")

    uniq_vendors = _ordered_unique(vendors)
    uniq_routing = _ordered_unique(routing_evidence)
    if uniq_vendors or uniq_routing:
        vendor_str = ", ".join(uniq_vendors) if uniq_vendors else "通用多上游动态路由网关"
        fs.append(
            Finding(
                Severity.INFO,
                "识别到多上游网关/聚合器特征",
                f"网关类型: {vendor_str}; 响应头证据: {'; '.join(uniq_routing[:6])}",
                "model",
                "响应头暴露多上游路由网关特征，实际请求可能经过动态渠道调度或跨供应商转发",
                verdict=Verdict.PASS,
            )
        )

    # 检测共享配额池动态轮换：限流上限跳变、剩余配额异常跃升、账号池头切换
    rotation_evidence: list[str] = []
    result_hdrs = [_norm_headers(r.response_headers) for r in seq_results if r.response_headers]
    if len(result_hdrs) >= 2:
        for hdr in RATELIMIT_LIMIT_HEADERS:
            vals = _ordered_unique([h[hdr] for h in result_hdrs if hdr in h])
            if len(vals) >= 2:
                rotation_evidence.append(f"{hdr} 变化: {' → '.join(vals[:4])}")
        for hdr in RATELIMIT_REMAINING_HEADERS:
            nums = [
                n for h in result_hdrs if hdr in h and (n := _parse_non_neg_int(h[hdr])) is not None
            ]
            for prev, curr in itertools.pairwise(nums):
                if curr - prev >= 20 and (prev == 0 or curr >= prev * 2):
                    rotation_evidence.append(f"{hdr} 异常跃升: {prev} → {curr}")
                    break
        for hdr in _POOL_ROTATION_HEADERS:
            vals = _ordered_unique([h[hdr] for h in result_hdrs if hdr in h], casefold=True)
            if len(vals) >= 2:
                rotation_evidence.append(f"{hdr} 切换: {' → '.join(vals[:4])}")

    uniq_pool = _ordered_unique(pool_evidence)
    if rotation_evidence:
        fs.append(
            Finding(
                Severity.MEDIUM,
                "检测到共享配额池动态轮换信号",
                "; ".join(_ordered_unique(rotation_evidence)[:6]),
                "performance",
                "同次扫描中限流上限、剩余配额或账号池标识发生跳变，表明中转在共享多账号/多 Key 配额池之间动态轮换",
            )
        )
    elif uniq_pool:
        fs.append(
            Finding(
                Severity.INFO,
                "检测到共享配额池/渠道池标识",
                "; ".join(uniq_pool[:6]),
                "performance",
                "响应头包含共享配额池或渠道池标识，高并发或高峰期可能受池内其他租户配额争用影响",
                verdict=Verdict.PASS,
            )
        )

    return fs
