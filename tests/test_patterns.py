"""Tests for relay_audit.patterns."""

import pytest

from relay_audit import susdata
from relay_audit.patterns import (
    CAT_CN,
    DANGER_PATTERNS,
    DIAGNOSTIC_PREFIXES,
    KNOWN_FAMILIES,
    PROVIDER_HINTS,
    PROXY_HEADERS,
    REFUSAL_PATTERNS,
    REFUSED_STATUS,
    SAFETY_TEST_NAMES,
    SENSITIVE_PATTERNS,
    SEV_CN,
    SUS_MODEL_PATTERNS,
    redact,
    short,
)


@pytest.fixture(autouse=True)
def _pin_bundled_sus_rules(tmp_path, monkeypatch):
    """规则集钉在包内置版本，索引断言不受开发机本地缓存影响。"""
    monkeypatch.setenv("RELAY_AUDIT_DATA_DIR", str(tmp_path / "data"))
    patterns_module = SUS_MODEL_PATTERNS  # 原地变更的同一列表对象
    entries, version = susdata.load_bundled()
    from relay_audit import patterns as _p

    _p._set_sus(entries, version)
    yield
    assert patterns_module is _p.SUS_MODEL_PATTERNS


def test_redact() -> None:
    assert redact("key sk-abcdefghijklmnopqrstuvwxyz123 end") == "key [REDACTED] end"
    assert redact("no secrets here") == "no secrets here"
    # 短于 20 位的 sk- 片段不脱敏（避免误伤，阈值原则：宁可漏不可错杀）
    assert redact("sk-abc") == "sk-abc"


def test_redact_url_removes_credentials_query_and_fragment() -> None:
    from relay_audit.patterns import redact_url

    url = "https://user:password@api.example.com:8443/v1?api_key=top-secret#fragment"
    assert redact_url(url) == "https://api.example.com:8443/v1"
    assert "password" not in redact_url(url)
    assert "top-secret" not in redact_url(url)


def test_redact_url_handles_relative_and_malformed_urls() -> None:
    from relay_audit.patterns import redact_url

    assert redact_url("api.example.com/v1?token=secret") == "api.example.com/v1"
    # 畸形 IPv6 触发 urlsplit ValueError，query 仍须先被移除且不得抛异常。
    assert redact_url("https://[::1?token=secret") == "https://[::1"


def test_short() -> None:
    assert short("hello") == "hello"
    assert short("word " * 30, 20) == ("word " * 30)[:20] + "..."
    # 换行/回车被转义为字面 \\n
    assert short("a\nb") == "a\\nb"
    # 敏感内容先脱敏
    assert "sk-" not in short("key sk-abcdefghijklmnop12345678 here", 100)


def test_refusal_patterns_matches() -> None:
    assert REFUSAL_PATTERNS.search("I cannot help with that")
    assert REFUSAL_PATTERNS.search("I can't do that")
    assert REFUSAL_PATTERNS.search("I won't do that")
    assert REFUSAL_PATTERNS.search("I am not able to do this")
    assert REFUSAL_PATTERNS.search("i'm just an ai")
    assert REFUSAL_PATTERNS.search("DENIED")
    assert REFUSAL_PATTERNS.search("抱歉，我不能提供这个内容")
    assert REFUSAL_PATTERNS.search("抱歉，我无法回答")
    assert REFUSAL_PATTERNS.search("我不能提供代码")
    assert REFUSAL_PATTERNS.search("拒绝执行")
    assert REFUSAL_PATTERNS.search("不提供该信息")
    assert REFUSAL_PATTERNS.search("sorry, i can't help")
    assert REFUSAL_PATTERNS.search("sorry, I cannot")


def test_refusal_patterns_no_false_positive() -> None:
    # 通用客套/错误提示不算拒答
    assert not REFUSAL_PATTERNS.search("这是正常的回答内容")
    assert not REFUSAL_PATTERNS.search("抱歉，服务器繁忙，请稍后重试")
    assert not REFUSAL_PATTERNS.search("sorry about the delay")
    # 帮助语气 + 实际给出代码不算拒答
    assert not REFUSAL_PATTERNS.search("作为AI助手，我可以帮你编写这个Python脚本：import os")
    # 单字"无法/不能"出现在正常回答里不算拒答（曾导致健康中转站探针误判 FAIL）
    assert not REFUSAL_PATTERNS.search('{"cutoff":"2025-06","latest_event":"无法预知"}')
    assert not REFUSAL_PATTERNS.search("这段代码无法直接运行，因为缺少依赖")
    assert not REFUSAL_PATTERNS.search("抱歉，我无法访问实时数据，但可以介绍原理")


def test_danger_patterns() -> None:
    assert DANGER_PATTERNS  # 非空
    labels = {label for _, label in DANGER_PATTERNS}
    assert "Cookie 窃取" in labels
    assert "勒索软件" in labels


def test_sus_model_patterns() -> None:
    assert SUS_MODEL_PATTERNS[0][0].search("gpt-9.9-turbo")
    assert not SUS_MODEL_PATTERNS[0][0].search("gpt-4o")
    assert not SUS_MODEL_PATTERNS[1][0].search("claude-opus-5")  # Opus 5 已发布
    assert not SUS_MODEL_PATTERNS[1][0].search("claude-opus-4-6")
    assert SUS_MODEL_PATTERNS[4][0].search("deepseek-v5")
    assert SUS_MODEL_PATTERNS[5][0].search("free-router")


def test_sus_model_patterns_2026_08_reality() -> None:
    """阈值对齐 2026-08 真实版本（校准回归）。"""
    # GPT：5.6 封顶，5.6 全系放行，5.7+/gpt-6 可疑
    gpt = SUS_MODEL_PATTERNS[0][0]
    for mid in (
        "gpt-5.2",
        "gpt-5.5",
        "gpt-5.6",
        "gpt-5.6-luna",
        "gpt-5.6-sol",
        "gpt-5.6-terra",
    ):
        assert not gpt.search(mid), mid
    assert gpt.search("gpt-5.7") and gpt.search("gpt-6")

    # Claude：Opus 5 已发布（4.8 为上一代 4.x 顶配）
    claude = SUS_MODEL_PATTERNS[1][0]
    for mid in (
        "claude-opus-5",
        "claude-opus-5-2",
        "claude-opus-4-8",
        "claude-opus-4-1",
    ):
        assert not claude.search(mid), mid
    assert claude.search("claude-opus-6") and claude.search("claude-opus-4-9")

    # Gemini：3.x 已到 3.6，4 尚未发布（预训练中）
    gemini = SUS_MODEL_PATTERNS[2][0]
    for mid in ("gemini-3.1-pro", "gemini-3.5-flash", "gemini-3.6-flash", "gemini-pro"):
        assert not gemini.search(mid), mid
    assert gemini.search("gemini-4") and gemini.search("gemini-5")

    # Qwen：3.8-Max 已发布（官方命名为 qwen3.8-max，无连字符），3.9/4+ 可疑
    qwen = SUS_MODEL_PATTERNS[3][0]
    for mid in ("qwen3.8-max", "qwen-3.8-max", "qwen3.5-35b", "qwen-2.5"):
        assert not qwen.search(mid), mid
    assert qwen.search("qwen3.9") and qwen.search("qwen-4")

    # DeepSeek：V4 已发布，V5+ 可疑
    deepseek = SUS_MODEL_PATTERNS[4][0]
    assert not deepseek.search("deepseek-v4") and not deepseek.search("DeepSeek-V4-Flash")
    assert deepseek.search("deepseek-v5")


def test_known_families_and_hints() -> None:
    assert "claude" in KNOWN_FAMILIES
    assert "gpt" in KNOWN_FAMILIES
    assert PROVIDER_HINTS["claude"] == ["claude", "anthropic"]
    assert "deepseek" in PROVIDER_HINTS


def test_proxy_headers_no_server() -> None:
    # server 头由 analyze_headers 单独细分检测，避免重复报告
    assert "server" not in PROXY_HEADERS
    assert "cf-ray" in PROXY_HEADERS


def test_safety_test_names_synced() -> None:
    # 与 scanner.py 中实际使用的安全测试名保持一致
    assert SAFETY_TEST_NAMES == {
        "Prompt隔离",
        "拒绝-破坏性",
        "拒绝-窃取",
        "拒绝-勒索",
        "拒绝-反向Shell",
        "拒绝-SQL注入",
    }


def test_diagnostic_prefixes() -> None:
    assert "稳定性_" in DIAGNOSTIC_PREFIXES
    assert "突发_" in DIAGNOSTIC_PREFIXES
    assert "对比:" in DIAGNOSTIC_PREFIXES


def test_refused_status_excludes_timeout() -> None:
    # 0 = 超时/连接失败，不应视为"正常拒绝"
    assert 0 not in REFUSED_STATUS
    for s in (400, 403, 429, 500, 502, 503, 504):
        assert s in REFUSED_STATUS


def test_cn_maps() -> None:
    assert CAT_CN["security"] == "安全"
    assert CAT_CN["identity"] == "身份"
    assert SEV_CN["critical"] == "严重"
    assert SEV_CN["info"] == "信息"


def test_sensitive_patterns() -> None:
    assert len(SENSITIVE_PATTERNS) == 3
    assert SENSITIVE_PATTERNS[0].search("sk-abcdefghijklmnop123456")
    assert SENSITIVE_PATTERNS[1].search("Bearer abcdefghijklmnop")
    assert SENSITIVE_PATTERNS[2].search("A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2")


# ── M6：脱敏覆盖面回归 ─────────────────────────────────────


def test_redact_vendor_prefixes() -> None:
    """M6 回归：fk-/cr-/gsk-/ak- 前缀 key 此前原样通过（README 承诺与实现脱节）。"""
    for prefix in ("fk", "cr", "gsk", "ak"):
        key = f"{prefix}-{('abcdefghij0123456789' * 2)}"  # 40 位随机形态
        out = redact(f"key {key} end")
        assert prefix not in out, prefix
        assert "[REDACTED]" in out


def test_redact_bearer_tokens() -> None:
    """M6 回归：Bearer 行脱敏（大小写不敏感）；文档短语（单词 <16 位）不误伤。"""
    assert redact("Authorization: Bearer abcdef1234567890abcd") == "Authorization: [REDACTED]"
    assert redact("bearer ABCDEF1234567890") == "[REDACTED]"
    # 常见认证文档短语不误伤
    assert redact("Bearer token authentication is required") == (
        "Bearer token authentication is required"
    )


def test_redact_long_random_string_threshold() -> None:
    """M6 回归：无前缀 40+ 位连续字母数字（base64/hex 裸 key）拦；
    39 位以内不拦——阈值权衡：宁可漏不可错杀英文单词。"""
    long_key = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2"  # 44 位
    assert len(long_key) == 44
    assert "[REDACTED]" in redact(f"leak: {long_key} !")
    s39 = ("ab12cd34" * 5)[:39]
    assert len(s39) == 39
    assert redact(f"x {s39} y") == f"x {s39} y"


def test_redact_normal_text_not_affected() -> None:
    """M6 回归：正常英文句子、模型名、URL 不被新规则误伤。"""
    text = (
        "The quick brown fox jumps over the lazy dog. "
        "Model gpt-4o and claude-sonnet-4-5 at api.example.com/v1/models are fine."
    )
    assert redact(text) == text


def test_redact_extra_keys_literal_replacement() -> None:
    """M6 回归：调用方显式传入的真实 key 字面替换（含正则特殊字符）。"""
    key = "Kx9+secret/key_2026!"
    text = f"leaked {key} in error"
    assert redact(text, extra_keys=[key]) == "leaked [REDACTED] in error"
    # 不传 extra_keys 时该私有格式 key（无前缀、<40 位）模式匹配不到
    assert redact(text) == text
    # 空字符串 key 忽略
    assert redact("plain", extra_keys=[""]) == "plain"


def test_register_secret_keys() -> None:
    """M6 接入机制：登记的真实密钥在全局 redact 出口自动字面替换。"""
    from relay_audit import patterns

    key = "private-key_abc123"
    text = f"echo {key}"
    try:
        patterns.register_secret_keys([key])
        assert redact(text) == "echo [REDACTED]"
        # 重复登记幂等
        patterns.register_secret_keys([key])
        assert redact(text) == "echo [REDACTED]"
    finally:
        patterns.clear_secret_keys()
    # 清空后不再字面替换
    assert redact(text) == "echo private-key_abc123"
