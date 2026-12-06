"""Comprehensive tests for relay_audit.html_self_check and CLI `check-html`."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from relay_audit import cli, reporter, serve
from relay_audit.html_self_check import (
    HEADER_BADGE_WIDTH_BUDGET_EM,
    HTML_SELF_CHECK_GROUPS,
    HTML_SELF_CHECK_RULE_COUNT,
    HTML_SELF_CHECK_RULES,
    HtmlSelfCheckFinding,
    check_report_html,
    estimate_visual_width_em,
    should_block_report,
)
from relay_audit.models import ChatResult, Finding, ModelInfo, ScanConfig, ScanResult, Severity


def _minimal_valid_html(
    *,
    title: str = "Relay Audit | https://api.example.com",
    head_extra: str = "",
    body: str = "<main><h1>审计报告</h1><span class='badge'>LOW</span></main>",
) -> str:
    return (
        "<!DOCTYPE html>\n"
        '<html lang="zh-CN">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        f"<title>{title}</title>\n"
        f"{head_extra}\n"
        "</head>\n"
        "<body>\n"
        f"{body}\n"
        "</body>\n"
        "</html>"
    )


def _sample_chat_result(
    name: str = "基础对话",
    model: str = "gpt-4o",
    *,
    ok: bool = True,
    status: int = 200,
    content: str = "OK",
    error: str = "",
    streaming: bool = False,
    ttft_ms: int = 0,
    stream_metrics: dict | None = None,
) -> ChatResult:
    return ChatResult(
        name=name,
        model_req=model,
        ok=ok,
        latency_ms=180,
        status=status,
        model_ret=model,
        content=content,
        usage={"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20},
        raw_id="chatcmpl-1",
        created=1_700_000_000,
        error=error,
        streaming=streaming,
        ttft_ms=ttft_ms,
        stream_metrics=stream_metrics or {},
    )


# ── Rule inventory & pure decision gate ─────────────────────


def test_rule_inventory_consistency() -> None:
    assert HTML_SELF_CHECK_RULE_COUNT == len(HTML_SELF_CHECK_RULES)
    assert HTML_SELF_CHECK_RULE_COUNT == sum(HTML_SELF_CHECK_GROUPS.values())
    assert set(HTML_SELF_CHECK_GROUPS) == {"document", "offline", "accessibility", "layout"}
    rule_ids = [r.rule_id for r in HTML_SELF_CHECK_RULES]
    assert len(rule_ids) == len(set(rule_ids))


def test_should_block_report_modes() -> None:
    err = HtmlSelfCheckFinding("doc.truncated", "error", "msg", "Fix: a")
    warn = HtmlSelfCheckFinding("layout.header-width-budget", "warning", "msg", "Fix: b")

    assert err.to_dict() == {
        "rule_id": "doc.truncated",
        "severity": "error",
        "message": "msg",
        "fix": "Fix: a",
    }

    assert should_block_report([]) is False
    assert should_block_report([], strict_all=True) is False
    assert should_block_report([warn]) is False
    assert should_block_report([warn], strict_all=True) is True
    assert should_block_report([err]) is True
    assert should_block_report([err], strict_errors=False) is False
    assert should_block_report([err], strict_errors=False, strict_all=True) is True
    assert should_block_report([warn, err]) is True


# ── Document completeness & encoding ────────────────────────


@pytest.mark.parametrize("raw", ["", "   \n\t  "])
def test_rejects_empty_html(raw: str) -> None:
    findings = check_report_html(raw)
    assert len(findings) == 1
    assert findings[0].rule_id == "doc.truncated"
    assert findings[0].severity == "error"
    assert findings[0].fix.startswith("Fix:")


def test_rejects_truncated_html_missing_closers() -> None:
    no_html = "<html><head><title>T</title></head><body><main>ok</main></body>"
    f1 = check_report_html(no_html)
    assert any(f.rule_id == "doc.truncated" and "</html>" in f.message for f in f1)

    no_body = "<html><head><title>T</title></head><body><main>ok</main></html>"
    f2 = check_report_html(no_body)
    assert any(f.rule_id == "doc.truncated" and "</body>" in f.message for f in f2)


def test_rejects_mojibake_replacement_char() -> None:
    html = _minimal_valid_html(body="<main><p>乱码\ufffd示例\ufffd</p></main>")
    findings = check_report_html(html)
    moj = [f for f in findings if f.rule_id == "doc.mojibake"]
    assert len(moj) == 1
    assert moj[0].severity == "error"
    assert "2 个" in moj[0].message


# ── Strict offline self-containment ─────────────────────────


@pytest.mark.parametrize(
    "snippet",
    [
        '<script src="https://cdn.jsdelivr.net/npm/x.js"></script>',
        '<script src="//cdn.example.com/app.js"></script>',
        '<img src="http://tracker.example.com/p.gif" alt="x">',
        '<img srcset="https://cdn.example.com/a.png 1x, /local.png 2x" alt="x">',
        '<video poster="https://cdn.example.com/poster.jpg"></video>',
        '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter">',
        '<link rel="icon" href="//cdn.example.com/fav.ico">',
        '<base href="https://cdn.example.com/">',
        '<object data="https://cdn.example.com/widget.svg"></object>',
    ],
)
def test_rejects_remote_asset_urls(snippet: str) -> None:
    html = _minimal_valid_html(body=f"<main>{snippet}</main>")
    findings = check_report_html(html)
    assert any(f.rule_id == "offline.remote-asset" and f.severity == "error" for f in findings)


@pytest.mark.parametrize(
    "head_extra,body",
    [
        (
            '<style>@import url("https://fonts.googleapis.com/css?family=Inter");</style>',
            "<main>ok</main>",
        ),
        (
            "<style>@import '//cdn.example.com/theme.css';</style>",
            "<main>ok</main>",
        ),
        (
            "<style>.hero { background: url(https://cdn.example.com/bg.png); }</style>",
            "<main>ok</main>",
        ),
        (
            "",
            '<main><div style="background-image: url(//cdn.example.com/a.png)">x</div></main>',
        ),
    ],
)
def test_rejects_remote_css_resources(head_extra: str, body: str) -> None:
    html = _minimal_valid_html(head_extra=head_extra, body=body)
    findings = check_report_html(html)
    assert any(f.rule_id == "offline.remote-css" and f.severity == "error" for f in findings)


def test_offline_check_avoids_false_positives() -> None:
    """Data URIs, hyperlinks, SVG xmlns, CSS comments, and JS text strings must not false-positive."""
    html = _minimal_valid_html(
        head_extra=(
            '<link rel="icon" type="image/svg+xml" '
            "href=\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg'%3E%3C/svg%3E\">\n"
            "<style>\n"
            "/* @import url('https://commented.example.com/a.css'); */\n"
            ".bg { background: url(data:image/png;base64,AAAA); }\n"
            "</style>"
        ),
        body=(
            "<main>"
            '<a href="https://api.example.com">目标链接</a>'
            '<svg xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><path d="M0 0h1"/></svg>'
            "<script>var example = 'https://cdn.example.com/not-a-tag';</script>"
            "</main>"
        ),
    )
    assert check_report_html(html) == []


def test_unclosed_style_with_remote_url_still_caught() -> None:
    html = (
        "<html><head><title>T</title>"
        "<style>.x{background:url(https://evil.example.com/x.png)}"
        "<body><main>x</main></body></html>"
    )
    findings = check_report_html(html)
    assert any(f.rule_id == "offline.remote-css" for f in findings)


# ── Accessibility structure ─────────────────────────────────


def test_a11y_title_and_main_requirements() -> None:
    missing_both = "<html><head></head><body><div>no main</div></body></html>"
    ids = {f.rule_id for f in check_report_html(missing_both)}
    assert {"a11y.missing-title", "a11y.missing-main"} <= ids

    empty_title = _minimal_valid_html(title="   ", body='<div role="main">ok</div>')
    ids2 = {f.rule_id for f in check_report_html(empty_title)}
    assert "a11y.missing-title" in ids2
    assert "a11y.missing-main" not in ids2


def test_a11y_svg_labeling_rules() -> None:
    # Unlabeled inline SVG (normal & self-closing) -> error
    bad = _minimal_valid_html(
        body='<main><svg viewBox="0 0 10 10"><circle r="4"/></svg><svg /></main>'
    )
    svg_errs = [f for f in check_report_html(bad) if f.rule_id == "a11y.unlabeled-svg"]
    assert len(svg_errs) == 1
    assert "2 个" in svg_errs[0].message

    # Unclosed unlabeled SVG -> still caught in finalize()
    unclosed = _minimal_valid_html(body="<main><svg><rect/></main>")
    assert any(f.rule_id == "a11y.unlabeled-svg" for f in check_report_html(unclosed))

    # SVG <title> satisfies SVG label, NOT document <title>
    svg_title_only = (
        "<html><head></head><body><main><svg><title>延迟分布图</title></svg></main></body></html>"
    )
    ids = {f.rule_id for f in check_report_html(svg_title_only)}
    assert "a11y.missing-title" in ids
    assert "a11y.unlabeled-svg" not in ids

    # All valid labeling variants pass with 0 findings
    good = _minimal_valid_html(
        body=(
            "<main>"
            '<svg aria-hidden="true" />'
            '<svg aria-label="延迟趋势图"><path d="M0 0"/></svg>'
            '<svg aria-labelledby="chart-title"><path d="M0 0"/></svg>'
            '<svg title="安全评分"><path d="M0 0"/></svg>'
            "<svg><title>吞吐量图表</title><rect/></svg>"
            "</main>"
        )
    )
    assert check_report_html(good) == []


# ── CJK-aware header & badge width budget ───────────────────


def test_estimate_visual_width_em_cjk_and_ascii() -> None:
    assert estimate_visual_width_em("A" * 10) == pytest.approx(6.0)
    assert estimate_visual_width_em("中" * 10) == pytest.approx(10.0)
    assert estimate_visual_width_em("Ａ" * 4) == pytest.approx(4.0)  # Fullwidth
    assert estimate_visual_width_em("  Relay   审计  ") == pytest.approx(6 * 0.60 + 2 * 1.0)


def test_cjk_header_and_badge_width_budget() -> None:
    assert HEADER_BADGE_WIDTH_BUDGET_EM == 44.0

    # Exact boundary: 44 CJK (44.0em) and 73 ASCII (43.8em) pass
    ok_html = _minimal_valid_html(
        body=(
            "<main>"
            f"<h1>{'中' * 44}</h1>"
            f"<h2>{'A' * 73}</h2>"
            f'<span class="badge">{"测" * 44}</span>'
            f'<span class="tag">{"B" * 73}</span>'
            "</main>"
        )
    )
    assert check_report_html(ok_html) == []

    # Over budget: 45 CJK (45.0em) header + 74 ASCII (44.4em) badge -> warnings with Fix:
    # Include a void <br> element inside <h1> to confirm void tags don't corrupt nesting depth.
    over_html = _minimal_valid_html(
        body=(
            "<main>"
            f"<h1>{'中' * 25}<br>{'文' * 20}</h1>"
            f'<span class="risk-level">{"X" * 74}</span>'
            "</main>"
        )
    )
    findings = check_report_html(over_html)
    assert len(findings) == 2
    by_rule = {f.rule_id: f for f in findings}
    assert set(by_rule) == {"layout.header-width-budget", "layout.badge-width-budget"}
    assert all(f.severity == "warning" for f in findings)
    assert all(f.fix.startswith("Fix:") for f in findings)
    assert should_block_report(findings, strict_errors=True, strict_all=False) is False
    assert should_block_report(findings, strict_errors=True, strict_all=True) is True


def test_unclosed_header_and_badge_flushed_on_finalize() -> None:
    html = (
        "<html><head><title>T</title></head><body><main>"
        f"<h1>{'中' * 45}"
        f'<span class="badge">{"试" * 45}'
    )
    rule_ids = {f.rule_id for f in check_report_html(html)}
    assert {"doc.truncated", "layout.header-width-budget", "layout.badge-width-budget"} <= rule_ids


def test_void_endtag_ignored_cleanly() -> None:
    html = _minimal_valid_html(body="<main><h2>标题</br></h2></main>")
    assert check_report_html(html) == []


# ── Real generated reports (single-endpoint + multi-model + serve matrix) ──


def test_real_single_endpoint_reports_pass_self_check() -> None:
    """Real single-endpoint HTML reports (clean + full-findings) produce 0 errors."""
    clean_result = ScanResult(
        config=ScanConfig(base_url="https://api.example.com/v1", model="gpt-4o"),
        findings=[],
        results=[_sample_chat_result()],
        models=[ModelInfo(id="gpt-4o")],
        started_at="2026-12-06T06:00:00+00:00",
        duration_s=2.4,
        probe_suite="2026.12.1",
    )
    clean_html = reporter.generate_html(clean_result)
    clean_findings = check_report_html(clean_html)
    assert clean_findings == []
    assert should_block_report(clean_findings, strict_all=True) is False

    rich_result = ScanResult(
        config=ScanConfig(base_url="https://relay.example.com/v1", model="claude-opus-4-6"),
        findings=[
            Finding(
                Severity.CRITICAL,
                "鉴权失败",
                "/v1/models 返回 HTTP 401",
                "security",
                "Key 无效",
            ),
            Finding(
                Severity.HIGH,
                "System Prompt 被静默剥离或篡改",
                "响应缺少 [SYS-ACK-91]",
                "security",
                "中转可能静默丢弃 system 消息",
            ),
            Finding(
                Severity.MEDIUM,
                "疑似假流式 / 整包缓冲输出",
                "chunks=1 buffered_ratio=0.98",
                "performance",
                "代理缓冲整包输出",
            ),
            Finding(Severity.LOW, "模型名大小写重复", "['gpt-4o', 'GPT-4O']", "model"),
            Finding(
                Severity.INFO,
                "测试未完成（证据不足）: 长上下文",
                "HTTP 504: timeout",
                "incomplete",
                "网关超时",
            ),
        ],
        results=[
            _sample_chat_result("基础对话", "claude-opus-4-6", ok=True),
            _sample_chat_result(
                "流式响应",
                "claude-opus-4-6",
                ok=True,
                streaming=True,
                ttft_ms=120,
                stream_metrics={"chunk_count": 12, "tpot_ms": 22.5, "itl_p95_ms": 38.0},
            ),
            _sample_chat_result(
                "System指令生效",
                "claude-opus-4-6",
                ok=False,
                status=418,
                content="hi",
                error="missing marker",
            ),
            _sample_chat_result(
                "长上下文",
                "claude-opus-4-6",
                ok=False,
                status=504,
                content="",
                error="HTTP 504 timeout",
            ),
        ],
        models=[ModelInfo(id="claude-opus-4-6")],
        started_at="2026-12-06T06:00:00+00:00",
        duration_s=12.8,
        probe_suite="2026.12.1",
    )
    rich_html = reporter.generate_html(rich_result)
    rich_findings = check_report_html(rich_html)
    assert [f for f in rich_findings if f.severity == "error"] == []
    assert should_block_report(rich_findings, strict_all=True) is False


def test_real_multi_model_and_comparison_matrix_html_pass_self_check() -> None:
    """Multi-model comparison HTML report + serve comparison matrix UI produce 0 errors."""
    multi_result = ScanResult(
        config=ScanConfig(
            base_url="https://multi-relay.example.com/v1",
            model="claude-opus-4-6, gpt-4o, gemini-2.5-pro",
            compare=["gpt-4o", "gemini-2.5-pro"],
        ),
        findings=[
            Finding(
                Severity.HIGH,
                "Claude 模型自称 ChatGPT",
                "I am ChatGPT",
                "identity",
                "请求 Claude 却返回 ChatGPT",
                model_name="claude-opus-4-6",
            ),
            Finding(
                Severity.MEDIUM,
                "JSON 模式 Schema 校验失败",
                "字段 age 缺失或非整数",
                "quality",
                "缺少必填字段",
                model_name="gpt-4o",
            ),
            Finding(
                Severity.LOW,
                "延迟波动大",
                "延迟=[120,9600]ms",
                "performance",
                model_name="gemini-2.5-pro",
            ),
        ],
        results=[
            _sample_chat_result("基础对话", "claude-opus-4-6", ok=True),
            _sample_chat_result("对比:gpt-4o", "gpt-4o", ok=True),
            _sample_chat_result("对比:gemini-2.5-pro", "gemini-2.5-pro", ok=True),
        ],
        models=[
            ModelInfo(id="claude-opus-4-6"),
            ModelInfo(id="gpt-4o"),
            ModelInfo(id="gemini-2.5-pro"),
        ],
        started_at="2026-12-06T06:00:00+00:00",
        duration_s=18.2,
        probe_suite="2026.12.1",
    )
    multi_html = reporter.generate_html(multi_result)
    multi_findings = check_report_html(multi_html)
    assert multi_findings == []

    # Serve dashboard & multi-endpoint side-by-side comparison matrix page
    index_findings = check_report_html(serve._INDEX_HTML)
    assert index_findings == []


# ── CLI check-html subcommand & --check-html flag ───────────


def test_cli_check_html_pass_and_json_output(tmp_path: Path, capsys) -> None:
    result = ScanResult(
        config=ScanConfig(base_url="https://api.example.com", model="gpt-4o"),
        findings=[
            Finding(Severity.MEDIUM, "返回模型名 ≠ 请求模型", "请求=gpt-4o, 返回=mini", "identity")
        ],
        results=[_sample_chat_result()],
        models=[],
        started_at="2026-12-06T06:00:00+00:00",
        duration_s=1.0,
    )
    report_file = Path(reporter.save_report(result, str(tmp_path / "clean.html")))

    assert cli.main(["check-html", str(report_file)]) == 0
    out_text = capsys.readouterr().out
    assert "HTML 自检: 通过" in out_text

    assert cli.main(["check-html", str(report_file), "--json", "--strict"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["blocked"] is False
    assert payload["strict"] is True
    assert payload["rule_count"] == HTML_SELF_CHECK_RULE_COUNT
    assert payload["rule_groups"] == HTML_SELF_CHECK_GROUPS
    assert payload["error_count"] == 0
    assert payload["warning_count"] == 0
    assert payload["findings"] == []

    # Flag form `--check-html <path>` stays consistent with `--verify-bundle`
    assert cli.main(["--check-html", str(report_file), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True


def test_cli_check_html_warnings_strict_and_errors(tmp_path: Path, capsys) -> None:
    warn_file = tmp_path / "warn.html"
    warn_file.write_text(
        _minimal_valid_html(body=f"<main><h1>{'长' * 45}</h1></main>"),
        encoding="utf-8",
    )
    # Non-strict mode passes on warnings
    assert cli.main(["check-html", str(warn_file)]) == 0
    out = capsys.readouterr().out
    assert "HTML 自检: 通过" in out
    assert "[WARN][layout.header-width-budget]" in out
    assert "Fix:" in out

    # Strict mode blocks on warnings
    assert cli.main(["check-html", str(warn_file), "--strict"]) == 1
    out_strict = capsys.readouterr().out
    assert "HTML 自检: 阻断" in out_strict

    # Error HTML blocks in default mode (text + JSON output)
    err_file = tmp_path / "bad.html"
    err_file.write_text(
        _minimal_valid_html(body='<main><script src="https://cdn.evil/x.js"></script></main>'),
        encoding="utf-8",
    )
    assert cli.main(["check-html", str(err_file)]) == 1
    err_text = capsys.readouterr().out
    assert "HTML 自检: 阻断" in err_text
    assert "[ERROR][offline.remote-asset]" in err_text

    assert cli.main(["check-html", str(err_file), "--json"]) == 1
    err_payload = json.loads(capsys.readouterr().out)
    assert err_payload["ok"] is False
    assert err_payload["blocked"] is True
    assert err_payload["error_count"] == 1
    assert err_payload["findings"][0]["rule_id"] == "offline.remote-asset"

    # Invalid UTF-8 bytes decoded with U+FFFD trigger doc.mojibake error
    bad_utf8 = tmp_path / "bad_utf8.html"
    bad_utf8.write_bytes(
        b"<html><head><title>T</title></head><body><main>\xff</main></body></html>"
    )
    assert cli.main(["check-html", str(bad_utf8), "--json"]) == 1
    utf8_payload = json.loads(capsys.readouterr().out)
    assert any(f["rule_id"] == "doc.mojibake" for f in utf8_payload["findings"])


def test_cli_check_html_missing_file_and_missing_arg(tmp_path: Path, capsys) -> None:
    assert cli.main(["check-html", str(tmp_path / "nonexistent.html")]) == 14
    assert "HTML 报告无法读取" in capsys.readouterr().err

    with pytest.raises(SystemExit) as exc:
        cli.main(["check-html"])
    assert exc.value.code == 14
