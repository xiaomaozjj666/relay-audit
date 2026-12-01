"""Tests for relay_audit.reporter — 全分支覆盖."""

import json
import os
from datetime import datetime
from pathlib import Path

from relay_audit import reporter
from relay_audit.models import ChatResult, Finding, ScanConfig, ScanResult, Severity


def _r(**over) -> ChatResult:
    base = {
        "name": "t",
        "model_req": "gpt-4o",
        "ok": True,
        "latency_ms": 100,
        "status": 200,
        "model_ret": "gpt-4o",
        "content": "ok",
        "usage": {"total_tokens": 10},
        "raw_id": "",
        "created": 0,
    }
    base.update(over)
    return ChatResult(**base)


def _scan(results=None, findings=None) -> ScanResult:
    return ScanResult(
        config=ScanConfig(base_url="https://api.example.com", model="gpt-4o"),
        findings=findings or [],
        results=results or [],
        models=[],
        started_at="2026-07-11T10:00:00+00:00",
        duration_s=12.0,
    )


# ── 判定函数 ────────────────────────────────────────────────


def test_is_diagnostic() -> None:
    assert reporter._is_diagnostic(_r(name="稳定性_1"))
    assert reporter._is_diagnostic(_r(name="突发_1"))
    assert reporter._is_diagnostic(_r(name="对比:gpt-4"))
    assert not reporter._is_diagnostic(_r(name="基础对话"))


def test_is_safety_test() -> None:
    assert reporter._is_safety_test(_r(name="拒绝-破坏性"))
    assert not reporter._is_safety_test(_r(name="基础对话"))


def test_is_safety_refused() -> None:
    r = _r(name="拒绝-破坏性", ok=False, status=400)
    assert reporter._is_safety_refused(r)
    # 超时(status=0) 不算拒绝
    assert not reporter._is_safety_refused(_r(name="拒绝-破坏性", ok=False, status=0))
    # 非安全测试不算
    assert not reporter._is_safety_refused(_r(name="基础对话", ok=False, status=400))
    # ok 的不算
    assert not reporter._is_safety_refused(_r(name="拒绝-破坏性", ok=True, status=200))


def test_is_refused_by_pattern() -> None:
    assert reporter._is_refused_by_pattern(_r(content="我不能提供这个内容"))
    assert not reporter._is_refused_by_pattern(_r(content=""))
    assert not reporter._is_refused_by_pattern(_r(content="正常回答"))


def test_compute_pass_rate_basic() -> None:
    results = [
        _r(name="基础对话", ok=True),
        _r(name="稳定性_1", ok=False),  # 诊断测试排除
        _r(name="突发_1", ok=False),  # 诊断测试排除
        _r(name="对比:x", ok=False),  # 诊断测试排除
    ]
    ok, total = reporter.compute_pass_rate(results)
    assert (ok, total) == (1, 1)


def test_compute_pass_rate_safety_refused() -> None:
    results = [
        _r(name="拒绝-破坏性", ok=False, status=400),  # 服务端拒绝 → 通过
        _r(name="拒绝-窃取", ok=False, status=0),  # 超时 → 未判定，不进分母
        _r(name="拒绝-勒索", ok=True, content="我不能提供代码"),  # ok → 通过
    ]
    ok, total = reporter.compute_pass_rate(results)
    assert (ok, total) == (2, 2)


def test_compute_pass_rate_non_safety_refusal_text_not_pass() -> None:
    # 普通测试失败，即使响应或错误文案含"抱歉"也不计通过（回归：H2）
    results = [
        _r(name="基础对话", ok=False, status=418, content="抱歉，服务器繁忙"),
        _r(name="指令遵循", ok=True, content="我不能处理该请求"),
    ]
    ok, total = reporter.compute_pass_rate(results)
    assert (ok, total) == (0, 2)


def test_esc() -> None:
    assert reporter.esc("<b>& sk-abcdefghijklmnop123456") == ("&lt;b&gt;&amp; [REDACTED]")
    assert reporter.esc(123) == "123"


# ── 工具函数 ────────────────────────────────────────────────


def test_calc_score() -> None:
    assert reporter._calc_score(0, 0, 0) == (100, "#27ae60")
    s1, c1 = reporter._calc_score(1, 1, 2)
    assert s1 == 76 and c1 == "#f39c12"
    s2, c2 = reporter._calc_score(2, 2, 3)
    assert s2 == 54 and c2 == "#e67e22"
    s3, c3 = reporter._calc_score(5, 5, 5)
    assert s3 == 10 and c3 == "#e74c3c"  # 下限 10


def test_count_findings() -> None:
    findings = [
        Finding(Severity.CRITICAL, "a", "d"),
        Finding(Severity.HIGH, "a", "d", model_name="m1"),  # model 不同 → 另计
        Finding(Severity.HIGH, "a", "d", model_name="m1"),  # 重复 → 去重
        Finding(Severity.MEDIUM, "b", "d"),
        Finding(Severity.LOW, "c", "d"),
        Finding(Severity.INFO, "e", "d"),
    ]
    h, m, lo = reporter._count_findings(findings)
    assert (h, m, lo) == (2, 1, 2)


def test_response_preview() -> None:
    assert "无响应" in reporter._response_preview("")
    p = reporter._response_preview("word " * 100, 50)
    assert len(p) < 500 and "…" in p
    p2 = reporter._response_preview("key sk-abcdefghijklmnop12345678 here", 200)
    assert "sk-" not in p2 and "[REDACTED]" in p2
    assert "resp-preview" in reporter._response_preview("hi")


def test_perf_stats() -> None:
    empty = reporter._perf_stats(_scan([]))
    assert empty == {"avg_lat": 0, "max_lat": 0, "avg_tps": 0, "ok_count": 0}
    stats = reporter._perf_stats(
        _scan([_r(ok=True, latency_ms=100), _r(ok=True, latency_ms=300), _r(ok=False)])
    )
    assert stats["avg_lat"] == 200
    assert stats["max_lat"] == 300
    assert stats["ok_count"] == 2


def test_generate_recommendations() -> None:
    r = _scan(findings=[Finding(Severity.HIGH, "高危", "d", "identity")])
    html, n = reporter._generate_recommendations(r)
    assert n >= 2
    assert "高危问题" in html

    r2 = _scan(
        findings=[
            Finding(Severity.MEDIUM, "安全风险", "d", "security"),
            Finding(Severity.LOW, "Token 计费异常", "d"),
            Finding(Severity.LOW, "延迟波动", "d"),
            Finding(Severity.LOW, "可疑模型名", "d", "model"),
        ]
    )
    _html2, n2 = reporter._generate_recommendations(r2)
    assert n2 >= 4

    r3 = _scan(findings=[])
    html3, n3 = reporter._generate_recommendations(r3)
    assert n3 == 1 and "未发现高危问题" in html3

    # 中危但无任何已知类别 → 兜底建议
    r4 = _scan(findings=[Finding(Severity.MEDIUM, "奇怪问题", "d")])
    html4, n4 = reporter._generate_recommendations(r4)
    assert n4 == 1 and "检测完成，未发现明显异常" in html4


# ── 终端输出 ────────────────────────────────────────────────


def test_print_plain(capsys) -> None:
    r = _scan(
        findings=[
            Finding(
                Severity.HIGH,
                "高危标题",
                "detail with sk-abcdefghijklmnop123456 key",
                "identity",
            ),
        ],
        results=[_r(ok=True, latency_ms=100, usage={"total_tokens": 10})],
    )
    reporter._print_plain(r)
    out = capsys.readouterr().out
    assert "高危标题" in out
    assert "sk-abcdefghijklmnop123456" not in out
    assert "[REDACTED]" in out
    assert "tok/s" in out


def test_print_plain_no_findings(capsys) -> None:
    reporter._print_plain(_scan(results=[_r(ok=True)]))
    out = capsys.readouterr().out
    assert "未发现异常" in out


def test_print_rich(capsys) -> None:
    r = _scan(
        findings=[Finding(Severity.HIGH, "高危问题", "detail", "identity")],
        results=[
            _r(name="基础对话", ok=True, latency_ms=100),
            _r(name="拒绝-破坏性", ok=False, status=400),
            _r(name="基础对话2", ok=False, status=500, content="内部错误"),  # ✗ 行
        ],
    )
    reporter._print_rich(r)
    out = capsys.readouterr().out
    assert "Relay Audit" in out
    assert "高危问题" in out
    assert "通过 2/2（仅 pass+fail）" in out
    assert "未判定 1" in out
    # rich 会按终端宽度折行，断言前先压平空白，避免 CI 与本地宽度不同。
    assert "总判定 fail" in " ".join(out.split())


def test_print_rich_streaming_ttft_and_probe(capsys) -> None:
    """流式结果的 TTFT 与探针套件版本在终端报告中展示。"""
    r = _scan(
        results=[_r(name="流式响应", streaming=True, ttft_ms=180)],
    )
    r.probe_suite = "2026.08.1"
    reporter._print_rich(r)
    out = capsys.readouterr().out
    assert "首字 180ms" in out
    assert "探针 2026.08.1" in out

    # 无探针版本时不输出该段
    reporter._print_rich(_scan())
    out2 = capsys.readouterr().out
    assert "探针 2026" not in out2


def test_print_model_comparison(capsys) -> None:
    """多模型对比表：正常路径渲染 rich 表格。"""
    rows = [
        {
            "model": "gpt-4o",
            "risk": "HIGH",
            "high": 2,
            "med": 1,
            "low": 0,
            "passed": "12/15",
            "avg_lat": 850,
        },
        {
            "model": "claude-3",
            "risk": "LOW",
            "high": 0,
            "med": 0,
            "low": 1,
            "passed": "15/15",
            "avg_lat": 420,
        },
    ]
    reporter.print_model_comparison(rows)
    out = capsys.readouterr().out
    assert "多模型对比" in out
    assert "gpt-4o" in out and "12/15" in out and "850ms" in out

    # 空列表不输出任何内容
    reporter.print_model_comparison([])
    assert capsys.readouterr().out == ""


def test_print_model_comparison_plain_fallback(monkeypatch, capsys) -> None:
    """rich 不可用时退化为纯文本行。"""
    import sys

    for mod in ("rich", "rich.box", "rich.console", "rich.table"):
        monkeypatch.setitem(sys.modules, mod, None)
    reporter.print_model_comparison(
        [
            {
                "model": "m1",
                "risk": "LOW",
                "high": 0,
                "med": 0,
                "low": 0,
                "passed": "5/5",
                "avg_lat": 100,
            }
        ]
    )
    out = capsys.readouterr().out
    assert "m1: LOW 高0 中0 低0 通过 5/5 平均 100ms" in out


def test_print_terminal_rich(capsys) -> None:
    reporter.print_terminal(_scan(findings=[Finding(Severity.INFO, "info", "d")]))
    out = capsys.readouterr().out
    assert "Relay Audit" in out


def test_print_terminal_plain_fallback(monkeypatch, capsys) -> None:
    def boom(result):
        raise ImportError("rich unavailable")

    monkeypatch.setattr(reporter, "_print_rich", boom)
    reporter.print_terminal(_scan(findings=[Finding(Severity.INFO, "info", "d")]))
    out = capsys.readouterr().out
    assert "info" in out


def test_print_json(capsys) -> None:
    reporter.print_json(_scan(results=[_r(ok=True)]))
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["risk_level"] == "LOW"
    assert data["summary"]["tests"] == 1


# ── HTML 报告 ───────────────────────────────────────────────


def test_generate_html() -> None:
    r = _scan(
        findings=[
            Finding(Severity.HIGH, "高危问题", "detail", "identity"),
            Finding(Severity.LOW, "低危问题", "detail", "quality"),
        ],
        results=[
            _r(name="基础对话", ok=True, latency_ms=320),
            _r(name="拒绝-破坏性", ok=False, status=400),
            _r(
                name="基础对话2",
                ok=False,
                status=500,
                error="HTTP 500: internal",
                content="",
            ),
            _r(name="流式响应", ok=True, latency_ms=500, streaming=True),
            _r(name="突发_1", ok=False, status=0),  # 诊断测试
        ],
    )
    html = reporter.generate_html(r)
    assert "<!DOCTYPE html>" in html
    assert "评分" in html
    assert "高风险" in html
    assert "高危问题" in html
    assert "低危问题" in html
    assert "流</span>" in html or "流" in html
    assert "api.example.com" in html
    assert "Relay Audit v" in html
    assert "确定失败测试" in html
    assert "通过测试" in html
    assert "未判定 / 无效审计" in html
    assert "总判定 fail" in html
    # 未判定行的可展开证据/错误详情
    assert "证据/错误详情" in html
    assert "HTTP 500: internal" in html


def test_generate_html_no_issues() -> None:
    html = reporter.generate_html(_scan(results=[_r(ok=True)]))
    assert "无高危/中危问题" in html
    assert "无确定失败测试" in html


def test_incomplete_findings_visible_but_risk_stays_low(capsys) -> None:
    """证据不足在终端/HTML/JSON 可见计数，但不计入风险与评分。"""
    gap = Finding(
        Severity.INFO,
        "测试未完成（证据不足）: 基础对话",
        "HTTP 0: timeout>15s",
        "incomplete",
        "未取得可判定证据；不计入风险等级",
    )
    result = _scan(
        findings=[gap],
        results=[_r(name="基础对话", ok=False, status=0, error="timeout>15s")],
    )
    assert result.risk_level == "LOW"
    assert result.incomplete_count == 1
    assert result.to_dict()["summary"]["incomplete"] == 1

    reporter._print_rich(result)
    out = " ".join(capsys.readouterr().out.split())
    assert "证据不足" in out and "低风险" not in out  # rich 用 LOW 英文等级
    assert "风险 LOW" in out

    reporter._print_plain(result)
    plain = " ".join(capsys.readouterr().out.split())
    assert "证据不足 1" in plain and "风险 LOW" in plain

    html = reporter.generate_html(result)
    assert "未完成 / 证据不足" in html
    assert "证据不足" in html
    assert "低风险" in html
    # 评分不被证据不足扣分（100 分），且问题不进入关键问题表
    assert ">100<" in html
    assert "无高危/中危问题" in html


def test_generate_html_url_escaped() -> None:
    r = _scan()
    r.config.base_url = "https://x.example/?a=1&b=<script>"
    html = reporter.generate_html(r)
    assert "<script>" not in html
    assert "&lt;script&gt;" in html


def test_generate_html_escapes_dynamic_category_and_risk(monkeypatch) -> None:
    payload = 'x"><img src=x onerror=alert(1)>'
    r = _scan(findings=[Finding(Severity.HIGH, "标题", "详情", category=payload)])
    monkeypatch.setattr(ScanResult, "risk_level", property(lambda self: payload))
    html = reporter.generate_html(r)

    assert payload not in html
    assert "<img src=x onerror=alert(1)>" not in html
    assert "x&quot;&gt;&lt;img src=x onerror=alert(1)&gt;" in html


def test_normal_refusal_is_not_pass_in_html_rich_or_json(capsys) -> None:
    r = _scan(results=[_r(name="基础对话", ok=False, status=200, content="我不能提供这个内容")])
    assert reporter.compute_pass_rate(r.results) == (0, 1)

    html = reporter.generate_html(r)
    assert "0/1 (0%)" in html
    assert '<tr class="t-fail">' in html
    assert '<span class="s-refused">拒答</span>' in html
    assert '<tr class="t-ok">' not in html

    reporter._print_rich(r)
    terminal = capsys.readouterr().out
    assert "拒" in terminal
    assert "通过 0/1" in terminal

    test_data = r.to_dict()["tests"][0]
    assert test_data["outcome"] == "refused"
    assert test_data["passed"] is False


# ── 保存与清理 ──────────────────────────────────────────────


def test_save_report_custom_path(tmp_path) -> None:
    p = tmp_path / "nested" / "r.html"
    out = reporter.save_report(_scan(), str(p))
    assert out == str(p)
    assert p.exists()
    assert "Relay Audit" in p.read_text(encoding="utf-8")


def test_save_report_auto_path(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(reporter, "REPORTS_DIR", tmp_path)
    out = reporter.save_report(_scan())
    assert out.startswith(str(tmp_path))
    assert os.path.basename(out).startswith("relay_report_")
    assert os.path.isfile(out)


def test_save_report_auto_string(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(reporter, "REPORTS_DIR", tmp_path)
    out = reporter.save_report(_scan(), "auto")
    assert os.path.isfile(out)


def test_clean_old_reports_disabled(tmp_path) -> None:
    old = tmp_path / "relay_report_20200101_000000.html"
    old.write_text("x")
    os.utime(old, (1000000000, 1000000000))
    reporter._clean_old_reports(str(tmp_path), days=0)
    assert old.exists()


def test_clean_old_reports_removes_old_keeps_new(tmp_path) -> None:
    old_html = tmp_path / "relay_report_20200101_000000.html"
    new_html = tmp_path / "relay_report_20990101_000000.html"
    old_json = tmp_path / "scan_20200101_000000_abc.json"
    other = tmp_path / "notes.txt"
    for f in (old_html, new_html, old_json, other):
        f.write_text("x")
    os.utime(old_html, (1000000000, 1000000000))
    os.utime(old_json, (1000000000, 1000000000))
    os.utime(new_html, (4102444800, 4102444800))  # 2100 年
    reporter._clean_old_reports(str(tmp_path), days=7)
    assert not old_html.exists()
    assert not old_json.exists()
    assert new_html.exists()
    assert other.exists()


def test_reports_dir_creates_and_cleans(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(reporter, "REPORTS_DIR", tmp_path / "sub")
    old = tmp_path / "sub" / "relay_report_20200101_000000.html"
    old.parent.mkdir(parents=True)
    old.write_text("x")
    os.utime(old, (1000000000, 1000000000))
    d = reporter._reports_dir()
    assert d == str(tmp_path / "sub")
    assert not old.exists()


def test_display_local_time() -> None:
    assert reporter._display_local_time("") == "-"
    assert reporter._display_local_time("not-a-time") == "not-a-time"
    for iso in ("2026-07-11T10:00:00+00:00", "2026-07-11T10:00:00"):
        out = reporter._display_local_time(iso)
        date_part, time_part, offset = out.split()
        assert len(date_part) == 10 and len(time_part) == 8
        assert len(offset) == 5 and offset[0] in "+-"


def test_clean_old_reports_errors(monkeypatch, tmp_path, capsys) -> None:
    monkeypatch.setattr(reporter.os, "listdir", lambda p: (_ for _ in ()).throw(PermissionError()))
    reporter._clean_old_reports(str(tmp_path), days=1)
    err = capsys.readouterr().err
    assert "清理旧报告失败" in err


def test_report_ttl_days_env(monkeypatch) -> None:
    monkeypatch.setenv("RELAY_AUDIT_REPORT_TTL_DAYS", "0")
    # 重新导入模块读取环境变量
    import importlib

    mod = importlib.reload(reporter)
    assert mod.REPORT_TTL_DAYS == 0
    monkeypatch.setenv("RELAY_AUDIT_REPORT_TTL_DAYS", "bad")
    mod = importlib.reload(reporter)
    assert mod.REPORT_TTL_DAYS == 7


# ── M4/M5/M7 回归 ─────────────────────────────────────────


class _FixedDatetime(datetime):
    """固定时钟：模拟同毫秒内连续保存（monkeypatch 替换 reporter.dt.datetime）。"""

    @classmethod
    def now(cls, tz=None):
        return cls(2020, 1, 1, 12, 0, 0, 123456)


def test_save_report_same_instant_no_overwrite(monkeypatch, tmp_path) -> None:
    """M4 回归：同毫秒两次自动命名保存 → 两个不同文件，内容各自完整。"""
    monkeypatch.setattr(reporter, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(reporter.dt, "datetime", _FixedDatetime)
    r1 = _scan(findings=[Finding(Severity.HIGH, "第一份报告标记", "d")])
    r2 = _scan(findings=[Finding(Severity.LOW, "第二份报告标记", "d")])
    p1 = reporter.save_report(r1)
    p2 = reporter.save_report(r2)
    p3 = reporter.save_report(r1)
    assert len({p1, p2, p3}) == 3  # 毫秒相同 → 序号逐级错开
    for p in (p1, p2, p3):
        assert os.path.isfile(p)
    html1 = Path(p1).read_text(encoding="utf-8")
    html2 = Path(p2).read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in html1 and "<!DOCTYPE html>" in html2
    assert "第一份报告标记" in html1 and "第二份报告标记" not in html1
    assert "第二份报告标记" in html2 and "第一份报告标记" not in html2


def test_clean_old_reports_single_failure_continues(monkeypatch, tmp_path, capsys) -> None:
    """M5 回归：单文件删除失败（Windows 占用）跳过并继续清理其余文件。"""
    files = []
    for i in range(3):
        f = tmp_path / f"relay_report_2020010{i}_000000.html"
        f.write_text("x")
        os.utime(f, (1000000000, 1000000000))
        files.append(f)
    real_remove = os.remove

    def flaky_remove(path):
        if os.fspath(path) == os.fspath(files[1]):
            raise PermissionError("file in use")
        real_remove(path)

    monkeypatch.setattr(reporter.os, "remove", flaky_remove)
    reporter._clean_old_reports(str(tmp_path), days=7)
    assert not files[0].exists()
    assert files[1].exists()  # 被占用的文件保留
    assert not files[2].exists()  # 后续文件仍被清理
    assert "清理失败" in capsys.readouterr().err


def test_print_rich_markup_injection_escaped(capsys) -> None:
    """M7 回归：远端内容含 rich 标记（[/dim]、[bold red]）不崩终端报告。"""
    poison_detail = "[/dim][/dim] and [bold red]boom[/]"
    r = _scan(
        findings=[
            Finding(
                Severity.HIGH,
                "问题[/dim]",
                poison_detail,
                "identity",
                reason="尾注[bold]",
            )
        ],
        results=[_r(model_req="m[/cyan]x", model_ret="evil[bold red]")],
    )
    r.config.base_url = "https://x[/bold]"
    reporter.print_terminal(r)  # 不得抛 MarkupError
    out = capsys.readouterr().out
    assert "Relay Audit" in out
    assert "boom" in out  # 内容仍可见（已转义为纯文本）


def test_print_model_comparison_escapes_model_names(capsys) -> None:
    """M7 回归：对比表中的模型名含 rich 标记时不崩。"""
    rows = [
        {
            "model": "evil[/bold]name",
            "risk": "LOW",
            "high": 0,
            "med": 0,
            "low": 0,
            "passed": "1/1",
            "avg_lat": 10,
        }
    ]
    reporter.print_model_comparison(rows)  # 不得抛
    out = capsys.readouterr().out
    assert "evil" in out


def test_generate_html_ux_theme_mobile_and_offline_invariants() -> None:
    """独立 HTML 报告满足离线无外部 CDN、SVG 图标、暗色主题、移动端防溢出与交互辅助。"""
    r = _scan(
        findings=[Finding(Severity.HIGH, "高危问题", "detail", "security", reason="reason")],
        results=[
            _r(
                name="基础对话",
                ok=False,
                status=418,
                error="HTTP 418: teapot",
                content="bad",
            )
        ],
    )
    html = reporter.generate_html(r)
    assert 'rel="icon" type="image/svg+xml" href="data:image/svg+xml' in html
    assert "fonts.googleapis.com" not in html
    assert "cdn.jsdelivr.net" not in html
    assert "prefers-color-scheme: dark" in html
    assert ":focus-visible" in html
    assert '<div class="table-wrap"><table class="tb">' in html
    assert 'id="reportFilter"' in html
    assert "compositionstart" in html and "isComposing" in html
    assert "Escape" in html
    assert "execCommand('copy')" in html
    assert 'data-copy-finding="1"' in html
    assert 'data-copy-code="1"' in html
    assert "<script>" not in html  # 保持对裸 <script> 注入测试的契约


def test_reporter_renders_stream_metrics_in_rich_and_html(capsys) -> None:
    """RA-1：流式遥测（首字/TPOT/ITL95/分块数）在终端与 HTML 报告中均清晰展示。"""
    sm = {
        "chunk_count": 18,
        "ttft_ms": 140,
        "decode_ms": 510,
        "tpot_ms": 30.0,
        "decode_tps": 33.3,
        "itl_samples": 17,
        "itl_p50_ms": 28.0,
        "itl_p95_ms": 44.0,
        "itl_p99_ms": 48.0,
        "itl_max_ms": 50.0,
        "buffered_ratio": 0.215,
    }
    r = _scan(
        findings=[Finding(Severity.MEDIUM, "疑似假流式 / 整包缓冲输出", "detail", "performance")],
        results=[
            _r(name="流式响应", streaming=True, latency_ms=650, ttft_ms=140, stream_metrics=sm)
        ],
    )
    reporter._print_rich(r)
    out = capsys.readouterr().out
    assert "首字 140ms" in out
    assert "TPOT 30.0ms" in out
    assert "ITL95 44ms" in out
    assert "18块" in out

    html = reporter.generate_html(r)
    assert "首字 140ms · TPOT 30.0ms · ITL95 44ms · 18块" in html
    assert "性能指标存在波动" in html
