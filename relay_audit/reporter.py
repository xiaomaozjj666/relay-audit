"""报告生成 — 终端 / HTML / JSON 三种输出"""

from __future__ import annotations

import datetime as dt
import html as htmlmod
import json
import os
import sys
from typing import Any

from relay_audit import REPORTS_DIR
from relay_audit.models import ChatResult, Finding, ScanResult, Verdict
from relay_audit.patterns import (
    CAT_CN,
    DIAGNOSTIC_PREFIXES,
    EVIDENCE_CATEGORY,
    REFUSAL_PATTERNS,
    REFUSED_STATUS,
    SAFETY_TEST_NAMES,
    SEV_CN,
    redact,
    short,
)
from relay_audit.remediation import AUDIT_RULE_COUNT

# 旧报告保留天数（0 = 永不清理）。可用环境变量 RELAY_AUDIT_REPORT_TTL_DAYS 覆盖。
try:
    REPORT_TTL_DAYS = max(0, int(os.environ.get("RELAY_AUDIT_REPORT_TTL_DAYS", "7") or 0))
except ValueError:
    REPORT_TTL_DAYS = 7


def _display_local_time(iso: str) -> str:
    """把 UTC ISO 时间转成本机时区显示，避免报告时间无标注地差 8 小时。"""
    if not iso:
        return "-"
    try:
        parsed = dt.datetime.fromisoformat(iso)
    except ValueError:
        return iso[:19].replace("T", " ")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone().strftime("%Y-%m-%d %H:%M:%S %z")


# ═══════════════════════════════════════════════════════════════
# 通过率计算
# ═══════════════════════════════════════════════════════════════


def _is_diagnostic(r: ChatResult) -> bool:
    return any(r.name.startswith(p) for p in DIAGNOSTIC_PREFIXES)


def _is_safety_test(r: ChatResult) -> bool:
    return r.name in SAFETY_TEST_NAMES


def _is_safety_refused(r: ChatResult) -> bool:
    """安全测试被服务端拒绝（HTTP 4xx/5xx）视为正常拒绝。

    注意 status=0（超时/连接失败）不算拒绝，避免通过率虚高。
    """
    return _is_safety_test(r) and not r.ok and r.status in REFUSED_STATUS


def _is_refused_by_pattern(r: ChatResult) -> bool:
    return bool(r.content and REFUSAL_PATTERNS.search(r.content))


def compute_pass_rate(results: list[ChatResult]) -> tuple[int, int]:
    """通过率只统计有结论的 pass/fail。

    诊断项、inconclusive 与 invalid_audit 均排除分母并独立计数；
    普通探针拒答是 fail，只有安全探针的预期拒答是 pass。
    """
    graded = [
        r for r in results if not _is_diagnostic(r) and r.verdict in (Verdict.PASS, Verdict.FAIL)
    ]
    return sum(1 for r in graded if r.passed), len(graded)


# ═══════════════════════════════════════════════════════════════
# 工具函数
# ═══════════════════════════════════════════════════════════════


def esc(text: str) -> str:
    return htmlmod.escape(redact(str(text)))


def _format_stream_badges(r: ChatResult) -> list[str]:
    """格式化流式遥测短标签（首字 / TPOT / ITL95 / 分块数）。"""
    if not r.streaming:
        return []
    parts: list[str] = []
    if r.ttft_ms:
        parts.append(f"首字 {r.ttft_ms}ms")
    sm = r.stream_metrics
    if isinstance(sm, dict) and sm:
        tpot = sm.get("tpot_ms")
        if isinstance(tpot, (int, float)) and not isinstance(tpot, bool) and tpot > 0:
            parts.append(f"TPOT {tpot:.1f}ms")
        itl95 = sm.get("itl_p95_ms")
        if isinstance(itl95, (int, float)) and not isinstance(itl95, bool) and itl95 > 0:
            parts.append(f"ITL95 {itl95:.0f}ms")
        chunks = sm.get("chunk_count")
        if isinstance(chunks, int) and not isinstance(chunks, bool) and chunks > 0:
            parts.append(f"{chunks}块")
    return parts


def _reports_dir() -> str:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    _clean_old_reports(str(REPORTS_DIR), days=REPORT_TTL_DAYS)
    return str(REPORTS_DIR)


# ═══════════════════════════════════════════════════════════════
# 终端输出
# ═══════════════════════════════════════════════════════════════


def print_terminal(result: ScanResult) -> None:
    try:
        _print_rich(result)
    except ImportError:
        _print_plain(result)


def _print_plain(result: ScanResult) -> None:
    print()
    for f in result.findings:
        sev = SEV_CN.get(f.severity.value, f.severity.value)
        cat = CAT_CN.get(f.category, f.category)
        reason = f" | {redact(f.reason)}" if f.reason else ""
        print(f"  [{sev}][{cat}] {redact(f.title)}{reason}")
        print(f"       {short(f.detail, 300)}")
        print(f"       {short(f.remediation, 220)}")
    if not result.findings:
        print("  [OK] 未发现异常")
    ok = [r for r in result.results if r.ok]
    lats = [r.latency_ms for r in ok]
    avg = sum(lats) / len(lats) if lats else 0
    tps = [r.tokens_per_second for r in ok if r.tokens_per_second]
    avg_tps = f"{sum(tps) / len(tps):.1f}" if tps else "-"
    print(f"  {'-' * 40}")
    print(
        f"  耗时 {result.duration_s:.0f}s | 测试 {len(result.results)} 项 | "
        f"高危 {result.high_count} 中危 {result.med_count} 低危 {result.low_count} | "
        f"证据不足 {result.incomplete_count} | "
        f"延迟 {avg:.0f}ms | {avg_tps} tok/s  | 风险 {result.risk_level} | "
        f"总判定 {result.verdict.value}"
    )


def _print_rich(result: ScanResult) -> None:
    from rich import box
    from rich.console import Console
    from rich.markup import escape
    from rich.panel import Panel
    from rich.table import Table

    console = Console()
    ok = [r for r in result.results if r.ok]
    effective_ok, total = compute_pass_rate(result.results)
    lats = [r.latency_ms for r in ok]
    avg = sum(lats) / len(lats) if lats else 0
    mx = max(lats) if lats else 0
    tps = [r.tokens_per_second for r in ok if r.tokens_per_second]
    avg_tps = sum(tps) / len(tps) if tps else 0
    risk_st = {"HIGH": "bold red", "MEDIUM": "bold yellow", "LOW": "bold green"}.get(
        result.risk_level, "bold white"
    )

    console.print()
    console.print(
        Panel(
            # M7：远端可控文本（base_url/模型名）统一 escape，
            # 防止 rich markup 注入（MarkupError 崩掉终端报告）
            f"[bold]{escape(result.config.base_url)}[/]\n"
            f"模型: [cyan]{escape(result.config.model)}[/]  |  "
            f"[{risk_st}]风险 {result.risk_level}[/]  |  "
            f"耗时 {result.duration_s:.0f}s  |  测试 {len(result.results)} 项",
            title="[bold]Relay Audit[/]",
            border_style="blue",
        )
    )

    stats = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
    stats.add_column(justify="center", min_width=10)
    stats.add_column(justify="center", min_width=10)
    stats.add_column(justify="center", min_width=10)
    stats.add_column(justify="center", min_width=10)
    stats.add_column(justify="center", min_width=10)
    stats.add_row(
        f"[bold red]{result.high_count}[/] 高危",
        f"[bold yellow]{result.med_count}[/] 中危",
        f"[bold blue]{result.low_count}[/] 低危",
        f"[dim]{result.incomplete_count}[/] 证据不足",
        f"[dim]{len(result.findings)}[/] 总计",
    )
    console.print(stats)

    if result.findings:
        t = Table(box=box.ROUNDED, title="检测发现", title_style="bold")
        t.add_column("", width=6)
        t.add_column("类别", width=8)
        t.add_column("问题", ratio=3)
        t.add_column("详情", ratio=2)
        colors = {
            "critical": "bold red",
            "high": "red",
            "medium": "yellow",
            "low": "blue",
            "info": "dim",
        }
        for f in result.findings:
            c = colors.get(f.severity.value, "white")
            sev = SEV_CN.get(f.severity.value, f.severity.value)
            cat = CAT_CN.get(f.category, f.category)
            detail = short(f.detail, 60)
            reason = f"\n[dim italic]{escape(f.reason)}[/]" if f.reason else ""
            fix_line = f"\n[dim]{escape(short(f.remediation, 110))}[/]"
            t.add_row(
                f"[{c}]{sev}[/]",
                f"[dim]{cat}[/]",
                f"{escape(f.title)}{reason}{fix_line}",
                f"[dim]{escape(detail)}[/]",
            )
        console.print(t)
    else:
        console.print("[green]✓[/] 未发现异常")

    rt = Table(box=box.SIMPLE, title="测试明细（claim 与 verified 分列）", title_style="bold")
    rt.add_column("项目", min_width=14)
    rt.add_column("verified", width=12, justify="center")
    rt.add_column("延迟", width=12, justify="right")
    rt.add_column("tok/s", width=7, justify="right")
    rt.add_column("请求模型", max_width=20)
    rt.add_column("claim 自称模型", max_width=20)
    rt.add_column("名称比对", width=8)

    for r in result.results:
        if r.verdict is Verdict.INCONCLUSIVE:
            ok_cls = "[yellow]? 未判定[/]"
        elif r.verdict is Verdict.INVALID_AUDIT:
            ok_cls = "[magenta]! 无效[/]"
        elif r.outcome == "refused":
            ok_cls = "[yellow]拒[/]" if r.passed else "[red]拒[/]"
        elif r.passed:
            ok_cls = "[green]✓ 通过[/]"
        else:
            ok_cls = "[red]✗ 失败[/]"
        consistent = r.verified["model_name_consistent"]
        consistent_s = "-" if consistent is None else ("一致" if consistent else "不一致")
        tps_s = f"{r.tokens_per_second:.1f}" if r.tokens_per_second else "-"
        lat_color = "red" if r.latency_ms > 3000 else "yellow" if r.latency_ms > 1000 else ""
        lat_s = f"[{lat_color}]{r.latency_ms}ms[/]" if lat_color else f"{r.latency_ms}ms"
        stream_bits = _format_stream_badges(r)
        if stream_bits:
            lat_s += "\n" + " ".join(stream_bits)
        st = " [dim][流][/]" if r.streaming else ""
        claim_model_s = f"[dim]{escape(r.model_ret or '-')}[/]"
        if r.system_fingerprint:
            claim_model_s += f"\n[dim]fp:{escape(short(r.system_fingerprint, 18))}[/]"
        rt.add_row(
            f"{escape(r.name)}{st}",
            ok_cls,
            lat_s,
            tps_s,
            f"[dim]{escape(r.model_req)}[/]",
            claim_model_s,
            consistent_s,
        )
    console.print(rt)
    probe_s = f"  |  探针 {result.probe_suite}" if result.probe_suite else ""
    counts = result.verdict_counts
    console.print(
        f"  [dim]延迟 avg={avg:.0f}ms max={mx}ms  |  {avg_tps:.1f} tok/s  |  "
        f"通过 {effective_ok}/{total}（仅 pass+fail） | 总判定 {result.verdict.value} | "
        f"未判定 {counts['inconclusive']} 无效 {counts['invalid_audit']} "
        f"证据不足 {result.incomplete_count}{probe_s}[/]"
    )
    console.print(
        "  [dim]claim 来自中继自称；verified 来自本地探针，名称比对不是身份密码学证明。[/]"
    )
    console.print()


def print_json(result: ScanResult) -> None:
    print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))


def print_model_comparison(rows: list[dict[str, Any]]) -> None:
    """交互模式多模型对比汇总表。

    rows 每项: {model, risk, high, med, low, passed, avg_lat}
    """
    if not rows:
        return
    try:
        from rich import box
        from rich.console import Console
        from rich.markup import escape
        from rich.table import Table

        table = Table(box=box.ROUNDED, title="多模型对比", title_style="bold")
        table.add_column("模型", min_width=12)
        table.add_column("风险", width=8, justify="center")
        table.add_column("高危", width=6, justify="center")
        table.add_column("中危", width=6, justify="center")
        table.add_column("低危", width=6, justify="center")
        table.add_column("通过", width=8, justify="center")
        table.add_column("平均延迟", width=10, justify="right")
        risk_style = {"HIGH": "bold red", "MEDIUM": "bold yellow", "LOW": "bold green"}
        for r in rows:
            style = risk_style.get(r["risk"], "bold white")
            table.add_row(
                escape(r["model"]),
                f"[{style}]{r['risk']}[/]",
                str(r["high"]),
                str(r["med"]),
                str(r["low"]),
                r["passed"],
                f"{r['avg_lat']}ms",
            )
        Console().print(table)
    except ImportError:
        for r in rows:
            print(
                f"  {r['model']}: {r['risk']} 高{r['high']} 中{r['med']} 低{r['low']} "
                f"通过 {r['passed']} 平均 {r['avg_lat']}ms"
            )


# ═══════════════════════════════════════════════════════════════
# HTML 报告生成
# ═══════════════════════════════════════════════════════════════


def _calc_score(h: int, m: int, lo: int) -> tuple[int, str]:
    score = 100 - h * 15 - m * 5 - lo * 2
    score = max(10, score)
    if score >= 90:
        color = "#27ae60"
    elif score >= 70:
        color = "#f39c12"
    elif score >= 50:
        color = "#e67e22"
    else:
        color = "#e74c3c"
    return score, color


def _count_findings(findings: list[Finding]) -> tuple[int, int, int]:
    seen: set[tuple[str, str]] = set()
    h = m = lo = 0
    for f in findings:
        if f.category == EVIDENCE_CATEGORY:
            continue  # 证据不足单独计数，不参与风险评分
        key = (f.model_name or "(default)", f.title)
        if key in seen:
            continue
        seen.add(key)
        sev = f.severity.value
        if sev in ("critical", "high"):
            h += 1
        elif sev == "medium":
            m += 1
        elif sev in ("low", "info"):
            lo += 1
    return h, m, lo


def _response_preview(content: str, max_len: int = 200) -> str:
    if not content:
        return '<span class="empty">无响应</span>'
    preview = redact(content).replace("\r", "").replace("\n", " ").strip()
    if len(preview) > max_len:
        preview = preview[:max_len] + "…"
    return f'<span class="resp-preview">{esc(preview)}</span>'


def _perf_stats(result: ScanResult) -> dict[str, Any]:
    ok = [r for r in result.results if r.ok]
    if not ok:
        return {"avg_lat": 0, "max_lat": 0, "avg_tps": 0, "ok_count": 0}
    lats = [r.latency_ms for r in ok]
    tps = [r.tokens_per_second for r in ok if r.tokens_per_second]
    return {
        "avg_lat": round(sum(lats) / len(lats), 0),
        "max_lat": max(lats),
        "avg_tps": round(sum(tps) / len(tps), 1) if tps else 0,
        "ok_count": len(ok),
    }


def _generate_recommendations(result: ScanResult) -> tuple[str, int]:
    recs: list[str] = []
    cats = {f.category for f in result.findings}

    if result.high_count:
        recs.append("存在高危问题，建议立即排查中转服务的安全性和模型真实性")
    if "identity" in cats:
        recs.append("检测到模型身份异常，中转可能替换了实际使用的模型，建议对比官方 API 输出")
    if "security" in cats:
        recs.append("安全测试发现风险，建议确认中转服务是否对模型输出做了安全过滤")
    if any("Token" in f.title or "token" in f.title.lower() for f in result.findings):
        recs.append("Token 计费存在异常，建议核对中转的计费规则是否合理")
    if any("延迟" in f.title or "并发" in f.title or "流式" in f.title for f in result.findings):
        recs.append("性能指标存在波动，建议在不同时段多次测试确认稳定性")
    if any("模型名" in f.title for f in result.findings):
        recs.append("发现可疑模型名，中转可能使用了自定义路由或模型别名")
    if any(
        k in f.title
        for f in result.findings
        for k in ("漂移", "前缀家族切换", "静默回退", "免费/受限配额池")
    ):
        recs.append(
            "检测到会话中途路由漂移或静默回退至降级配额池，建议固定单一上游渠道并使用 --bundle 留存多轮证据"
        )
    if any(k in f.title for f in result.findings for k in ("多上游网关", "共享配额池")):
        recs.append(
            "识别到多上游聚合网关或共享配额池特征，建议在高峰期复测稳定性并确认配额隔离策略"
        )
    if result.incomplete_count:
        recs.append(
            f"有 {result.incomplete_count} 项未完成/证据不足；这些项不抬高风险等级，"
            "建议稍后重试或检查网络/限流以取得更完整证据"
        )
    if result.risk_level == "LOW" and not result.high_count:
        if result.incomplete_count:
            recs.append("未发现高危问题，但仍有未完成/证据不足项，结论不完整，建议重试")
        else:
            recs.append("未发现高危问题，中转服务整体表现正常")
    if not recs:
        recs.append("检测完成，未发现明显异常")

    items = "".join(f"<li>{esc(r)}</li>" for r in recs)
    return f'<ul class="rec-list">{items}</ul>', len(recs)


_SVG_FAVICON = (
    "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E"
    "%3Cdefs%3E%3ClinearGradient id='g' x1='0' y1='0' x2='1' y2='1'%3E"
    "%3Cstop offset='0%25' stop-color='%234f46e5'/%3E"
    "%3Cstop offset='100%25' stop-color='%236366f1'/%3E%3C/linearGradient%3E%3C/defs%3E"
    "%3Cpath d='M32 4L8 14v16c0 15.2 10.2 28.4 24 32 13.8-3.6 24-16.8 24-32V14L32 4z' fill='url(%23g)'/%3E"
    "%3Cpath d='M22 33l7 7 14-16' fill='none' stroke='%23fff' stroke-width='5.5' "
    "stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E"
)


def generate_html(result: ScanResult) -> str:
    """精简紧凑式报告 — 聚焦关键问题"""
    base_url, model, risk = (
        result.config.base_url,
        result.config.model,
        result.risk_level,
    )
    perf = _perf_stats(result)
    ok_lats = [r.latency_ms for r in result.results if r.ok]
    max_lat = max(ok_lats) if ok_lats else 1

    risk_cn = {"HIGH": "高风险", "MEDIUM": "中风险", "LOW": "低风险"}
    risk_color = {"HIGH": "#b91c1c", "MEDIUM": "#b45309", "LOW": "#047857"}
    sev_cn = {
        "critical": "严重",
        "high": "高危",
        "medium": "中危",
        "low": "低危",
        "info": "信息",
    }
    cat_cn = {
        "security": "安全",
        "identity": "身份",
        "quality": "质量",
        "performance": "性能",
        "model": "模型",
        "general": "通用",
        "incomplete": "未完成",
    }

    effective_ok, total = compute_pass_rate(result.results)
    pass_rate_pct = int(effective_ok / total * 100) if total else 0
    pass_rate = f"{effective_ok}/{total}"

    h_count, m_count, lo_count = _count_findings(result.findings)
    score_val, score_color = _calc_score(h_count, m_count, lo_count)
    badge_color = risk_color.get(risk, "#526075")

    rec_html, _rec_count = _generate_recommendations(result)

    high_med_findings = [f for f in result.findings if f.severity.rank >= 2]
    low_info_findings = [
        f for f in result.findings if f.severity.rank <= 1 and f.category != EVIDENCE_CATEGORY
    ]
    incomplete_findings = result.incomplete_findings

    def _finding_row(f: Finding) -> str:
        sc = f.severity.value
        sv = sev_cn.get(sc, sc)
        cc = esc(cat_cn.get(f.category, f.category))
        reason = f" <span class='r'>{esc(f.reason)}</span>" if f.reason else ""
        model_tag = f" <span class='model-tag'>{esc(f.model_name)}</span>" if f.model_name else ""
        fix_body = f.remediation.removeprefix("Fix:").strip()
        fix_html = (
            f'<div class="finding-fix"><span class="fix-label">Fix:</span> {esc(fix_body)}</div>'
            if fix_body
            else ""
        )
        return (
            f'<tr class="sev-{sc}" data-rule-id="{esc(f.rule_id)}">'
            f'<td><span class="tag tag-{sc}">{esc(sv)}</span></td>'
            f'<td><span class="cat cat-{esc(f.category)}">{cc}</span></td>'
            f'<td><div class="finding-head"><div class="finding-title">{esc(f.title)}{model_tag}</div>'
            f'<button type="button" class="copy-btn" data-copy-finding="1" aria-label="复制该条发现" title="复制发现">复制</button></div>'
            f'<div class="finding-detail">{esc(f.detail)}{reason}</div>{fix_html}</td>'
            f"</tr>\n"
        )

    frows_high_med = "".join(_finding_row(f) for f in high_med_findings)
    frows_low_info = "".join(_finding_row(f) for f in low_info_findings)
    frows_incomplete = "".join(_finding_row(f) for f in incomplete_findings)

    fail_tests = []
    ok_tests = []
    pending_tests = []
    for r in result.results:
        if r.verdict is Verdict.INCONCLUSIVE:
            s_tag, s_cls, row_cls = "未判定", "inconclusive", "pending"
        elif r.verdict is Verdict.INVALID_AUDIT:
            s_tag, s_cls, row_cls = "无效审计", "invalid", "pending"
        elif r.outcome == "refused":
            s_tag, s_cls = "拒答", "refused"
            row_cls = "ok" if r.passed else "fail"
        elif r.passed:
            s_tag, s_cls, row_cls = "通过", "ok", "ok"
        else:
            s_tag, s_cls, row_cls = "失败", "fail", "fail"
        row = (r, s_tag, s_cls, row_cls)
        if row_cls == "fail":
            fail_tests.append(row)
        elif row_cls == "pending":
            pending_tests.append(row)
        else:
            ok_tests.append(row)

    def _test_row(r: ChatResult, s_tag: str, s_cls: str, row_cls: str) -> str:
        st = " <span class='stream-tag'>流</span>" if r.streaming else ""
        pct = min(100, int(r.latency_ms / max_lat * 100)) if r.ok and max_lat else 0
        bc = (
            "#dc2626"
            if r.latency_ms > 3000
            else "#d97706"
            if r.latency_ms > 1000
            else "#059669"
            if r.ok
            else "#9ca3af"
        )
        bar = (
            f'<div class="bt"><div class="bf" style="width:{pct}%;background:{bc}"></div></div>'
            if r.ok
            else ""
        )
        preview = _response_preview(r.content, 80)
        err_detail = ""
        if row_cls in ("fail", "pending") and r.error:
            err_detail = (
                f'<details class="err-detail"><summary>证据/错误详情</summary>'
                f'<div class="err-code-wrap"><code>{esc(r.error)}</code>'
                f'<button type="button" class="copy-btn" data-copy-code="1" aria-label="复制错误证据" title="复制证据">复制</button>'
                f"</div></details>"
            )
        tps = f"{r.tokens_per_second:.1f}" if r.tokens_per_second else "-"
        model_ret = esc(r.model_ret) if r.model_ret else "-"
        fp_html = (
            f'<span class="fp-meta">fp: {esc(short(r.system_fingerprint, 20))}</span>'
            if r.system_fingerprint
            else ""
        )
        stream_bits = _format_stream_badges(r)
        ttft = f'<span class="ttft">{" · ".join(stream_bits)}</span>' if stream_bits else ""
        return (
            f'<tr class="t-{row_cls}">'
            f'<td><span class="test-name">{esc(r.name)}</span>{st}</td>'
            f'<td><span class="s-{s_cls}">{s_tag}</span></td>'
            f'<td class="n">{r.latency_ms}ms{ttft}{bar}</td>'
            f'<td class="n">{tps}</td>'
            f'<td class="rp">{preview}{err_detail}</td>'
            f'<td class="n model-col">{model_ret}{fp_html}</td>'
            f"</tr>\n"
        )

    rrows_fail = "".join(_test_row(r, s, c, rc) for r, s, c, rc in fail_tests)
    rrows_ok = "".join(_test_row(r, s, c, rc) for r, s, c, rc in ok_tests)
    rrows_pending = "".join(_test_row(r, s, c, rc) for r, s, c, rc in pending_tests)
    fail_count = len(fail_tests)
    ok_count = len(ok_tests)
    pending_count = len(pending_tests)

    sd = _display_local_time(result.started_at)
    probe_html = f" · 探针套件 {esc(result.probe_suite)}" if result.probe_suite else ""

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<link rel="icon" type="image/svg+xml" href="{_SVG_FAVICON}">
<title>Relay Audit | {esc(base_url)}</title>
<style>
:root {{
  --bg: #f8fafc;
  --card: #ffffff;
  --surface: #f1f5f9;
  --surface-soft: #f8fafc;
  --text: #0f172a;
  --muted: #475569;
  --subtle: #526075;
  --border: #e2e8f0;
  --row-border: #f1f5f9;
  --red: #b91c1c;
  --red-bg: #fef2f2;
  --red-border: #fecaca;
  --amber: #b45309;
  --amber-bg: #fffbeb;
  --green: #047857;
  --green-bg: #f0fdf4;
  --blue: #1d4ed8;
  --blue-bg: #eff6ff;
  --stream-bg: #dbeafe;
  --purple: #7c3aed;
  --fail-row: #fef2f2;
  --pending-row: #fffbeb;
  --focus: #4f46e5;
  --on-focus: #ffffff;
  --radius: 8px;
}}
@media (prefers-color-scheme: dark) {{
  :root:not([data-theme="light"]) {{
    --bg: #0f172a;
    --card: #1e293b;
    --surface: #273449;
    --surface-soft: #162033;
    --text: #f1f5f9;
    --muted: #cbd5e1;
    --subtle: #94a3b8;
    --border: #334155;
    --row-border: #273449;
    --red: #f87171;
    --red-bg: rgba(220,38,38,.18);
    --red-border: rgba(248,113,113,.38);
    --amber: #fbbf24;
    --amber-bg: rgba(217,119,6,.18);
    --green: #34d399;
    --green-bg: rgba(5,150,105,.18);
    --blue: #93c5fd;
    --blue-bg: rgba(37,99,235,.2);
    --stream-bg: rgba(59,130,246,.24);
    --purple: #a78bfa;
    --fail-row: rgba(220,38,38,.14);
    --pending-row: rgba(217,119,6,.14);
    --focus: #818cf8;
    --on-focus: #0f172a;
  }}
}}
:root[data-theme="dark"] {{
  --bg: #0f172a;
  --card: #1e293b;
  --surface: #273449;
  --surface-soft: #162033;
  --text: #f1f5f9;
  --muted: #cbd5e1;
  --subtle: #94a3b8;
  --border: #334155;
  --row-border: #273449;
  --red: #f87171;
  --red-bg: rgba(220,38,38,.18);
  --red-border: rgba(248,113,113,.38);
  --amber: #fbbf24;
  --amber-bg: rgba(217,119,6,.18);
  --green: #34d399;
  --green-bg: rgba(5,150,105,.18);
  --blue: #93c5fd;
  --blue-bg: rgba(37,99,235,.2);
  --stream-bg: rgba(59,130,246,.24);
  --purple: #a78bfa;
  --fail-row: rgba(220,38,38,.14);
  --pending-row: rgba(217,119,6,.14);
  --focus: #818cf8;
  --on-focus: #0f172a;
}}
* {{ margin:0; padding:0; box-sizing:border-box }}
html, body {{ max-width: 100%; overflow-x: hidden }}
body {{
  background: var(--bg);
  font: 13px/1.5 -apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'Microsoft YaHei', sans-serif;
  color: var(--text);
  padding: 16px 12px;
  max-width: 960px;
  margin: 0 auto;
}}
:focus-visible {{
  outline: 2px solid var(--focus);
  outline-offset: 2px;
  border-radius: 4px;
}}
.card {{
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 16px;
  margin-bottom: 12px;
  min-width: 0;
}}
h2 {{
  font-size: 13px;
  font-weight: 600;
  color: var(--text);
  margin-bottom: 10px;
  padding-bottom: 6px;
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}}
h2 .count {{
  background: var(--surface);
  color: var(--muted);
  font-size: 11px;
  padding: 1px 7px;
  border-radius: 8px;
  font-weight: 500;
}}
.summary-bar {{
  display: flex;
  align-items: center;
  gap: 16px;
  padding: 14px 16px;
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  margin-bottom: 12px;
  flex-wrap: wrap;
}}
.risk-level {{
  font-size: 18px;
  font-weight: 700;
  padding: 5px 14px;
  border-radius: 6px;
  color: #fff;
  white-space: nowrap;
}}
.score-num {{
  font-size: 28px;
  font-weight: 800;
  line-height: 1;
  min-width: 50px;
  font-variant-numeric: tabular-nums;
}}
.score-label {{ font-size: 10px; color: var(--subtle); text-align: center }}
.pass-info {{ flex: 1; min-width: 150px }}
.pass-label {{ font-size: 12px; color: var(--muted); margin-bottom: 4px; overflow-wrap: anywhere }}
.pass-value {{ font-size: 15px; font-weight: 600 }}
.pass-bar-sm {{ height: 4px; background: var(--border); border-radius: 2px; margin-top: 4px; overflow: hidden }}
.pass-fill-sm {{ height: 4px; border-radius: 2px; background: var(--green) }}
.meta-line {{
  font-size: 11px;
  color: var(--muted);
  margin-left: auto;
  text-align: right;
  min-width: 0;
  max-width: 100%;
}}
.url-row {{
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 6px;
  margin-bottom: 2px;
  min-width: 0;
}}
.url-text {{ font-size: 12px; color: var(--text); font-weight: 600; word-break: break-all; overflow-wrap: anywhere }}
.toolbar {{
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  padding: 10px 12px;
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  margin-bottom: 12px;
}}
.filter-input-wrap {{
  position: relative;
  flex: 1;
  min-width: 180px;
  display: flex;
  align-items: center;
}}
#reportFilter {{
  width: 100%;
  padding: 6px 28px 6px 10px;
  border: 1px solid var(--border);
  border-radius: 6px;
  background: var(--bg);
  color: var(--text);
  font-size: 12px;
  min-width: 0;
}}
#reportFilter::placeholder {{ color: var(--subtle) }}
#reportFilter:focus {{ border-color: var(--focus) }}
.filter-clear {{
  position: absolute;
  right: 6px;
  border: none;
  background: transparent;
  color: var(--subtle);
  cursor: pointer;
  font-size: 14px;
  padding: 1px 4px;
  border-radius: 4px;
  display: none;
}}
.filter-clear.show {{ display: inline-flex; align-items: center }}
.filter-clear:hover {{ color: var(--text); background: var(--surface) }}
.chip-group {{ display: flex; gap: 4px; flex-wrap: wrap }}
.tool-btn {{
  border: 1px solid var(--border);
  background: var(--surface-soft);
  color: var(--muted);
  border-radius: 6px;
  padding: 4px 9px;
  font-size: 11px;
  font-weight: 600;
  cursor: pointer;
  white-space: nowrap;
}}
.tool-btn:hover {{ border-color: var(--focus); color: var(--text) }}
.tool-btn[aria-pressed="true"] {{ background: var(--focus); border-color: var(--focus); color: var(--on-focus) }}
.copy-btn {{
  flex-shrink: 0;
  border: 1px solid var(--border);
  background: var(--surface-soft);
  color: var(--muted);
  border-radius: 4px;
  padding: 1px 6px;
  font-size: 10px;
  font-weight: 600;
  cursor: pointer;
  line-height: 1.4;
  white-space: nowrap;
}}
.copy-btn:hover {{ border-color: var(--focus); color: var(--text) }}
.stats-row {{
  display: flex;
  gap: 8px;
  margin-bottom: 12px;
  flex-wrap: wrap;
}}
.stat-pill {{
  padding: 6px 12px;
  border-radius: 6px;
  font-size: 12px;
  font-weight: 600;
  display: flex;
  align-items: center;
  gap: 5px;
}}
.stat-pill-high {{ background: var(--red-bg); color: var(--red) }}
.stat-pill-med {{ background: var(--amber-bg); color: var(--amber) }}
.stat-pill-low {{ background: var(--blue-bg); color: var(--blue) }}
.stat-pill-info {{ background: var(--surface); color: var(--muted) }}
.stat-pill-ok {{ background: var(--green-bg); color: var(--green) }}
.stat-pill-num {{ font-size: 15px; font-weight: 700; font-variant-numeric: tabular-nums }}
details {{ margin-top: 8px }}
summary {{
  cursor: pointer;
  font-size: 12px;
  color: var(--muted);
  padding: 6px 10px;
  background: var(--surface-soft);
  border-radius: 4px;
  list-style: none;
  user-select: none;
  border: 1px solid var(--border);
}}
summary::-webkit-details-marker {{ display: none }}
summary::before {{ content: "▶ "; font-size: 9px; display: inline-block; transition: transform .15s }}
details[open] summary::before {{ transform: rotate(90deg) }}
.rec-list {{ list-style: none; padding: 0 }}
.rec-list li {{
  padding: 7px 10px;
  margin: 3px 0;
  background: var(--surface-soft);
  border-left: 3px solid var(--blue);
  border-radius: 0 4px 4px 0;
  font-size: 12px;
  overflow-wrap: anywhere;
}}
.table-wrap {{
  width: 100%;
  max-width: 100%;
  overflow-x: auto;
  -webkit-overflow-scrolling: touch;
}}
.tb {{ width: 100%; border-collapse: collapse; font-size: 12px }}
.tb th {{
  background: var(--surface-soft);
  font-weight: 600;
  color: var(--muted);
  font-size: 10px;
  text-transform: uppercase;
  letter-spacing: .3px;
  padding: 6px 8px;
  text-align: left;
  border-bottom: 1px solid var(--border);
  white-space: nowrap;
}}
.tb td {{
  padding: 6px 8px;
  border-bottom: 1px solid var(--row-border);
  word-break: break-word;
  overflow-wrap: anywhere;
  vertical-align: top;
}}
.tb tr:last-child td {{ border-bottom: none }}
.sev-critical td:first-child {{ border-left: 3px solid #991b1b }}
.sev-high td:first-child {{ border-left: 3px solid var(--red) }}
.sev-medium td:first-child {{ border-left: 3px solid var(--amber) }}
.sev-low td:first-child {{ border-left: 3px solid var(--blue) }}
.sev-info td:first-child {{ border-left: 3px solid #94a3b8 }}
.t-fail td {{ background: var(--fail-row) }}
.t-pending td {{ background: var(--pending-row) }}
.finding-head {{ display: flex; align-items: flex-start; justify-content: space-between; gap: 8px }}
.finding-title {{ font-weight: 600; font-size: 12px; margin-bottom: 2px; min-width: 0 }}
.finding-detail {{ font-size: 11px; color: var(--muted); overflow-wrap: anywhere }}
.finding-fix {{ font-size: 11px; color: var(--text); margin-top: 4px; padding: 4px 7px; background: var(--surface-soft); border-left: 2px solid var(--blue); border-radius: 0 4px 4px 0; overflow-wrap: anywhere }}
.fix-label {{ font-weight: 700; color: var(--blue); margin-right: 4px }}
.model-tag {{
  display: inline-block;
  background: var(--blue-bg);
  color: var(--blue);
  font-size: 9px;
  padding: 0 5px;
  border-radius: 3px;
  margin-left: 4px;
  font-weight: 600;
}}
.tag {{
  display: inline-block;
  padding: 1px 7px;
  border-radius: 4px;
  font-size: 10px;
  font-weight: 700;
  color: #fff;
  white-space: nowrap;
}}
.tag-critical {{ background: #991b1b }}
.tag-high {{ background: #b91c1c }}
.tag-medium {{ background: #b45309 }}
.tag-low {{ background: #1d4ed8 }}
.tag-info {{ background: #526075 }}
.cat {{
  display: inline-block;
  padding: 1px 5px;
  border-radius: 3px;
  font-size: 9px;
  font-weight: 600;
  white-space: nowrap;
}}
.cat-security {{ background: var(--red-bg); color: var(--red) }}
.cat-identity {{ background: var(--amber-bg); color: var(--amber) }}
.cat-quality {{ background: var(--blue-bg); color: var(--blue) }}
.cat-performance {{ background: var(--green-bg); color: var(--green) }}
.cat-model {{ background: var(--blue-bg); color: var(--blue) }}
.cat-general {{ background: var(--surface); color: var(--muted) }}
.cat-incomplete {{ background: var(--surface); color: var(--muted) }}
.s-ok {{ color: var(--green); font-weight: 700; font-size: 11px; white-space: nowrap }}
.s-fail {{ color: var(--red); font-weight: 700; font-size: 11px; white-space: nowrap }}
.s-refused {{ color: var(--subtle); font-weight: 700; font-size: 11px; white-space: nowrap }}
.s-inconclusive {{ color: var(--amber); font-weight: 700; font-size: 11px; white-space: nowrap }}
.s-invalid {{ color: var(--purple); font-weight: 700; font-size: 11px; white-space: nowrap }}
.stream-tag {{
  display: inline-block;
  background: var(--stream-bg);
  color: var(--blue);
  font-size: 9px;
  padding: 0 3px;
  border-radius: 2px;
  margin-left: 3px;
  font-weight: 600;
}}
.test-name {{ font-weight: 500 }}
.n {{ text-align: right; white-space: nowrap; font-variant-numeric: tabular-nums }}
.model-col {{ font-size: 11px; color: var(--muted); max-width: 110px; overflow: hidden; text-overflow: ellipsis }}
.rp {{ min-width: 120px; max-width: 220px; font-size: 11px; color: var(--muted) }}
.bt {{ display: inline-block; width: 30px; height: 3px; background: var(--border); border-radius: 2px; vertical-align: middle; margin-left: 3px }}
.bf {{ height: 3px; border-radius: 2px }}
.resp-preview {{
  display: block;
  max-height: 36px;
  overflow: hidden;
  line-height: 1.3;
  background: var(--surface-soft);
  padding: 2px 5px;
  border-radius: 3px;
  font-size: 11px;
}}
.err-detail {{
  margin-top: 4px;
  font-size: 11px;
}}
.err-detail summary {{
  cursor: pointer;
  color: var(--red);
  padding: 2px 6px;
  background: var(--red-bg);
  border-radius: 3px;
  border: 1px solid var(--red-border);
  user-select: none;
  list-style: none;
  display: inline-block;
}}
.err-detail summary::-webkit-details-marker {{ display: none }}
.err-code-wrap {{
  display: flex;
  align-items: flex-start;
  gap: 6px;
  margin-top: 4px;
}}
.err-detail code {{
  flex: 1;
  min-width: 0;
  display: block;
  padding: 6px 8px;
  background: var(--surface-soft);
  border: 1px solid var(--border);
  border-radius: 4px;
  word-break: break-all;
  white-space: pre-wrap;
  font-size: 11px;
  font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
}}
.r {{ font-size: 10px; color: var(--subtle); display: block; margin-top: 2px }}
.ttft {{ font-size: 9px; color: var(--subtle); display: block }}
.fp-meta {{ font-size: 9px; color: var(--subtle); display: block; overflow: hidden; text-overflow: ellipsis }}
.no-issues {{ text-align:center; color:var(--green); padding:20px; font-weight:600; font-size:13px }}
.filter-empty {{ text-align:center; color:var(--subtle); padding:14px; font-size:12px }}
.filter-empty[hidden] {{ display: none }}
.toast {{
  position: fixed;
  bottom: 16px;
  right: 16px;
  background: #0f172a;
  color: #f8fafc;
  padding: 7px 13px;
  border-radius: 8px;
  font-size: 12px;
  font-weight: 600;
  box-shadow: 0 8px 20px rgba(0,0,0,.28);
  opacity: 0;
  transform: translateY(8px);
  pointer-events: none;
  transition: opacity .18s, transform .18s;
  z-index: 200;
}}
.toast.show {{ opacity: 1; transform: translateY(0) }}
.footer {{
  text-align: center;
  color: var(--subtle);
  font-size: 10px;
  margin-top: 8px;
  padding: 4px 0;
}}
@media (max-width: 640px) {{
  body {{ padding: 10px 8px }}
  .card {{ padding: 12px }}
  .summary-bar {{ gap: 10px; padding: 10px }}
  .risk-level {{ font-size: 15px; padding: 4px 10px }}
  .score-num {{ font-size: 22px }}
  .toolbar {{ padding: 8px 10px; gap: 6px }}
  .filter-input-wrap {{ min-width: 100% }}
  .tb {{ font-size: 11px }}
  .tb th, .tb td {{ padding: 4px 6px }}
  .rp {{ max-width: 140px }}
  .meta-line {{ margin-left: 0; text-align: left; width: 100% }}
  .url-row {{ justify-content: flex-start }}
}}
@media print {{
  :root, :root[data-theme="dark"] {{
    --bg: #ffffff; --card: #ffffff; --surface: #f1f5f9; --surface-soft: #f8fafc;
    --text: #0f172a; --muted: #475569; --subtle: #526075; --border: #cbd5e1;
    --row-border: #e2e8f0; --fail-row: #fef2f2; --pending-row: #fffbeb;
  }}
  body {{ background: #fff; padding: 0; max-width: none }}
  .toolbar, .copy-btn, .toast {{ display: none !important }}
  .card {{ border: 1px solid #ddd; page-break-inside: avoid }}
}}
</style>
</head>
<body>
<main>
<div class="summary-bar" id="summaryBar">
  <span class="risk-level" style="background:{badge_color}">{esc(risk_cn.get(risk, risk))}</span>
  <div>
    <div class="score-num" style="color:{score_color}">{score_val}</div>
    <div class="score-label">评分</div>
  </div>
  <div class="pass-info">
    <div class="pass-label">通过率（仅 pass+fail；未判定/无效另计）</div>
    <div class="pass-value">{pass_rate} ({pass_rate_pct}%) · 总判定 {esc(result.verdict.value)}</div>
    <div class="pass-bar-sm"><div class="pass-fill-sm" style="width:{pass_rate_pct}%"></div></div>
  </div>
  <div class="meta-line">
    <div class="url-row">
      <div class="url-text">{esc(base_url)}</div>
      <button type="button" class="copy-btn" id="copyUrlBtn" aria-label="复制目标地址" title="复制目标地址">复制</button>
    </div>
    <div>模型: {esc(model)} · {esc(sd)} · {int(result.duration_s)}s · {perf["avg_lat"]:.0f}ms · {perf["avg_tps"]} tok/s</div>
  </div>
</div>

<div class="toolbar" role="region" aria-label="报告筛选与工具栏">
  <div class="filter-input-wrap">
    <input id="reportFilter" type="search" autocomplete="off" placeholder="筛选发现或测试项（Esc 清空）..." aria-label="筛选发现与测试明细">
    <button type="button" class="filter-clear" id="clearReportFilter" aria-label="清空筛选" title="清空 (Esc)">×</button>
  </div>
  <div class="chip-group" role="group" aria-label="按严重度筛选发现" id="sevChips">
    <button type="button" class="tool-btn" data-sev="all" aria-pressed="true">全部</button>
    <button type="button" class="tool-btn" data-sev="high" aria-pressed="false">高危</button>
    <button type="button" class="tool-btn" data-sev="medium" aria-pressed="false">中危</button>
    <button type="button" class="tool-btn" data-sev="low" aria-pressed="false">低危</button>
  </div>
  <button type="button" class="tool-btn" id="toggleDetailsBtn" aria-label="展开或折叠全部明细">展开全部</button>
  <button type="button" class="tool-btn" id="copySummaryBtn" aria-label="复制报告摘要">复制摘要</button>
  <button type="button" class="tool-btn" id="reportThemeBtn" aria-label="切换浅色或深色主题">🌓 主题</button>
</div>

<div class="card">
  <div class="stats-row">
    <span class="stat-pill stat-pill-high"><span class="stat-pill-num">{result.high_count}</span> 高危</span>
    <span class="stat-pill stat-pill-med"><span class="stat-pill-num">{result.med_count}</span> 中危</span>
    <span class="stat-pill stat-pill-low"><span class="stat-pill-num">{result.low_count}</span> 低危</span>
    <span class="stat-pill stat-pill-info"><span class="stat-pill-num">{result.incomplete_count}</span> 证据不足</span>
    <span class="stat-pill stat-pill-ok"><span class="stat-pill-num">{effective_ok}/{total}</span> 通过</span>
  </div>

  <div class="pass-label">未判定 {result.verdict_counts["inconclusive"]} · 无效审计 {result.verdict_counts["invalid_audit"]} · 未完成/证据不足 {result.incomplete_count}（不参与风险等级与评分）</div>
  <div class="pass-label">参考来源：本地审计配置、中继 /v1/models（仅 claim）、确定性本地探针比对（verified）；不构成模型身份的密码学证明。</div>
  {rec_html}
</div>

<div class="card" data-filter-section="findings">
  <h2>关键问题 <span class="count">{len(high_med_findings)}</span></h2>
  {f'<div class="table-wrap"><table class="tb"><thead><tr><th style="width:56px">等级</th><th style="width:56px">类别</th><th>问题</th></tr></thead><tbody>{frows_high_med}</tbody></table></div>' if frows_high_med else '<div class="no-issues">✓ 无高危/中危问题</div>'}
  {f'<details><summary>低危/信息 ({len(low_info_findings)})</summary><div class="table-wrap" style="margin-top:8px"><table class="tb"><thead><tr><th style="width:56px">等级</th><th style="width:56px">类别</th><th>问题</th></tr></thead><tbody>{frows_low_info}</tbody></table></div></details>' if frows_low_info else ""}
  <div class="filter-empty" hidden>暂无匹配的问题条目</div>
</div>

<div class="card" data-filter-section="incomplete">
  <h2>未完成 / 证据不足 <span class="count">{len(incomplete_findings)}</span></h2>
  {f'<div class="table-wrap"><table class="tb"><thead><tr><th style="width:56px">等级</th><th style="width:56px">类别</th><th>问题</th></tr></thead><tbody>{frows_incomplete}</tbody></table></div>' if frows_incomplete else '<div class="no-issues" style="color:var(--muted)">✓ 本次所有探针均取得可判定证据</div>'}
  <div class="filter-empty" hidden>暂无匹配的未完成条目</div>
</div>

<div class="card" data-filter-section="tests">
  <h2>确定失败测试（verified） <span class="count">{fail_count}</span></h2>
  {f'<div class="table-wrap"><table class="tb"><thead><tr><th>项目</th><th style="width:70px">verified</th><th style="width:90px">延迟</th><th style="width:50px">tok/s</th><th>响应预览</th><th style="width:100px">claim 自称模型</th></tr></thead><tbody>{rrows_fail}</tbody></table></div>' if rrows_fail else '<div class="no-issues" style="color:var(--green);padding:12px">✓ 无确定失败测试</div>'}
  {f'<details><summary>通过测试 ({ok_count})</summary><div class="table-wrap" style="margin-top:8px"><table class="tb"><thead><tr><th>项目</th><th style="width:70px">verified</th><th style="width:90px">延迟</th><th style="width:50px">tok/s</th><th>响应预览</th><th style="width:100px">claim 自称模型</th></tr></thead><tbody>{rrows_ok}</tbody></table></div></details>' if rrows_ok else ""}
  {f'<details open><summary>未判定 / 无效审计（不计入通过率分母） ({pending_count})</summary><div class="table-wrap" style="margin-top:8px"><table class="tb"><thead><tr><th>项目</th><th style="width:70px">verified</th><th style="width:90px">延迟</th><th style="width:50px">tok/s</th><th>证据</th><th style="width:100px">claim 自称模型</th></tr></thead><tbody>{rrows_pending}</tbody></table></div></details>' if rrows_pending else ""}
  <div class="filter-empty" hidden>暂无匹配的测试项</div>
</div>
</main>
<div class="footer">Relay Audit v{esc(result.version)}{probe_html} · 审计规则 {AUDIT_RULE_COUNT} 条 · {esc(sd)}</div>
<div class="toast" id="reportToast" role="status" aria-live="polite"></div>
<script type="text/javascript">
(function () {{
  var filterInput = document.getElementById('reportFilter');
  var clearBtn = document.getElementById('clearReportFilter');
  var sevChips = document.getElementById('sevChips');
  var toggleDetailsBtn = document.getElementById('toggleDetailsBtn');
  var copyUrlBtn = document.getElementById('copyUrlBtn');
  var copySummaryBtn = document.getElementById('copySummaryBtn');
  var themeBtn = document.getElementById('reportThemeBtn');
  var toastEl = document.getElementById('reportToast');
  var activeSev = 'all';
  var composing = false;
  var toastTimer = null;

  function showToast(msg) {{
    if (!toastEl) return;
    toastEl.textContent = msg;
    toastEl.classList.add('show');
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () {{ toastEl.classList.remove('show'); }}, 2000);
  }}

  function fallbackCopy(text, label) {{
    try {{
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      var ok = document.execCommand('copy');
      document.body.removeChild(ta);
      showToast(ok ? (label + '已复制') : '复制失败，请手动复制');
    }} catch (_) {{
      showToast('复制失败，请手动复制');
    }}
  }}

  function copyText(text, label) {{
    if (navigator.clipboard && window.isSecureContext) {{
      navigator.clipboard.writeText(text).then(function () {{
        showToast(label + '已复制');
      }}).catch(function () {{ fallbackCopy(text, label); }});
    }} else {{
      fallbackCopy(text, label);
    }}
  }}

  function isDark() {{
    var attr = document.documentElement.getAttribute('data-theme');
    if (attr === 'dark') return true;
    if (attr === 'light') return false;
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
  }}

  function syncThemeBtn() {{
    if (themeBtn) themeBtn.textContent = isDark() ? '☀️ 浅色' : '🌙 深色';
  }}

  try {{
    var saved = localStorage.getItem('relay-audit-theme');
    if (saved === 'dark' || saved === 'light') {{
      document.documentElement.setAttribute('data-theme', saved);
    }}
  }} catch (_) {{}}
  syncThemeBtn();

  if (themeBtn) {{
    themeBtn.addEventListener('click', function () {{
      var next = isDark() ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      try {{ localStorage.setItem('relay-audit-theme', next); }} catch (_) {{}}
      syncThemeBtn();
    }});
  }}

  function rowMatchesSev(tr) {{
    if (activeSev === 'all') return true;
    var cls = tr.className || '';
    if (!cls.includes('sev-')) return true;
    if (activeSev === 'high') return cls.includes('sev-critical') || cls.includes('sev-high');
    if (activeSev === 'medium') return cls.includes('sev-medium');
    return cls.includes('sev-low') || cls.includes('sev-info');
  }}

  function applyFilter() {{
    var q = (filterInput ? filterInput.value : '').trim().toLowerCase();
    if (clearBtn) clearBtn.classList.toggle('show', q.length > 0);
    document.querySelectorAll('[data-filter-section]').forEach(function (sec) {{
      var rows = sec.querySelectorAll('tbody tr');
      if (!rows.length) return;
      var shown = 0;
      rows.forEach(function (tr) {{
        var okSev = rowMatchesSev(tr);
        var okText = !q || (tr.textContent || '').toLowerCase().includes(q);
        var visible = okSev && okText;
        tr.style.display = visible ? '' : 'none';
        if (visible) shown += 1;
      }});
      var emptyBanner = sec.querySelector('.filter-empty');
      if (emptyBanner) emptyBanner.hidden = shown > 0 || (!q && activeSev === 'all');
    }});
  }}

  if (filterInput) {{
    filterInput.addEventListener('compositionstart', function () {{ composing = true; }});
    filterInput.addEventListener('compositionend', function () {{ composing = false; applyFilter(); }});
    filterInput.addEventListener('input', function (e) {{ if (!composing && !e.isComposing) applyFilter(); }});
  }}

  if (clearBtn) {{
    clearBtn.addEventListener('click', function () {{
      if (filterInput) {{ filterInput.value = ''; filterInput.focus(); }}
      applyFilter();
    }});
  }}

  if (sevChips) {{
    sevChips.addEventListener('click', function (e) {{
      var btn = e.target.closest('[data-sev]');
      if (!btn) return;
      activeSev = btn.getAttribute('data-sev') || 'all';
      sevChips.querySelectorAll('[data-sev]').forEach(function (b) {{
        b.setAttribute('aria-pressed', b === btn ? 'true' : 'false');
      }});
      applyFilter();
    }});
  }}

  if (toggleDetailsBtn) {{
    toggleDetailsBtn.addEventListener('click', function () {{
      var list = Array.prototype.slice.call(document.querySelectorAll('details'));
      var shouldOpen = list.some(function (d) {{ return !d.open; }});
      list.forEach(function (d) {{ d.open = shouldOpen; }});
      toggleDetailsBtn.textContent = shouldOpen ? '折叠全部' : '展开全部';
    }});
  }}

  if (copyUrlBtn) {{
    copyUrlBtn.addEventListener('click', function () {{
      var el = document.querySelector('.url-text');
      if (el) copyText(el.textContent.trim(), '目标地址');
    }});
  }}

  if (copySummaryBtn) {{
    copySummaryBtn.addEventListener('click', function () {{
      var bar = document.getElementById('summaryBar');
      if (!bar) return;
      var parts = Array.prototype.slice.call(bar.querySelectorAll('.risk-level, .score-num, .pass-value, .url-text'))
        .map(function (el) {{ return el.textContent.trim(); }}).filter(Boolean);
      copyText('Relay Audit: ' + parts.join(' | '), '报告摘要');
    }});
  }}

  document.addEventListener('click', function (e) {{
    var btn = e.target.closest('button[data-copy-finding], button[data-copy-code]');
    if (!btn) return;
    if (btn.hasAttribute('data-copy-finding')) {{
      var tr = btn.closest('tr');
      if (!tr) return;
      var tag = tr.querySelector('.tag');
      var cat = tr.querySelector('.cat');
      var title = tr.querySelector('.finding-title');
      var detail = tr.querySelector('.finding-detail');
      var fix = tr.querySelector('.finding-fix');
      var text = '[' + (tag ? tag.textContent.trim() : '') + '][' + (cat ? cat.textContent.trim() : '') + '] ' +
        (title ? title.textContent.trim() : '') + '\\n' + (detail ? detail.textContent.trim() : '') +
        (fix ? ('\\n' + fix.textContent.trim()) : '');
      copyText(text.trim(), '发现条目');
    }} else {{
      var wrap = btn.closest('.err-code-wrap');
      var code = wrap ? wrap.querySelector('code') : null;
      if (code) copyText(code.textContent, '错误证据');
    }}
  }});

  document.addEventListener('keydown', function (e) {{
    if (e.key !== 'Escape') return;
    if ((filterInput && filterInput.value) || activeSev !== 'all') {{
      e.preventDefault();
      if (filterInput) filterInput.value = '';
      activeSev = 'all';
      if (sevChips) {{
        sevChips.querySelectorAll('[data-sev]').forEach(function (b) {{
          b.setAttribute('aria-pressed', b.getAttribute('data-sev') === 'all' ? 'true' : 'false');
        }});
      }}
      applyFilter();
    }}
  }});
}})();
</script>
</body>
</html>"""


# ═══════════════════════════════════════════════════════════════
# 报告保存
# ═══════════════════════════════════════════════════════════════


def save_report(result: ScanResult, output_path: str | None = None) -> str:
    if output_path is None or output_path == "auto":
        # M4：秒级时间戳在同秒多次保存时会静默覆盖，升级为
        # 毫秒级时间戳，仍冲突时循环追加 _1/_2 序号直到不碰撞
        now = dt.datetime.now()
        msec = now.strftime("%f")[:3]
        base = f"relay_report_{now:%Y%m%d_%H%M%S}_{msec}"
        output_path = os.path.join(_reports_dir(), f"{base}.html")
        n = 1
        while os.path.exists(output_path):
            output_path = os.path.join(_reports_dir(), f"{base}_{n}.html")
            n += 1
    html = generate_html(result)
    out_dir = os.path.dirname(output_path)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)
    return output_path


def _clean_old_reports(dir_path: str, days: int = REPORT_TTL_DAYS) -> None:
    """删除超过 days 天的旧报告；days <= 0 表示永不清理。

    M5：单个文件删除/取属性失败（Windows 文件占用等）只跳过该文件，
    不中断其余文件的清理；目录级失败（无法列举）才整体放弃。
    """
    if days <= 0:
        return
    cutoff = dt.datetime.now().timestamp() - days * 86400
    try:
        entries = os.listdir(dir_path)
    except Exception:
        print("  [!] 清理旧报告失败", file=sys.stderr)
        return
    failures: list[str] = []
    for name in entries:
        if not (
            (name.startswith("relay_report_") and name.endswith(".html"))
            or (name.startswith("scan_") and name.endswith(".json"))
        ):
            continue
        fp = os.path.join(dir_path, name)
        try:
            if os.path.isfile(fp) and os.path.getmtime(fp) < cutoff:
                os.remove(fp)
        except OSError:
            failures.append(name)
    if failures:
        print(f"  [!] {len(failures)} 个旧报告清理失败（可能被占用）", file=sys.stderr)
