"""Lightweight HTTP server to browse past scan reports (JSON + HTML)."""

from __future__ import annotations

import gzip
import hashlib
import html as htmlmod
import json
import mimetypes
import re
import threading
import time
import webbrowser
from datetime import datetime
from http.server import HTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
from socketserver import ThreadingMixIn
from typing import Any
from urllib.parse import unquote, urlsplit

from relay_audit import REPORTS_DIR
from relay_audit.patterns import redact, redact_url

_ALLOWED_HOSTS = re.compile(
    r"^(?:(?:localhost|127\.0\.0\.1)(?::(\d{1,5}))?|\[::1\](?::(\d{1,5}))?)$",
    re.IGNORECASE,
)

# 预编译 HTML 报告元数据提取正则（避免扫描大量历史报告时反复编译）
_RE_HTML_URL = re.compile(r'<div class="url-text">([^<]+)</div>')
_RE_HTML_RISK = re.compile(r'<span class="risk-level"[^>]*>([^<]+)</span>')
_RE_HTML_HIGH = re.compile(r'stat-pill-high"><span class="stat-pill-num">(\d+)</span>')
_RE_HTML_MED = re.compile(r'stat-pill-med"><span class="stat-pill-num">(\d+)</span>')
_RE_HTML_LOW = re.compile(r'stat-pill-low"><span class="stat-pill-num">(\d+)</span>')
_RE_HTML_INFO = re.compile(r'stat-pill-info"><span class="stat-pill-num">(\d+)</span>')
_RE_HTML_PASS = re.compile(r'stat-pill-ok"><span class="stat-pill-num">(\d+)/(\d+)</span>')
_RE_HTML_NAME_TS = re.compile(r"relay_report_(\d{8})_(\d{6})")

_SVG_FAVICON = (
    "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E"
    "%3Cdefs%3E%3ClinearGradient id='g' x1='0' y1='0' x2='1' y2='1'%3E"
    "%3Cstop offset='0%25' stop-color='%234f46e5'/%3E"
    "%3Cstop offset='100%25' stop-color='%236366f1'/%3E%3C/linearGradient%3E%3C/defs%3E"
    "%3Cpath d='M32 4L8 14v16c0 15.2 10.2 28.4 24 32 13.8-3.6 24-16.8 24-32V14L32 4z' fill='url(%23g)'/%3E"
    "%3Cpath d='M22 33l7 7 14-16' fill='none' stroke='%23fff' stroke-width='5.5' "
    "stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E"
)


def _is_allowed_host(host: str) -> bool:
    """仅接受本机 Host（可选数字端口），阻断 DNS rebinding 与宿主头伪装。"""
    if not host or host != host.strip():
        return False
    match = _ALLOWED_HOSTS.fullmatch(host)
    if not match:
        return False
    port = match.group(1) or match.group(2)
    return port is None or 1 <= int(port) <= 65535


def _accepts_gzip(header: str) -> bool:
    """Return True when Accept-Encoding allows gzip (and does not set q=0)."""
    for part in header.lower().split(","):
        tokens = [t.strip() for t in part.split(";") if t.strip()]
        if not tokens or tokens[0] != "gzip":
            continue
        q_val = 1.0
        for param in tokens[1:]:
            if param.startswith("q="):
                try:
                    q_val = float(param[2:])
                except ValueError:
                    q_val = 0.0
        return q_val > 0.0
    return False


def _make_etag(body: bytes) -> str:
    """Build weak ETag from uncompressed body SHA-256."""
    return f'W/"{hashlib.sha256(body).hexdigest()[:16]}"'


def _etag_matches(if_none_match: str, etag: str) -> bool:
    """RFC 9110 weak comparison for If-None-Match against a generated ETag."""
    if not if_none_match:
        return False
    target = etag.removeprefix("W/").strip()
    for raw in if_none_match.split(","):
        candidate = raw.strip()
        if candidate == "*" or candidate.removeprefix("W/").strip() == target:
            return True
    return False


def _safe_path(name: str) -> str:
    """Strip directory components from name."""
    return Path(name).name


def _resolve_inside(name: str) -> Path | None:
    """Resolve name relative to REPORTS_DIR; return None if it escapes."""
    candidate = (REPORTS_DIR / _safe_path(name)).resolve()
    try:
        candidate.relative_to(REPORTS_DIR.resolve())
    except ValueError:
        return None
    if candidate.is_file():
        return candidate
    return None


def persist_result(result: Any, base_url: str) -> str:
    """Save scan result as JSON to reports/ and return the file path."""
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    # M4：秒级时间戳同秒多次持久化会静默覆盖，升级为毫秒级时间戳，
    # 仍冲突时循环追加 _1/_2 序号直到不碰撞
    now = datetime.now()
    ts = now.strftime("%Y%m%d_%H%M%S")
    msec = now.strftime("%f")[:3]
    # 仅保留安全字符（Windows 文件名不允许 ? & * 等）
    safe_url = re.sub(r"[^A-Za-z0-9._-]", "_", base_url)[:40]
    # 加入 URL 哈希，避免同前缀 URL 的文件名碰撞覆盖
    digest = hashlib.sha1(base_url.encode("utf-8"), usedforsecurity=False).hexdigest()[:8]
    filename = f"scan_{ts}_{msec}_{digest}_{safe_url}.json"
    filepath = REPORTS_DIR / filename
    n = 1
    while filepath.exists():
        filepath = REPORTS_DIR / f"scan_{ts}_{msec}_{digest}_{safe_url}_{n}.json"
        n += 1

    data = {
        "timestamp": ts,
        "base_url": redact_url(base_url),
        "probe_suite": result.probe_suite,
        "summary": {
            "risk_level": result.risk_level,
            "high_count": result.high_count,
            "incomplete_count": result.incomplete_count,
            "total_findings": len(result.findings),
            "tests_passed": sum(1 for r in result.results if r.passed),
            "tests_total": len(result.results),
        },
        "findings": [
            {
                "severity": f.severity.value,
                "category": f.category,
                "title": redact(f.title),
                "reason": redact(f.reason),
            }
            for f in result.findings
        ],
        "results": [
            {
                "name": r.name,
                "ok": r.ok,
                "outcome": r.outcome,
                "passed": r.passed,
                "latency_ms": r.latency_ms,
                "ttft_ms": r.ttft_ms or None,
                "status": r.status,
                "content_preview": redact(r.content or "")[:200],
            }
            for r in result.results
        ],
    }

    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    return str(filepath)


def _fmt_ts(ts: str) -> str:
    """20260905_185728 → 2026-09-05 18:57:28（与 HTML 报告列表展示一致）。"""
    if re.fullmatch(r"\d{8}_\d{6}", ts or ""):
        return f"{ts[:4]}-{ts[4:6]}-{ts[6:8]} {ts[9:11]}:{ts[11:13]}:{ts[13:15]}"
    return ts


def _parse_json_report(f: Path, *, mtime: float | None = None) -> dict | None:
    """Parse a single JSON scan report into index metadata."""
    try:
        with open(f, encoding="utf-8") as fp:
            data = json.load(fp)
        summary = data.get("summary", {}) if isinstance(data, dict) else {}
        if not isinstance(summary, dict):
            summary = {}
        file_mtime = f.stat().st_mtime if mtime is None else mtime
        return {
            "type": "json",
            # L4：file/timestamp 进入索引页 JS 的 innerHTML 拼接，
            # 下发前统一 HTML 转义（与 base_url 同策略），阻断怪名文件 XSS
            "file": htmlmod.escape(f.name),
            "timestamp": htmlmod.escape(_fmt_ts(data.get("timestamp", ""))),
            "mtime": file_mtime,
            "base_url": htmlmod.escape(data.get("base_url", "") or ""),
            "risk_level": htmlmod.escape(str(summary.get("risk_level", "") or "")),
            "findings": summary.get("total_findings", 0),
            "incomplete": summary.get("incomplete_count", 0),
            "tests_passed": summary.get("tests_passed", 0),
            "tests_total": summary.get("tests_total", 0),
        }
    except (json.JSONDecodeError, OSError, AttributeError):
        return None


def _parse_html_report(f: Path, *, mtime: float | None = None) -> dict | None:
    """Parse a single HTML report into index metadata."""
    try:
        content = f.read_text(encoding="utf-8", errors="ignore")
        url_match = _RE_HTML_URL.search(content)
        risk_match = _RE_HTML_RISK.search(content)
        high_match = _RE_HTML_HIGH.search(content)
        med_match = _RE_HTML_MED.search(content)
        low_match = _RE_HTML_LOW.search(content)
        info_match = _RE_HTML_INFO.search(content)
        pass_match = _RE_HTML_PASS.search(content)

        # 时间戳从文件名解析 (relay_report_YYYYMMDD_HHMMSS.html)
        ts_from_name = ""
        name_match = _RE_HTML_NAME_TS.match(f.stem)
        if name_match:
            dp, tp = name_match.group(1), name_match.group(2)
            ts_from_name = f"{dp[:4]}-{dp[4:6]}-{dp[6:8]} {tp[:2]}:{tp[2:4]}:{tp[4:6]}"

        # base_url 在 HTML 中已被 esc() 转义，先还原再统一转义一次，避免双重转义
        base_url = htmlmod.unescape(url_match.group(1).strip()) if url_match else f.name
        risk = ""
        if risk_match:
            risk_text = risk_match.group(1)
            if "高" in risk_text:
                risk = "HIGH"
            elif "中" in risk_text:
                risk = "MEDIUM"
            elif "低" in risk_text:
                risk = "LOW"

        findings_count = sum(int(m.group(1)) for m in (high_match, med_match, low_match) if m)
        incomplete_count = int(info_match.group(1)) if info_match else 0
        tests_passed = int(pass_match.group(1)) if pass_match else 0
        tests_total = int(pass_match.group(2)) if pass_match else 0
        file_mtime = f.stat().st_mtime if mtime is None else mtime
        return {
            "type": "html",
            # L4：file 下发前 HTML 转义，阻断怪名文件在索引页 innerHTML 的 XSS
            "file": htmlmod.escape(f.name),
            "timestamp": ts_from_name,
            "mtime": file_mtime,
            "base_url": htmlmod.escape(base_url),
            "risk_level": risk,
            "findings": findings_count,
            "incomplete": incomplete_count,
            "tests_passed": tests_passed,
            "tests_total": tests_total,
        }
    except OSError:
        return None


def list_json_reports() -> list[dict]:
    """Return sorted list of past JSON scan reports."""
    if not REPORTS_DIR.is_dir():
        return []
    reports = []
    for f in sorted(REPORTS_DIR.glob("scan_*.json"), reverse=True):
        parsed = _parse_json_report(f)
        if parsed is not None:
            reports.append(parsed)
    return reports


def list_html_reports() -> list[dict]:
    """Return sorted list of past HTML scan reports."""
    if not REPORTS_DIR.is_dir():
        return []
    reports = []
    for f in sorted(REPORTS_DIR.glob("relay_report_*.html"), reverse=True):
        parsed = _parse_html_report(f)
        if parsed is not None:
            reports.append(parsed)
    return reports


def list_reports() -> list[dict]:
    """Return merged sorted list of all reports (newest first).

    HTML 与 JSON 的时间戳格式不同（带分隔符 vs 纯数字），字符串比较会错序，
    因此按文件 mtime 排序。
    """
    all_reports = list_html_reports() + list_json_reports()
    all_reports.sort(key=lambda x: x.get("mtime", 0.0), reverse=True)
    return all_reports


# ═══════════════════════════════════════════════════════════════
# 增量元数据缓存：避免每次请求或单文件变化时全量重读所有报告文件
# ═══════════════════════════════════════════════════════════════

_reports_cache: tuple[float, frozenset[str], list[dict]] = (0.0, frozenset(), [])
_report_entry_cache: dict[str, dict] = {}
_cache_lock = threading.Lock()


def list_reports_cached() -> list[dict]:
    """Return cached report list, incrementally re-parsing only changed files.

    按 (目录, 文件名, mtime_ns, size) 生成每文件签名：
    - 无增删改时直接命中整表缓存（0 次文件内容读取）；
    - 新增/修改/删除单个文件时，其余未变文件复用单文件解析缓存，且能感知
      旧文件原地修改（即使其 mtime 仍小于最新文件）。
    """
    global _reports_cache
    with _cache_lock:
        mtime = 0.0
        entries: list[tuple[str, Path, float, str]] = []
        sigs: set[str] = set()
        scan_failed = False
        if REPORTS_DIR.is_dir():
            dir_key = str(REPORTS_DIR)
            try:
                for f in REPORTS_DIR.iterdir():
                    if not f.is_file():
                        continue
                    if f.name.startswith("scan_") and f.name.endswith(".json"):
                        kind = "json"
                    elif f.name.startswith("relay_report_") and f.name.endswith(".html"):
                        kind = "html"
                    else:
                        continue
                    st = f.stat()
                    f_mtime = st.st_mtime
                    sig = f"{dir_key}|{f.name}|{st.st_mtime_ns}|{st.st_size}"
                    sigs.add(sig)
                    mtime = max(mtime, f_mtime)
                    entries.append((sig, f, f_mtime, kind))
            except OSError:
                scan_failed = True
        if scan_failed:
            rebuilt = list_reports()
            _reports_cache = (time.time(), frozenset(), rebuilt)
            return rebuilt

        frozen_sigs = frozenset(sigs)
        if not _reports_cache[1]:
            _report_entry_cache.clear()
        if frozen_sigs == _reports_cache[1] and mtime == _reports_cache[0]:
            return _reports_cache[2]

        parsed: list[dict] = []
        next_entry_cache: dict[str, dict] = {}
        for sig, f, f_mtime, kind in entries:
            item = _report_entry_cache.get(sig)
            if item is None:
                item = (
                    _parse_json_report(f, mtime=f_mtime)
                    if kind == "json"
                    else _parse_html_report(f, mtime=f_mtime)
                )
            if item is not None:
                next_entry_cache[sig] = item
                parsed.append(item)
        parsed.sort(key=lambda x: x.get("mtime", 0.0), reverse=True)
        _report_entry_cache.clear()
        _report_entry_cache.update(next_entry_cache)
        _reports_cache = (mtime, frozen_sigs, parsed)
        return parsed


_INDEX_HTML = (
    """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>Relay Audit Reports</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<link rel="icon" type="image/svg+xml" href=\""""
    + _SVG_FAVICON
    + """\">
<style>
:root{
  --bg:#f8fafc;--card:#ffffff;--surface:#f1f5f9;--hover:#f8faff;
  --text:#0f172a;--muted:#475569;--subtle:#64748b;--border:#e2e8f0;--row:#f1f5f9;
  --accent:#4f46e5;--accent-hover:#4338ca;--accent-soft:#eef2ff;--accent-border:#c7d2fe;
  --high:#dc2626;--high-bg:#fef2f2;--med:#d97706;--med-bg:#fffbeb;
  --low:#059669;--low-bg:#f0fdf4;--unk:#64748b;--unk-bg:#f1f5f9;
  --html-bg:#e0e7ff;--html-fg:#3730a3;--json-bg:#f1f5f9;--json-fg:#475569;
  --shadow:0 1px 3px rgba(15,23,42,.08);--focus:#4f46e5;
}
@media (prefers-color-scheme: dark){
  :root:not([data-theme="light"]){
    --bg:#0f172a;--card:#1e293b;--surface:#162033;--hover:#263449;
    --text:#f1f5f9;--muted:#cbd5e1;--subtle:#94a3b8;--border:#334155;--row:#263449;
    --accent:#6366f1;--accent-hover:#818cf8;--accent-soft:rgba(99,102,241,.2);--accent-border:#4f46e5;
    --high:#f87171;--high-bg:rgba(220,38,38,.18);--med:#fbbf24;--med-bg:rgba(217,119,6,.18);
    --low:#34d399;--low-bg:rgba(5,150,105,.18);--unk:#94a3b8;--unk-bg:rgba(148,163,184,.16);
    --html-bg:rgba(99,102,241,.22);--html-fg:#c7d2fe;--json-bg:rgba(148,163,184,.18);--json-fg:#cbd5e1;
    --shadow:0 2px 8px rgba(0,0,0,.35);--focus:#818cf8;
  }
}
:root[data-theme="dark"]{
  --bg:#0f172a;--card:#1e293b;--surface:#162033;--hover:#263449;
  --text:#f1f5f9;--muted:#cbd5e1;--subtle:#94a3b8;--border:#334155;--row:#263449;
  --accent:#6366f1;--accent-hover:#818cf8;--accent-soft:rgba(99,102,241,.2);--accent-border:#4f46e5;
  --high:#f87171;--high-bg:rgba(220,38,38,.18);--med:#fbbf24;--med-bg:rgba(217,119,6,.18);
  --low:#34d399;--low-bg:rgba(5,150,105,.18);--unk:#94a3b8;--unk-bg:rgba(148,163,184,.16);
  --html-bg:rgba(99,102,241,.22);--html-fg:#c7d2fe;--json-bg:rgba(148,163,184,.18);--json-fg:#cbd5e1;
  --shadow:0 2px 8px rgba(0,0,0,.35);--focus:#818cf8;
}
*{margin:0;padding:0;box-sizing:border-box}
html,body{max-width:100%;overflow-x:hidden}
body{
  font:14px/1.5 -apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif;
  background:var(--bg);color:var(--text);padding:24px 18px;
}
.container{max-width:980px;margin:0 auto;min-width:0}
:focus-visible{outline:2px solid var(--focus);outline-offset:2px;border-radius:6px}
.topbar{
  display:flex;align-items:center;justify-content:space-between;gap:12px;
  flex-wrap:wrap;margin-bottom:16px;
}
h1{font-size:20px;font-weight:700;display:flex;align-items:center;gap:10px;flex-wrap:wrap;min-width:0}
.header-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.btn-ghost,.refresh-btn{
  display:inline-flex;align-items:center;gap:5px;padding:5px 12px;border-radius:8px;
  font-size:12px;font-weight:600;cursor:pointer;text-decoration:none;
  background:var(--card);color:var(--accent);border:1px solid var(--accent-border);
  transition:background .15s,border-color .15s;white-space:nowrap;
}
.btn-ghost:hover,.refresh-btn:hover{background:var(--accent-soft);text-decoration:none}
.kpi-grid{
  display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin-bottom:14px;
}
.kpi{
  background:var(--card);border:1px solid var(--border);border-radius:10px;
  padding:10px 14px;box-shadow:var(--shadow);min-width:0;
}
.kpi-label{font-size:11px;color:var(--subtle);font-weight:600}
.kpi-val{font-size:22px;font-weight:800;line-height:1.2;margin-top:2px;font-variant-numeric:tabular-nums}
.kpi-high .kpi-val{color:var(--high)}.kpi-med .kpi-val{color:var(--med)}.kpi-low .kpi-val{color:var(--low)}
.controls{
  display:flex;flex-direction:column;gap:10px;margin-bottom:14px;
  background:var(--card);border:1px solid var(--border);border-radius:10px;
  padding:12px;box-shadow:var(--shadow);
}
.filter-bar{display:flex;gap:8px;align-items:center;flex-wrap:wrap;min-width:0}
.search-wrap{position:relative;flex:1;min-width:200px;display:flex;align-items:center}
#filter{
  width:100%;padding:8px 34px 8px 12px;border:1px solid var(--border);border-radius:8px;
  font-size:13px;background:var(--bg);color:var(--text);min-width:0;
}
#filter::placeholder{color:var(--subtle)}
#filter:focus{border-color:var(--accent)}
.clear-btn{
  position:absolute;right:8px;border:none;background:transparent;color:var(--subtle);
  cursor:pointer;font-size:15px;line-height:1;padding:2px 5px;border-radius:4px;display:none;
}
.clear-btn.show{display:inline-flex;align-items:center;justify-content:center}
.clear-btn:hover{color:var(--text);background:var(--surface)}
.chips{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.chip{
  border:1px solid var(--border);background:var(--surface);color:var(--muted);
  border-radius:999px;padding:4px 11px;font-size:12px;font-weight:600;cursor:pointer;
  transition:background .15s,color .15s,border-color .15s;white-space:nowrap;
}
.chip:hover{border-color:var(--accent);color:var(--text)}
.chip[aria-pressed="true"]{background:var(--accent);color:#fff;border-color:var(--accent)}
#count{font-size:12px;color:var(--subtle);margin-left:auto;font-variant-numeric:tabular-nums;white-space:nowrap}
.table-wrap{
  width:100%;max-width:100%;overflow-x:auto;-webkit-overflow-scrolling:touch;
  background:var(--card);border:1px solid var(--border);border-radius:10px;box-shadow:var(--shadow);
}
table{width:100%;border-collapse:collapse}
th{
  background:var(--surface);padding:10px 12px;text-align:left;font-size:12px;
  color:var(--subtle);border-bottom:1px solid var(--border);white-space:nowrap;font-weight:600;
}
td{
  padding:11px 12px;border-bottom:1px solid var(--row);font-size:13px;
  vertical-align:middle;word-break:break-word;
}
tr:last-child td{border-bottom:none}
tbody tr:hover td{background:var(--hover)}
.ts-cell{white-space:nowrap;font-variant-numeric:tabular-nums;font-size:12px;color:var(--muted)}
.url-cell{min-width:0;max-width:360px}
.url-wrap{display:flex;align-items:flex-start;gap:6px;min-width:0}
.url-text{overflow-wrap:anywhere;word-break:break-word;font-weight:500;color:var(--text);min-width:0}
.copy-mini{
  flex-shrink:0;border:1px solid var(--border);background:var(--surface);color:var(--muted);
  border-radius:5px;padding:1px 6px;font-size:11px;cursor:pointer;line-height:1.4;
}
.copy-mini:hover{border-color:var(--accent);color:var(--accent)}
.metrics-cell{font-size:12px;color:var(--muted);white-space:nowrap;font-variant-numeric:tabular-nums}
.badge-type{
  display:inline-block;font-size:10px;padding:1px 6px;border-radius:4px;
  font-weight:700;margin-top:4px;letter-spacing:.3px;
}
.badge-html{background:var(--html-bg);color:var(--html-fg)}
.badge-json{background:var(--json-bg);color:var(--json-fg)}
.badge{
  display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;
  font-weight:700;white-space:nowrap;
}
.badge-HIGH{background:var(--high-bg);color:var(--high)}
.badge-MEDIUM{background:var(--med-bg);color:var(--med)}
.badge-LOW{background:var(--low-bg);color:var(--low)}
.badge-UNKNOWN{background:var(--unk-bg);color:var(--unk)}
.actions-cell{white-space:nowrap}
.actions-group{display:inline-flex;align-items:center;gap:6px;flex-wrap:wrap}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
a.view-btn{
  display:inline-flex;align-items:center;padding:4px 10px;background:var(--accent);
  color:#fff !important;border-radius:6px;font-size:12px;font-weight:600;white-space:nowrap;
}
a.view-btn:hover{background:var(--accent-hover);text-decoration:none}
a.json-btn,button.preview-btn{
  display:inline-flex;align-items:center;padding:4px 9px;background:var(--surface);
  color:var(--text) !important;border:1px solid var(--border);border-radius:6px;
  font-size:12px;font-weight:600;cursor:pointer;white-space:nowrap;
}
a.json-btn:hover,button.preview-btn:hover{border-color:var(--accent);color:var(--accent) !important;text-decoration:none}
.state-card{
  background:var(--card);border:1px solid var(--border);border-radius:10px;
  padding:36px 20px;text-align:center;color:var(--muted);box-shadow:var(--shadow);
}
.state-title{font-size:15px;font-weight:700;color:var(--text);margin-bottom:6px}
.state-sub{font-size:12px;color:var(--subtle);margin-top:6px;overflow-wrap:anywhere}
.cmd-box{
  display:inline-flex;align-items:center;gap:8px;flex-wrap:wrap;justify-content:center;
  margin-top:12px;padding:8px 12px;border-radius:8px;background:var(--surface);
  border:1px solid var(--border);max-width:100%;
}
.cmd-box code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px;overflow-wrap:anywhere}
.spinner{
  width:24px;height:24px;border:3px solid var(--border);border-top-color:var(--accent);
  border-radius:50%;animation:spin .8s linear infinite;margin:0 auto 10px;
}
@keyframes spin{to{transform:rotate(360deg)}}
.modal-backdrop{
  position:fixed;inset:0;background:rgba(15,23,42,.6);display:flex;align-items:center;
  justify-content:center;padding:16px;z-index:100;
}
.modal-backdrop[hidden]{display:none}
.modal{
  width:100%;max-width:760px;max-height:86vh;display:flex;flex-direction:column;
  background:var(--card);border:1px solid var(--border);border-radius:12px;
  box-shadow:0 16px 40px rgba(0,0,0,.35);overflow:hidden;
}
.modal-head{
  display:flex;align-items:center;justify-content:space-between;gap:10px;
  padding:12px 16px;border-bottom:1px solid var(--border);background:var(--surface);
}
.modal-title{font-size:14px;font-weight:700;overflow-wrap:anywhere;min-width:0}
.modal-tools{display:flex;align-items:center;gap:6px;flex-shrink:0}
.modal-body{
  padding:14px 16px;overflow:auto;flex:1;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;
  font-size:12px;line-height:1.5;white-space:pre-wrap;word-break:break-word;
  background:var(--bg);color:var(--text);
}
.toast{
  position:fixed;bottom:18px;right:18px;background:#0f172a;color:#f8fafc;
  padding:8px 14px;border-radius:8px;font-size:12px;font-weight:600;
  box-shadow:0 8px 24px rgba(0,0,0,.28);opacity:0;transform:translateY(8px);
  pointer-events:none;transition:opacity .18s,transform .18s;z-index:200;
}
.toast.show{opacity:1;transform:translateY(0)}
.footer{text-align:center;color:var(--subtle);font-size:11px;margin-top:16px}
@media (max-width: 640px){
  body{padding:12px 10px}
  h1{font-size:17px}
  .kpi-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
  .kpi{padding:8px 10px}
  .kpi-val{font-size:18px}
  .controls{padding:10px}
  .search-wrap{min-width:100%}
  #count{margin-left:0;width:100%}
  .table-wrap{border:none;background:transparent;box-shadow:none;overflow:visible}
  table,thead,tbody,tr,td{display:block;width:100%}
  thead{display:none}
  tbody tr{
    background:var(--card);border:1px solid var(--border);border-radius:10px;
    padding:10px 12px;margin-bottom:10px;box-shadow:var(--shadow);
  }
  tbody tr:hover td{background:transparent}
  td{
    padding:4px 0;border-bottom:none;display:flex;align-items:flex-start;
    justify-content:space-between;gap:8px;
  }
  td::before{
    content:attr(data-label);font-size:11px;font-weight:600;color:var(--subtle);
    flex-shrink:0;min-width:44px;padding-top:2px;
  }
  .url-cell{max-width:none}
  .url-wrap{flex:1;justify-content:flex-end;text-align:right}
  .metrics-cell,.ts-cell{white-space:normal;text-align:right}
  .actions-cell{padding-top:8px;margin-top:4px;border-top:1px solid var(--row)}
  .actions-group{justify-content:flex-end;width:100%}
}
</style>
</head>
<body>
<div class="container">
  <header class="topbar">
    <h1>📋 Relay Audit 报告列表</h1>
    <div class="header-actions">
      <a href="/" class="refresh-btn" id="refreshBtn" aria-label="刷新报告列表">↻ 刷新</a>
      <button type="button" class="btn-ghost" id="themeToggle" aria-label="切换浅色或深色主题">🌓 主题</button>
    </div>
  </header>
  <main>
    <section class="kpi-grid" aria-label="报告概览统计">
      <div class="kpi"><div class="kpi-label">报告总数</div><div class="kpi-val" id="kpiTotal">-</div></div>
      <div class="kpi kpi-high"><div class="kpi-label">高风险 (HIGH)</div><div class="kpi-val" id="kpiHigh">-</div></div>
      <div class="kpi kpi-med"><div class="kpi-label">中风险 (MEDIUM)</div><div class="kpi-val" id="kpiMed">-</div></div>
      <div class="kpi kpi-low"><div class="kpi-label">低风险 (LOW)</div><div class="kpi-val" id="kpiLow">-</div></div>
    </section>
    <section class="controls" aria-label="搜索与筛选">
      <div class="filter-bar">
        <div class="search-wrap">
          <input id="filter" type="search" autocomplete="off" placeholder="按目标 / 风险 / 类型过滤..." aria-label="按目标、风险或类型过滤报告">
          <button type="button" class="clear-btn" id="clearFilter" aria-label="清空搜索" title="清空 (Esc)">×</button>
        </div>
        <span id="count" aria-live="polite"></span>
      </div>
      <div class="chips" role="group" aria-label="按风险与格式快速筛选" id="chipBar">
        <button type="button" class="chip" data-filter="ALL" aria-pressed="true">全部</button>
        <button type="button" class="chip" data-filter="HIGH" aria-pressed="false">HIGH</button>
        <button type="button" class="chip" data-filter="MEDIUM" aria-pressed="false">MEDIUM</button>
        <button type="button" class="chip" data-filter="LOW" aria-pressed="false">LOW</button>
        <button type="button" class="chip" data-filter="html" aria-pressed="false">HTML</button>
        <button type="button" class="chip" data-filter="json" aria-pressed="false">JSON</button>
      </div>
    </section>
    <div id="app" aria-live="polite">
      <div class="state-card" role="status"><div class="spinner" aria-hidden="true"></div><div class="state-title">正在加载历史报告...</div></div>
    </div>
  </main>
  <footer class="footer">Relay Audit · 点击查看按钮在新标签页打开 HTML 报告 · 按 Esc 清空筛选或关闭预览</footer>
</div>

<div class="modal-backdrop" id="jsonModal" role="dialog" aria-modal="true" aria-labelledby="modalTitle" hidden>
  <div class="modal">
    <div class="modal-head">
      <div class="modal-title" id="modalTitle">JSON 预览</div>
      <div class="modal-tools">
        <button type="button" class="btn-ghost" id="copyJsonBtn">复制 JSON</button>
        <a class="json-btn" id="rawJsonLink" href="#" target="_blank" rel="noopener noreferrer">原文件</a>
        <button type="button" class="btn-ghost" id="closeModalBtn" aria-label="关闭预览">关闭</button>
      </div>
    </div>
    <pre class="modal-body" id="modalBody"></pre>
  </div>
</div>
<div class="toast" id="toast" role="status" aria-live="polite"></div>

<script>
let all = [];
let activeChip = 'ALL';
let composing = false;
let lastTrigger = null;
let currentJsonText = '';
let toastTimer = null;

const filterEl = document.getElementById('filter');
const clearBtn = document.getElementById('clearFilter');
const countEl = document.getElementById('count');
const appEl = document.getElementById('app');
const chipBar = document.getElementById('chipBar');
const refreshBtn = document.getElementById('refreshBtn');
const themeToggle = document.getElementById('themeToggle');
const modalEl = document.getElementById('jsonModal');
const modalTitle = document.getElementById('modalTitle');
const modalBody = document.getElementById('modalBody');
const rawJsonLink = document.getElementById('rawJsonLink');
const copyJsonBtn = document.getElementById('copyJsonBtn');
const closeModalBtn = document.getElementById('closeModalBtn');
const toastEl = document.getElementById('toast');

function showToast(msg) {
  toastEl.textContent = msg;
  toastEl.classList.add('show');
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toastEl.classList.remove('show'), 2200);
}

function decodeHtml(s) {
  const ta = document.createElement('textarea');
  ta.innerHTML = s || '';
  return ta.value;
}

function copyText(text, label) {
  const done = () => showToast((label || '内容') + '已复制');
  const fail = () => showToast('复制失败，请手动选择复制');
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(text).then(done).catch(() => fallbackCopy(text, done, fail));
  } else {
    fallbackCopy(text, done, fail);
  }
}

function fallbackCopy(text, onOk, onErr) {
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    if (ok) onOk(); else onErr();
  } catch (_) {
    onErr();
  }
}

function initTheme() {
  try {
    const saved = localStorage.getItem('relay-audit-theme');
    if (saved === 'dark' || saved === 'light') {
      document.documentElement.setAttribute('data-theme', saved);
    }
  } catch (_) {}
  updateThemeLabel();
}

function isDarkActive() {
  const attr = document.documentElement.getAttribute('data-theme');
  if (attr === 'dark') return true;
  if (attr === 'light') return false;
  return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
}

function updateThemeLabel() {
  themeToggle.textContent = isDarkActive() ? '☀️ 浅色' : '🌙 深色';
}

themeToggle.addEventListener('click', () => {
  const next = isDarkActive() ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', next);
  try { localStorage.setItem('relay-audit-theme', next); } catch (_) {}
  updateThemeLabel();
});

function updateKpi() {
  document.getElementById('kpiTotal').textContent = String(all.length);
  document.getElementById('kpiHigh').textContent = String(all.filter(r => r.risk_level === 'HIGH').length);
  document.getElementById('kpiMed').textContent = String(all.filter(r => r.risk_level === 'MEDIUM').length);
  document.getElementById('kpiLow').textContent = String(all.filter(r => r.risk_level === 'LOW').length);
}

function syncClearBtn() {
  clearBtn.classList.toggle('show', filterEl.value.length > 0);
}

function render() {
  syncClearBtn();
  const q = filterEl.value.trim().toLowerCase();
  const data = all.filter(r => {
    if (activeChip === 'html' || activeChip === 'json') {
      if (r.type !== activeChip) return false;
    } else if (activeChip !== 'ALL') {
      if ((r.risk_level || 'UNKNOWN') !== activeChip) return false;
    }
    if (!q) return true;
    const hay = ((r.base_url || '') + ' ' + (r.risk_level || '') + ' ' + r.type + ' ' + (r.timestamp || '')).toLowerCase();
    return hay.includes(q);
  });

  countEl.textContent = data.length + ' / ' + all.length + ' 条';
  if (!all.length) {
    appEl.innerHTML =
      '<div class="state-card" role="status">' +
      '<div class="state-title">暂无报告</div>' +
      '<p class="state-sub">运行以下命令生成第一份审计报告：</p>' +
      '<div class="cmd-box"><code>relay-audit --base-url https://api.example.com</code>' +
      '<button type="button" class="copy-mini" data-action="copy-cmd">复制</button></div>' +
      '</div>';
    return;
  }
  if (!data.length) {
    appEl.innerHTML =
      '<div class="state-card" role="status">' +
      '<div class="state-title">暂无匹配报告</div>' +
      '<p class="state-sub">当前搜索或筛选条件没有命中任何记录</p>' +
      '<div style="margin-top:12px"><button type="button" class="btn-ghost" data-action="reset-filter">清空筛选</button></div>' +
      '</div>';
    return;
  }

  const rows = data.map((r, idx) => {
    const riskCls = r.risk_level || 'UNKNOWN';
    const typeBadge = r.type === 'html'
      ? '<span class="badge-type badge-html">HTML</span>'
      : '<span class="badge-type badge-json">JSON</span>';
    const passed = Number(r.tests_passed || 0);
    const total = Number(r.tests_total || 0);
    const findings = Number(r.findings || 0);
    const incomplete = Number(r.incomplete || 0);
    const metricParts = ['发现 ' + findings];
    if (total > 0) metricParts.push('通过 ' + passed + '/' + total);
    if (incomplete > 0) metricParts.push('不足 ' + incomplete);
    const actions = r.type === 'html'
      ? '<a class="view-btn" href="/html/' + r.file + '" target="_blank" rel="noopener noreferrer">查看报告</a>'
      : '<button type="button" class="preview-btn" data-action="preview-json" data-idx="' + idx + '">预览</button>' +
        '<a class="json-btn" href="/api/report/' + r.file + '" target="_blank" rel="noopener noreferrer">JSON</a>';
    return '<tr>' +
      '<td class="ts-cell" data-label="时间"><div>' + r.timestamp + '</div>' + typeBadge + '</td>' +
      '<td class="url-cell" data-label="目标"><div class="url-wrap"><span class="url-text">' + r.base_url + '</span>' +
      '<button type="button" class="copy-mini" data-action="copy-url" data-idx="' + idx + '" aria-label="复制目标地址" title="复制目标地址">复制</button></div></td>' +
      '<td data-label="风险"><span class="badge badge-' + riskCls + '">' + (r.risk_level || '?') + '</span></td>' +
      '<td class="metrics-cell" data-label="概览">' + metricParts.join(' · ') + '</td>' +
      '<td class="actions-cell" data-label="操作"><div class="actions-group">' + actions + '</div></td>' +
      '</tr>';
  }).join('');

  appEl.innerHTML =
    '<div class="table-wrap"><table><thead><tr>' +
    '<th style="width:152px">时间</th><th>目标</th><th style="width:88px">风险</th>' +
    '<th style="width:168px">概览</th><th style="width:128px">操作</th>' +
    '</tr></thead><tbody>' + rows + '</tbody></table></div>';
  appEl._visible = data;
}

function openJsonModal(report, trigger) {
  lastTrigger = trigger || null;
  const rawName = decodeHtml(report.file);
  modalTitle.textContent = rawName;
  modalBody.textContent = '正在加载 JSON 详情...';
  currentJsonText = '';
  rawJsonLink.setAttribute('href', '/api/report/' + encodeURIComponent(rawName));
  modalEl.hidden = false;
  closeModalBtn.focus();
  fetch('/api/report/' + encodeURIComponent(rawName))
    .then(res => { if (!res.ok) throw new Error('HTTP ' + res.status); return res.json(); })
    .then(obj => {
      currentJsonText = JSON.stringify(obj, null, 2);
      modalBody.textContent = currentJsonText;
    })
    .catch(err => {
      modalBody.textContent = '加载失败：' + (err && err.message ? err.message : '未知错误');
    });
}

function closeJsonModal() {
  if (modalEl.hidden) return;
  modalEl.hidden = true;
  if (lastTrigger && typeof lastTrigger.focus === 'function') lastTrigger.focus();
  lastTrigger = null;
}

function resetFilters() {
  filterEl.value = '';
  activeChip = 'ALL';
  chipBar.querySelectorAll('.chip').forEach(btn => {
    btn.setAttribute('aria-pressed', btn.dataset.filter === 'ALL' ? 'true' : 'false');
  });
  render();
}

function loadReports() {
  appEl.innerHTML = '<div class="state-card" role="status"><div class="spinner" aria-hidden="true"></div><div class="state-title">正在加载历史报告...</div></div>';
  fetch('/api/reports', { cache: 'no-cache' })
    .then(r => { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); })
    .then(data => {
      all = Array.isArray(data) ? data : [];
      updateKpi();
      render();
    })
    .catch(err => {
      appEl.innerHTML =
        '<div class="state-card" role="alert">' +
        '<div class="state-title">加载报告列表失败</div>' +
        '<p class="state-sub">' + String(err && err.message ? err.message : '无法连接本地报告服务') + '</p>' +
        '<div style="margin-top:12px"><button type="button" class="btn-ghost" data-action="retry-load">重试</button></div>' +
        '</div>';
    });
}

filterEl.addEventListener('compositionstart', () => { composing = true; });
filterEl.addEventListener('compositionend', () => { composing = false; render(); });
filterEl.addEventListener('input', e => { if (!composing && !e.isComposing) render(); });
clearBtn.addEventListener('click', () => { filterEl.value = ''; filterEl.focus(); render(); });

chipBar.addEventListener('click', e => {
  const btn = e.target.closest('.chip');
  if (!btn) return;
  activeChip = btn.dataset.filter || 'ALL';
  chipBar.querySelectorAll('.chip').forEach(b => b.setAttribute('aria-pressed', b === btn ? 'true' : 'false'));
  render();
});

appEl.addEventListener('click', e => {
  const btn = e.target.closest('[data-action]');
  if (!btn) return;
  const action = btn.dataset.action;
  if (action === 'copy-cmd') {
    copyText('relay-audit --base-url https://api.example.com', '命令');
  } else if (action === 'reset-filter') {
    resetFilters();
    filterEl.focus();
  } else if (action === 'retry-load') {
    loadReports();
  } else if (action === 'copy-url' || action === 'preview-json') {
    const idx = Number(btn.dataset.idx);
    const list = appEl._visible || [];
    const item = list[idx];
    if (!item) return;
    if (action === 'copy-url') {
      copyText(decodeHtml(item.base_url), '目标地址');
    } else {
      openJsonModal(item, btn);
    }
  }
});

refreshBtn.addEventListener('click', e => {
  e.preventDefault();
  loadReports();
});

copyJsonBtn.addEventListener('click', () => {
  if (currentJsonText) copyText(currentJsonText, 'JSON 内容');
});
closeModalBtn.addEventListener('click', closeJsonModal);
modalEl.addEventListener('click', e => { if (e.target === modalEl) closeJsonModal(); });

document.addEventListener('keydown', e => {
  if (e.key !== 'Escape') return;
  if (!modalEl.hidden) {
    e.preventDefault();
    closeJsonModal();
    return;
  }
  if (filterEl.value || activeChip !== 'ALL') {
    e.preventDefault();
    resetFilters();
  }
});

initTheme();
loadReports();
</script>
</body>
</html>"""
)
_INDEX_HTML_BYTES = _INDEX_HTML.encode("utf-8")


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    """Threading HTTP server."""

    daemon_threads = True


class ReportHandler(SimpleHTTPRequestHandler):
    """Serves JSON/HTML report browsing."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, directory=str(REPORTS_DIR), **kwargs)

    def end_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Referrer-Policy", "no-referrer")
        super().end_headers()

    def _validate_host(self) -> bool:
        if _is_allowed_host(self.headers.get("Host", "")):
            return True
        self.send_error(403, "Invalid Host header")
        return False

    def _send_payload(
        self,
        body: bytes,
        content_type: str,
        *,
        cache_control: str,
        head_only: bool = False,
    ) -> None:
        etag = _make_etag(body)
        if _etag_matches(self.headers.get("If-None-Match", ""), etag):
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", cache_control)
            self.send_header("Vary", "Accept-Encoding")
            self.end_headers()
            return
        use_gzip = bool(body) and _accepts_gzip(self.headers.get("Accept-Encoding", ""))
        payload = gzip.compress(body, compresslevel=5) if use_gzip else body
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("ETag", etag)
        self.send_header("Cache-Control", cache_control)
        self.send_header("Vary", "Accept-Encoding")
        if use_gzip:
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if not head_only:
            self.wfile.write(payload)

    def _dispatch(self, *, head_only: bool) -> None:
        if not self._validate_host():
            return
        path = unquote(urlsplit(self.path).path)
        if path == "/":
            self._serve_index(head_only=head_only)
        elif path == "/api/reports":
            self._serve_reports_api(head_only=head_only)
        elif path.startswith("/api/report/"):
            name = _safe_path(path.removeprefix("/api/report/"))
            self._serve_single_json(name, head_only=head_only)
        elif path.startswith("/html/"):
            name = _safe_path(path.removeprefix("/html/"))
            self._serve_html(name, head_only=head_only)
        elif path.endswith((".html", ".htm")):
            name = Path(path).name
            self._serve_html(name, head_only=head_only)
        elif head_only:
            super().do_HEAD()
        else:
            super().do_GET()

    def do_GET(self) -> None:
        self._dispatch(head_only=False)

    def do_HEAD(self) -> None:
        self._dispatch(head_only=True)

    def _serve_html(self, name: str, *, head_only: bool = False) -> None:
        if not name.endswith((".html", ".htm")):
            self.send_response(404)
            self.end_headers()
            return
        filepath = _resolve_inside(name)
        if filepath is None:
            self.send_response(404)
            self.end_headers()
            return
        try:
            data = filepath.read_bytes()
            content_type = mimetypes.guess_type(str(filepath))[0] or "text/html"
            self._send_payload(
                data,
                f"{content_type}; charset=utf-8",
                cache_control="private, max-age=60, must-revalidate",
                head_only=head_only,
            )
        except OSError:
            self.send_response(500)
            self.end_headers()

    def _serve_index(self, *, head_only: bool = False) -> None:
        self._send_payload(
            _INDEX_HTML_BYTES,
            "text/html; charset=utf-8",
            cache_control="no-cache",
            head_only=head_only,
        )

    def _serve_reports_api(self, *, head_only: bool = False) -> None:
        data = json.dumps(list_reports_cached(), ensure_ascii=False).encode("utf-8")
        self._send_payload(
            data,
            "application/json; charset=utf-8",
            cache_control="no-cache",
            head_only=head_only,
        )

    def _serve_single_json(self, name: str, *, head_only: bool = False) -> None:
        if not name.endswith(".json"):
            self.send_response(404)
            self.end_headers()
            return
        filepath = _resolve_inside(name)
        if filepath is None:
            self.send_response(404)
            self.end_headers()
            return
        try:
            data = filepath.read_bytes()
            self._send_payload(
                data,
                "application/json; charset=utf-8",
                cache_control="private, max-age=60, must-revalidate",
                head_only=head_only,
            )
        except OSError:
            self.send_response(500)
            self.end_headers()


def run_server(port: int = 8080, open_browser: bool = True) -> None:
    """Start the report viewer server."""
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    server = ThreadingHTTPServer(("127.0.0.1", port), ReportHandler)
    url = f"http://127.0.0.1:{port}"
    print(f"  [i] Report server started at {url}")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n  [i] Server stopped.")
        server.server_close()
