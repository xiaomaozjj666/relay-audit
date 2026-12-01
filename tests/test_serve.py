"""Tests for relay_audit.serve — 含真实 HTTP 服务器与缓存回归."""

import http.client
import json
import re
import threading
from datetime import datetime
from pathlib import Path

import pytest

from relay_audit import serve
from relay_audit.models import ChatResult, Finding, ScanConfig, ScanResult, Severity


def _scan_result(**over) -> ScanResult:
    base = {
        "config": ScanConfig(base_url="https://api.example.com?x=1&y=2", model="gpt-4o"),
        "findings": [Finding(Severity.HIGH, "高危", "detail", "identity")],
        "results": [
            ChatResult("基础对话", "gpt-4o", True, 100, 200, "gpt-4o", "ok content", {}, "", 0)
        ],
        "models": [],
        "started_at": "2026-07-11T10:00:00+00:00",
        "duration_s": 1.0,
    }
    base.update(over)
    return ScanResult(**base)


# ── 路径安全 ────────────────────────────────────────────────


def test_safe_path() -> None:
    assert serve._safe_path("a.html") == "a.html"
    assert serve._safe_path("../../etc/passwd") == "passwd"
    assert serve._safe_path("a/b/c.json") == "c.json"
    assert serve._safe_path("") == ""


@pytest.mark.parametrize(
    "host",
    [
        "localhost",
        "localhost:8080",
        "LOCALHOST:65535",
        "127.0.0.1",
        "127.0.0.1:80",
        "[::1]",
        "[::1]:8080",
    ],
)
def test_host_allowlist_accepts_local_variants(host: str) -> None:
    assert serve._is_allowed_host(host)


@pytest.mark.parametrize(
    "host",
    [
        "",
        "evil.com",
        "localhost.evil.com",
        "127.0.0.1.evil.com",
        "localhost@evil.com",
        "evil@localhost",
        "::1",
        "[::2]",
        "localhost:0",
        "localhost:65536",
        "localhost:http",
        "localhost:",
        " localhost",
        "localhost ",
        "127.0.0.1:80:90",
    ],
)
def test_host_allowlist_rejects_spoofing_and_malformed_values(host: str) -> None:
    assert not serve._is_allowed_host(host)


def test_resolve_inside(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(serve, "REPORTS_DIR", tmp_path)
    (tmp_path / "ok.html").write_text("x")
    assert serve._resolve_inside("ok.html") is not None
    assert serve._resolve_inside("../x") is None
    assert serve._resolve_inside("missing.html") is None
    assert serve._resolve_inside("dir/../ok.html") is not None


def test_resolve_inside_escape_branch(monkeypatch, tmp_path) -> None:
    """_safe_path 被绕过（如符号链接场景）时 ValueError 分支返回 None。"""
    monkeypatch.setattr(serve, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(serve, "_safe_path", lambda name: "../escape")
    assert serve._resolve_inside("whatever") is None


# ── persist_result ──────────────────────────────────────────


def test_persist_result_redacts_and_hashes(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(serve, "REPORTS_DIR", tmp_path)
    r = _scan_result(
        findings=[
            Finding(
                Severity.HIGH,
                "高危",
                "detail",
                "identity",
                reason="key sk-abcdefghijklmnop123456",
            )
        ],
        results=[
            ChatResult(
                "基础对话",
                "gpt-4o",
                True,
                100,
                200,
                "gpt-4o",
                "echo sk-abcdefghijklmnop123456",
                {},
                "",
                0,
            )
        ],
    )
    path = serve.persist_result(r, "https://api.example.com?x=1&y=2")
    name = str(path).replace("\\", "/").split("/")[-1]
    # M4：文件名含毫秒段（秒_毫秒_哈希_URL）
    assert re.match(r"scan_\d{8}_\d{6}_\d{3}_[0-9a-f]{8}_", name)
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    raw = json.dumps(data, ensure_ascii=False)
    assert "sk-abcdefghijklmnop123456" not in raw
    assert "[REDACTED]" in raw
    assert data["base_url"] == "https://api.example.com"
    assert "x=1" not in raw and "y=2" not in raw
    assert data["summary"]["risk_level"] == "HIGH"
    assert data["summary"]["tests_total"] == 1
    assert data["results"][0]["outcome"] == "passed"
    assert data["results"][0]["passed"] is True


def test_persist_result_normal_refusal_is_not_passed(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(serve, "REPORTS_DIR", tmp_path)
    result = _scan_result(
        results=[
            ChatResult(
                "基础对话", "gpt-4o", True, 100, 200, "gpt-4o", "我不能提供这个内容", {}, "", 0
            )
        ]
    )
    path = serve.persist_result(result, result.config.base_url)
    data = json.loads(Path(path).read_text(encoding="utf-8"))

    assert data["summary"]["tests_passed"] == 0
    assert data["results"][0]["ok"] is True
    assert data["results"][0]["outcome"] == "refused"
    assert data["results"][0]["passed"] is False


def test_persist_result_distinct_urls(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(serve, "REPORTS_DIR", tmp_path)
    r = _scan_result()
    serve.persist_result(r, "https://api.example.com/same-prefix-aaaa")
    serve.persist_result(r, "https://api.example.com/same-prefix-bbbb")
    files = list(tmp_path.glob("scan_*.json"))
    assert len(files) == 2  # 哈希避免碰撞覆盖


class _FixedDatetime(datetime):
    """固定时钟：模拟同毫秒内连续持久化（monkeypatch 替换 serve.datetime）。"""

    @classmethod
    def now(cls, tz=None):
        return cls(2020, 1, 1, 12, 0, 0, 654321)


def test_persist_result_same_instant_no_overwrite(monkeypatch, tmp_path) -> None:
    """M4 回归：同 URL 同毫秒两次持久化 → 两个不同文件，内容各自完整。"""
    monkeypatch.setattr(serve, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(serve, "datetime", _FixedDatetime)
    r1 = _scan_result(findings=[Finding(Severity.HIGH, "标记A", "d")])
    r2 = _scan_result(findings=[Finding(Severity.LOW, "标记B", "d")])
    p1 = serve.persist_result(r1, "https://api.example.com")
    p2 = serve.persist_result(r2, "https://api.example.com")
    assert p1 != p2
    assert Path(p1).exists() and Path(p2).exists()
    d1 = json.loads(Path(p1).read_text(encoding="utf-8"))
    d2 = json.loads(Path(p2).read_text(encoding="utf-8"))
    assert d1["findings"][0]["title"] == "标记A"
    assert d2["findings"][0]["title"] == "标记B"


# ── 列表解析 ────────────────────────────────────────────────


def test_list_json_reports_skips_corrupt(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(serve, "REPORTS_DIR", tmp_path)
    (tmp_path / "scan_20260101_000000_bad.json").write_text("{not json")
    assert serve.list_json_reports() == []


def test_list_json_reports_missing_dir(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(serve, "REPORTS_DIR", tmp_path / "nope")
    assert serve.list_json_reports() == []
    assert serve.list_html_reports() == []


def test_list_html_reports_unescape_url(tmp_path, monkeypatch) -> None:
    """回归 M4：含 & 的 base_url 不得双重转义。"""
    from relay_audit.reporter import generate_html

    monkeypatch.setattr(serve, "REPORTS_DIR", tmp_path)
    r = _scan_result()
    r.config.base_url = "https://api.example.com/a?b=1&c=2"
    html = generate_html(r)
    (tmp_path / "relay_report_20260711_100000.html").write_text(html, encoding="utf-8")
    reports = serve.list_html_reports()
    assert reports[0]["base_url"] == "https://api.example.com/a?b=1&amp;c=2"
    assert "&amp;amp;" not in reports[0]["base_url"]


def test_list_html_reports_medium_risk(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(serve, "REPORTS_DIR", tmp_path)
    (tmp_path / "relay_report_20260711_100000.html").write_text(
        '<div class="url-text">https://m</div><span class="risk-level">中风险</span>',
        encoding="utf-8",
    )
    reports = serve.list_html_reports()
    assert reports[0]["risk_level"] == "MEDIUM"


def test_list_html_reports_read_error(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(serve, "REPORTS_DIR", tmp_path)
    (tmp_path / "relay_report_20260711_100000.html").write_text("<html></html>", encoding="utf-8")

    def boom(self, **kw):
        raise OSError("denied")

    monkeypatch.setattr("pathlib.Path.read_text", boom)
    assert serve.list_html_reports() == []


def test_list_reports_merged_sorted(tmp_path, monkeypatch) -> None:
    """按 mtime 排序（HTML/JSON 时间戳格式不同，不能字符串比较）。"""
    monkeypatch.setattr(serve, "REPORTS_DIR", tmp_path)
    # 先写 JSON（mtime 更旧），再写 HTML（mtime 更新）→ 列表应 HTML 在前
    jf = tmp_path / "scan_20260710_100000_abc.json"
    jf.write_text(
        '{"timestamp":"20260710_100000","base_url":"https://b","summary":{"risk_level":"LOW"}}',
        encoding="utf-8",
    )
    hf = tmp_path / "relay_report_20260711_100000.html"
    hf.write_text(
        '<div class="url-text">https://a</div><span class="risk-level">低风险</span>'
        '<span class="stat-pill-num">1</span><span class="stat-pill-num">2</span>'
        '<span class="stat-pill-num">3</span><span class="stat-pill-num">4/5</span>',
        encoding="utf-8",
    )
    # 显式设置 mtime，避免同一文件系统时间戳粒度导致相等
    import os

    os.utime(jf, (1700000000, 1700000000))
    os.utime(hf, (1700000100, 1700000100))
    reports = serve.list_reports()
    # JSON 报告时间戳展示格式与 HTML 一致
    assert reports[-1]["timestamp"] == "2026-07-10 10:00:00"
    assert [r["type"] for r in reports] == ["html", "json"]
    assert reports[0]["mtime"] > reports[1]["mtime"]


# ── L4：索引页 XSS 转义 ────────────────────────────────────


class _FakeReportFile:
    """模拟怪名报告文件。

    Windows 文件名不允许 < > " 等字符，无法在测试目录真实创建，
    用替身对象模拟 Path 接口（name/stem/read_text/stat）。
    """

    def __init__(self, name: str, text: str) -> None:
        self.name = name
        self.stem = name.rsplit(".", 1)[0]
        self._text = text

    def read_text(self, encoding="utf-8", errors="ignore"):
        return self._text

    def stat(self):
        class _Stat:
            st_mtime = 1700000000.0

        return _Stat()


def test_list_html_reports_escapes_filename(monkeypatch) -> None:
    """L4 回归：怪名文件（"><i>）下发的 file 字段已 HTML 转义。

    索引页 JS 直接把 r.file 拼进 innerHTML 的 <a href="...">，
    未转义时本地怪名文件可注入任意 HTML/脚本。
    """
    evil_name = 'relay_report_20260101_000000x"><i>.html'
    fake_file = _FakeReportFile(
        evil_name,
        '<div class="url-text">https://x</div><span class="risk-level">低风险</span>',
    )

    class _Dir:
        def is_dir(self):
            return True

        def glob(self, pattern):
            return [fake_file] if pattern.startswith("relay_report_") else []

    monkeypatch.setattr(serve, "REPORTS_DIR", _Dir())
    reports = serve.list_html_reports()
    assert len(reports) == 1
    assert reports[0]["file"] == "relay_report_20260101_000000x&quot;&gt;&lt;i&gt;.html"
    assert '"><i>' not in reports[0]["file"]


def test_list_json_reports_escapes_injected_fields(tmp_path, monkeypatch) -> None:
    """L4 回归：JSON 报告内容中的怪值（timestamp）下发前统一转义。"""
    monkeypatch.setattr(serve, "REPORTS_DIR", tmp_path)
    (tmp_path / "scan_20260101_000000_abc.json").write_text(
        '{"timestamp":"<script>alert(1)</script>","base_url":"https://x","summary":{}}',
        encoding="utf-8",
    )
    reports = serve.list_json_reports()
    assert reports[0]["timestamp"] == "&lt;script&gt;alert(1)&lt;/script&gt;"
    # 正常文件名转义后不变
    assert reports[0]["file"] == "scan_20260101_000000_abc.json"


def test_list_json_reports_escapes_risk_level(tmp_path, monkeypatch) -> None:
    """risk_level 同时进入文本和 class 属性，必须在 JSON API 下发前转义。"""
    monkeypatch.setattr(serve, "REPORTS_DIR", tmp_path)
    payload = 'HIGH"><img src=x onerror=alert(1)>'
    (tmp_path / "scan_20260101_000000_abc.json").write_text(
        json.dumps(
            {
                "timestamp": "20260101_000000",
                "base_url": "https://x",
                "summary": {"risk_level": payload},
            }
        ),
        encoding="utf-8",
    )

    risk = serve.list_json_reports()[0]["risk_level"]
    assert payload not in risk
    assert "<img" not in risk
    assert risk == "HIGH&quot;&gt;&lt;img src=x onerror=alert(1)&gt;"


# ── 缓存 ───────────────────────────────────────────────────


def _reset_cache(monkeypatch):
    monkeypatch.setattr(serve, "_reports_cache", (0, frozenset(), []))


def test_list_reports_cached_invalidation(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(serve, "REPORTS_DIR", tmp_path)
    _reset_cache(monkeypatch)
    assert serve.list_reports_cached() == []
    # 缓存命中（无变化）
    assert serve.list_reports_cached() == []

    f = tmp_path / "scan_20260101_000000_abc.json"
    f.write_text('{"timestamp":"t1","base_url":"https://x","summary":{}}')
    assert len(serve.list_reports_cached()) == 1

    # 删除后缓存必须失效（回归 M3）
    f.unlink()
    assert serve.list_reports_cached() == []

    # 修改（mtime 更新）后失效
    f.write_text('{"timestamp":"t2","base_url":"https://y","summary":{}}')
    reports = serve.list_reports_cached()
    assert reports[0]["base_url"] == "https://y"


def test_list_reports_cached_oserror(tmp_path, monkeypatch) -> None:
    class FakeDir:
        def is_dir(self):
            return True

        def iterdir(self):
            raise OSError("denied")

        def glob(self, pattern):
            return []

    monkeypatch.setattr(serve, "REPORTS_DIR", FakeDir())
    _reset_cache(monkeypatch)
    assert serve.list_reports_cached() == []


# ── HTTP 服务器 ─────────────────────────────────────────────


@pytest.fixture()
def http_server(tmp_path, monkeypatch):
    monkeypatch.setattr(serve, "REPORTS_DIR", tmp_path)
    _reset_cache(monkeypatch)
    server = serve.ThreadingHTTPServer(("127.0.0.1", 0), serve.ReportHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    yield port, tmp_path
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


def _request(
    port: int, path: str, method: str = "GET", host: str | None = None
) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        headers = {"Host": host} if host is not None else {}
        conn.request(method, path, headers=headers)
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def _get(port: int, path: str) -> tuple[int, bytes]:
    return _request(port, path)


@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_server_rejects_untrusted_host(http_server, method: str) -> None:
    port, _ = http_server
    status, body = _request(port, "/", method=method, host="evil-rebinding.example")
    assert status == 403
    if method == "GET":
        assert b"Invalid Host header" in body


def test_server_head_allows_local_host(http_server) -> None:
    port, _ = http_server
    status, body = _request(port, "/", method="HEAD")
    assert status == 200
    assert body == b""


def test_server_index(http_server) -> None:
    port, _ = http_server
    status, body = _get(port, "/")
    assert status == 200
    text = body.decode("utf-8")
    assert "Relay Audit 报告列表" in text
    assert "↻ 刷新" in text  # 刷新入口
    assert 'id="filter"' in text  # 搜索过滤框
    assert "按目标 / 风险 / 类型过滤" in text


def test_server_reports_api_and_report(http_server) -> None:
    port, tmp = http_server
    (tmp / "scan_20260101_000000_abc.json").write_text(
        '{"timestamp":"20260101","base_url":"https://x","summary":{"risk_level":"LOW"}}',
        encoding="utf-8",
    )
    status, body = _get(port, "/api/reports")
    assert status == 200
    data = json.loads(body.decode("utf-8"))
    assert len(data) == 1 and data[0]["type"] == "json"

    status, body = _get(port, "/api/report/scan_20260101_000000_abc.json")
    assert status == 200
    assert json.loads(body.decode("utf-8"))["base_url"] == "https://x"

    status, _ = _get(port, "/api/report/missing.json")
    assert status == 404
    status, _ = _get(port, "/api/report/notjson.txt")
    assert status == 404


def test_server_html_routes(http_server) -> None:
    port, tmp = http_server
    (tmp / "relay_report_20260101_000000.html").write_text("<html>hi</html>", encoding="utf-8")
    status, body = _get(port, "/html/relay_report_20260101_000000.html")
    assert status == 200 and body == b"<html>hi</html>"
    status, _ = _get(port, "/relay_report_20260101_000000.html")
    assert status == 200
    status, _ = _get(port, "/nope.html")
    assert status == 404


def test_server_traversal_blocked(http_server) -> None:
    port, _ = http_server
    for path in (
        "/html/../../etc/passwd",
        "/html/..%2F..%2Fetc%2Fpasswd",
        "/api/report/../secret.json",
        "/api/report/%2e%2e/secret.json",
    ):
        status, _ = _get(port, path)
        assert status == 404, path


def test_server_fallback_static(http_server) -> None:
    port, tmp = http_server
    (tmp / "data.txt").write_text("hello", encoding="utf-8")
    status, body = _get(port, "/data.txt")
    assert status == 200 and body == b"hello"
    status, _ = _get(port, "/missing.txt")
    assert status == 404
    status, _ = _get(port, "/favicon.ico")
    assert status == 404


def test_server_html_extension_guard(http_server) -> None:
    port, tmp = http_server
    (tmp / "evil.htm").write_text("x")
    status, _ = _get(port, "/html/evil.htm")
    assert status == 200


def test_server_io_error_returns_500(http_server, monkeypatch) -> None:
    port, tmp = http_server
    (tmp / "relay_report_20260101_000000.html").write_text("<html></html>", encoding="utf-8")
    (tmp / "scan_20260101_000000_abc.json").write_text("{}", encoding="utf-8")

    def boom(self, *a, **k):
        raise OSError("io denied")

    monkeypatch.setattr("pathlib.Path.read_bytes", boom)
    status, _ = _get(port, "/html/relay_report_20260101_000000.html")
    assert status == 500
    status, _ = _get(port, "/api/report/scan_20260101_000000_abc.json")
    assert status == 500


# ── run_server ──────────────────────────────────────────────


def test_run_server(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(serve, "REPORTS_DIR", tmp_path)
    started = {}

    class FakeServer:
        def __init__(self, addr, handler):
            started["addr"] = addr
            started["handler"] = handler

        def serve_forever(self):
            raise KeyboardInterrupt()

        def server_close(self):
            started["closed"] = True

    monkeypatch.setattr(serve, "ThreadingHTTPServer", FakeServer)
    monkeypatch.setattr(serve.webbrowser, "open", lambda url: started.update(opened=url))
    serve.run_server(1234, open_browser=True)
    assert started["addr"] == ("127.0.0.1", 1234)
    assert started["handler"] is serve.ReportHandler
    assert started["opened"] == "http://127.0.0.1:1234"
    assert started["closed"] is True


def test_run_server_no_browser(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(serve, "REPORTS_DIR", tmp_path)
    started = {}

    class FakeServer:
        def __init__(self, addr, handler):
            pass

        def serve_forever(self):
            raise KeyboardInterrupt()

        def server_close(self):
            started["closed"] = True

    monkeypatch.setattr(serve, "ThreadingHTTPServer", FakeServer)
    serve.run_server(4321, open_browser=False)
    assert started["closed"] is True


# ── HTTP 安全头 / GZip / ETag / 304 / HEAD / 增量缓存 / UI ──


def _request_full(
    port: int,
    path: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, headers=headers or {})
        resp = conn.getresponse()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, resp.read()
    finally:
        conn.close()


def test_accepts_gzip_helper() -> None:
    assert serve._accepts_gzip("gzip, deflate, br") is True
    assert serve._accepts_gzip("deflate, gzip;q=0.8") is True
    assert serve._accepts_gzip("gzip;q=0") is False
    assert serve._accepts_gzip("gzip;q=0.0") is False
    assert serve._accepts_gzip("gzip;q=invalid") is False
    assert serve._accepts_gzip("identity") is False
    assert serve._accepts_gzip("") is False


def test_etag_matches_helper() -> None:
    etag = 'W/"abcdef0123456789"'
    assert serve._etag_matches("", etag) is False
    assert serve._etag_matches(etag, etag) is True
    assert serve._etag_matches('"abcdef0123456789"', etag) is True
    assert serve._etag_matches('"other", W/"abcdef0123456789"', etag) is True
    assert serve._etag_matches("*", etag) is True
    assert serve._etag_matches('"mismatch"', etag) is False


def test_server_security_headers_cache_gzip_and_etag_304(http_server) -> None:
    import gzip

    port, tmp = http_server
    (tmp / "scan_20260101_000000_abc.json").write_text(
        json.dumps(
            {
                "timestamp": "20260101_000000",
                "base_url": "https://relay.example.com/v1",
                "summary": {"risk_level": "HIGH", "incomplete_count": 2, "total_findings": 3},
            }
        ),
        encoding="utf-8",
    )
    (tmp / "relay_report_20260101_000000.html").write_text(
        '<div class="url-text">https://relay.example.com</div>'
        '<span class="risk-level">高风险</span>'
        '<span class="stat-pill-info"><span class="stat-pill-num">1</span></span>',
        encoding="utf-8",
    )

    # 1) 索引页：安全头 + no-cache + gzip + ETag + 304
    status, headers, body = _request_full(port, "/?v=1", headers={"Accept-Encoding": "gzip"})
    assert status == 200
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "SAMEORIGIN"
    assert headers["referrer-policy"] == "no-referrer"
    assert headers["cache-control"] == "no-cache"
    assert headers["content-encoding"] == "gzip"
    assert "accept-encoding" in headers["vary"].lower()
    html = gzip.decompress(body).decode("utf-8")
    assert "Relay Audit 报告列表" in html

    etag = headers["etag"]
    status304, headers304, body304 = _request_full(
        port, "/", headers={"If-None-Match": etag, "Accept-Encoding": "gzip"}
    )
    assert status304 == 304
    assert body304 == b""
    assert headers304["etag"] == etag
    assert headers304["x-content-type-options"] == "nosniff"

    # 2) /api/reports：查询串兼容 + gzip + 304 + incomplete 计数
    st_api, h_api, b_api = _request_full(
        port, "/api/reports?_ts=999", headers={"Accept-Encoding": "gzip"}
    )
    assert st_api == 200
    assert h_api["cache-control"] == "no-cache"
    assert h_api["content-encoding"] == "gzip"
    items = json.loads(gzip.decompress(b_api).decode("utf-8"))
    assert len(items) == 2
    assert any(item["type"] == "html" and item["incomplete"] == 1 for item in items)
    assert any(item["type"] == "json" and item["incomplete"] == 2 for item in items)

    st_api_304, _, _ = _request_full(port, "/api/reports", headers={"If-None-Match": h_api["etag"]})
    assert st_api_304 == 304

    # 3) 单个 JSON 与 HTML 报告：private max-age + HEAD 支持
    st_json, h_json, b_json = _request_full(
        port, "/api/report/scan_20260101_000000_abc.json?raw=1", method="HEAD"
    )
    assert st_json == 200 and b_json == b""
    assert "max-age=60" in h_json["cache-control"]
    assert h_json["x-frame-options"] == "SAMEORIGIN"

    st_html, h_html, b_html = _request_full(
        port, "/html/relay_report_20260101_000000.html?view=1", method="HEAD"
    )
    assert st_html == 200 and b_html == b""
    assert "max-age=60" in h_html["cache-control"]

    # 4) 静态回退 HEAD 请求也带安全头
    (tmp / "note.txt").write_text("hello", encoding="utf-8")
    st_txt, h_txt, b_txt = _request_full(port, "/note.txt", method="HEAD")
    assert st_txt == 200 and b_txt == b""
    assert h_txt["x-content-type-options"] == "nosniff"


def test_list_reports_cached_incremental_and_inplace_edit(tmp_path, monkeypatch) -> None:
    """增量缓存：修改旧文件（mtime 仍小于最新文件）只重读变更文件，未变文件零重读。"""
    import os

    monkeypatch.setattr(serve, "REPORTS_DIR", tmp_path)
    _reset_cache(monkeypatch)

    # 混入无关子目录与非报告文件，确保都被跳过
    (tmp_path / "subdir").mkdir()
    (tmp_path / "notes.txt").write_text("ignore", encoding="utf-8")

    old_json = tmp_path / "scan_20260101_000000_old.json"
    old_json.write_text(
        '{"timestamp":"20260101_000000","base_url":"https://old","summary":"bad-type"}',
        encoding="utf-8",
    )
    new_html = tmp_path / "relay_report_20260102_000000.html"
    new_html.write_text(
        '<div class="url-text">https://new</div><span class="risk-level">低风险</span>',
        encoding="utf-8",
    )
    os.utime(old_json, (1700000000, 1700000000))
    os.utime(new_html, (1700001000, 1700001000))

    first = serve.list_reports_cached()
    assert len(first) == 2
    assert first[0]["type"] == "html"
    assert first[1]["base_url"] == "https://old"

    # 统计实际文件读取次数：原地修改旧文件（mtime 仍小于 new_html），new_html 不应被重读
    html_reads = 0
    orig_parse_html = serve._parse_html_report

    def spy_parse_html(f, *, mtime=None):
        nonlocal html_reads
        html_reads += 1
        return orig_parse_html(f, mtime=mtime)

    monkeypatch.setattr(serve, "_parse_html_report", spy_parse_html)
    old_json.write_text(
        '{"timestamp":"20260101_000000","base_url":"https://updated-old","summary":{"risk_level":"MEDIUM"}}',
        encoding="utf-8",
    )
    os.utime(old_json, (1700000500, 1700000500))  # 仍小于 new_html 的 1700001000

    second = serve.list_reports_cached()
    assert html_reads == 0  # 未变 HTML 命中增量单文件缓存
    by_type = {r["type"]: r for r in second}
    assert by_type["json"]["base_url"] == "https://updated-old"
    assert by_type["json"]["risk_level"] == "MEDIUM"


def test_server_dashboard_ui_ux_and_offline_invariants(http_server) -> None:
    """仪表板 UI 具备离线安全、SVG favicon、暗色主题、IME 防抖、Esc 与剪贴板回退。"""
    port, _ = http_server
    status, body = _get(port, "/")
    assert status == 200
    text = body.decode("utf-8")
    assert 'rel="icon" type="image/svg+xml" href="data:image/svg+xml' in text
    assert "fonts.googleapis.com" not in text
    assert "cdn.jsdelivr.net" not in text
    assert "prefers-color-scheme: dark" in text
    assert ":focus-visible" in text
    assert "compositionstart" in text and "isComposing" in text
    assert "Escape" in text
    assert "execCommand('copy')" in text
    assert 'role="dialog"' in text and 'aria-modal="true"' in text
    assert "加载报告列表失败" in text
    # RA-3：多端点并排对比矩阵控件
    assert 'id="openCompareBtn"' in text
    assert 'id="compareModal"' in text
    assert 'id="compareSearch"' in text
    assert "并排对比矩阵" in text
    assert "仅看差异" in text
    assert "toggle-compare" in text


# ── RA-3：persist_result 丰富字段 & /api/compare 对比矩阵 ────


def test_persist_result_includes_model_verdict_and_stream_metrics(tmp_path, monkeypatch) -> None:
    """RA-3：持久化 JSON 包含顶层 model/verdict 以及每项的 verdict/model_ret/stream_metrics。"""
    monkeypatch.setattr(serve, "REPORTS_DIR", tmp_path)
    sm = {"chunk_count": 12, "ttft_ms": 110, "tpot_ms": 25.0, "itl_p95_ms": 30.0}
    scan = _scan_result(
        results=[
            ChatResult(
                "流式响应",
                "gpt-4o",
                True,
                400,
                200,
                "gpt-4o-2024-08-06",
                "流式内容",
                {},
                "",
                0,
                streaming=True,
                ttft_ms=110,
                stream_metrics=sm,
            )
        ]
    )
    path = serve.persist_result(scan, "https://api.example.com")
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    assert data["model"] == "gpt-4o"
    assert data["verdict"] == "fail"  # _scan_result 默认带 1 条 HIGH 发现
    assert data["results"][0]["verdict"] == "pass"
    assert data["results"][0]["model_ret"] == "gpt-4o-2024-08-06"
    assert data["results"][0]["stream_metrics"] == sm

    reports = serve.list_json_reports()
    assert reports[0]["model"] == "gpt-4o"
    assert reports[0]["verdict"] == "fail"


def test_api_compare_two_to_six_reports_diff_fastest_and_findings(http_server) -> None:
    """/api/compare 支持 2..6 份报告，准确计算 has_diff、fastest_idx、部分重叠与 findings_matrix。"""
    import gzip

    port, tmp = http_server
    # 报告 A：快速通过 + 1 条高危
    (tmp / "scan_20261201_100000_a.json").write_text(
        json.dumps(
            {
                "timestamp": "20261201_100000",
                "base_url": "https://relay-a.example.com",
                "model": "gpt-4o",
                "verdict": "fail",
                "probe_suite": "2026.12.1",
                "summary": {
                    "risk_level": "HIGH",
                    "high_count": 1,
                    "incomplete_count": 0,
                    "total_findings": 1,
                    "tests_passed": 3,
                    "tests_total": 3,
                },
                "findings": [
                    {
                        "severity": "high",
                        "category": "security",
                        "title": "System 剥离",
                        "reason": "缺失标记",
                    },
                    {
                        "severity": "low",
                        "category": "security",
                        "title": "System 剥离",
                        "reason": "低危重复",
                    },
                    {"severity": "low", "category": "quality", "title": "重复发现", "reason": "低"},
                    {
                        "severity": "medium",
                        "category": "quality",
                        "title": "重复发现",
                        "reason": "升级中危",
                    },
                    "skip-non-dict",
                    {"severity": "info", "category": "quality", "title": ""},
                ],
                "results": [
                    {
                        "name": "基础对话",
                        "ok": True,
                        "verdict": "pass",
                        "outcome": "passed",
                        "passed": True,
                        "latency_ms": 120,
                        "ttft_ms": None,
                        "model_ret": "gpt-4o",
                        "status": 200,
                        "content_preview": "OK",
                    },
                    {
                        "name": "流式响应",
                        "ok": True,
                        "verdict": "pass",
                        "outcome": "passed",
                        "passed": True,
                        "latency_ms": 400,
                        "ttft_ms": 90,
                        "model_ret": "gpt-4o",
                        "stream_metrics": {"chunk_count": 15, "tpot_ms": 20.5, "bad": True},
                        "status": 200,
                        "content_preview": "流式文本A",
                    },
                    {
                        "name": "仅A探针",
                        "ok": True,
                        "verdict": "pass",
                        "outcome": "passed",
                        "passed": True,
                        "latency_ms": 80,
                        "status": 200,
                        "content_preview": "only-a",
                    },
                    {
                        "name": "仅A探针",  # 重复探针名保留首次
                        "ok": False,
                        "latency_ms": 999,
                    },
                    "skip-non-dict-result",
                    {"name": "", "ok": True},
                ],
            }
        ),
        encoding="utf-8",
    )
    # 报告 B：较慢，且基础对话并列失败但延迟更短（不得抢占 fastest_idx），流式模型别名不同
    (tmp / "scan_20261201_100100_b.json").write_text(
        json.dumps(
            {
                "timestamp": "20261201_100100",
                "base_url": "https://relay-b.example.com",
                "model": "gpt-4o",
                "verdict": "pass",
                "probe_suite": "2026.12.1",
                "summary": {
                    "risk_level": "LOW",
                    "high_count": 0,
                    "incomplete_count": 0,
                    "total_findings": 0,
                    "tests_passed": 2,
                    "tests_total": 3,
                },
                "findings": [
                    {
                        "severity": "medium",
                        "category": "quality",
                        "title": "重复发现",
                        "reason": "同级",
                    },
                ],
                "results": [
                    {
                        "name": "基础对话",
                        "ok": True,
                        "verdict": "pass",
                        "outcome": "passed",
                        "passed": True,
                        "latency_ms": 260,
                        "model_ret": "gpt-4o",
                        "status": 200,
                        "content_preview": "OK",
                    },
                    {
                        "name": "流式响应",
                        "ok": True,
                        "verdict": "pass",
                        "outcome": "passed",
                        "passed": True,
                        "latency_ms": 400,  # 与 A 并列 400ms → fastest_idx=None
                        "ttft_ms": 110,
                        "model_ret": "gpt-4o-mini",  # 模型名不同 → has_diff=True
                        "stream_metrics": {"only_bool": True},  # 清空为 None
                        "status": 200,
                        "content_preview": "流式文本B",
                    },
                    {
                        "name": "失败快响",
                        "ok": False,
                        "verdict": "fail",
                        "outcome": "failed",
                        "passed": False,
                        "latency_ms": 10,
                        "status": 418,
                        "content_preview": "err",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    path = "/api/compare?files=scan_20261201_100000_a.json,scan_20261201_100100_b.json"
    st, hdrs, raw = _request_full(port, path, headers={"Accept-Encoding": "gzip"})
    assert st == 200
    assert hdrs["content-encoding"] == "gzip"
    assert hdrs["x-content-type-options"] == "nosniff"
    data = json.loads(gzip.decompress(raw).decode("utf-8"))

    assert len(data["columns"]) == 2
    assert data["columns"][0]["avg_latency_ms"] == 200  # (120+400+80)/3
    assert data["columns"][1]["avg_latency_ms"] == 330  # (260+400)/2

    by_probe = {r["probe"]: r for r in data["rows"]}
    # 基础对话：都通过同模型 → has_diff=False，A(120ms) < B(260ms) → fastest_idx=0
    assert by_probe["基础对话"]["has_diff"] is False
    assert by_probe["基础对话"]["fastest_idx"] == 0
    # 流式响应：模型名不同 → has_diff=True，延迟并列 400ms → fastest_idx=None
    assert by_probe["流式响应"]["has_diff"] is True
    assert by_probe["流式响应"]["fastest_idx"] is None
    assert by_probe["流式响应"]["cells"][0]["stream_metrics"] == {
        "chunk_count": 15,
        "tpot_ms": 20.5,
    }
    assert by_probe["流式响应"]["cells"][1]["stream_metrics"] is None
    # 仅A探针：仅一列存在 → has_diff=True，fastest_idx=0
    assert by_probe["仅A探针"]["has_diff"] is True
    assert by_probe["仅A探针"]["cells"][1]["present"] is False
    assert by_probe["仅A探针"]["fastest_idx"] == 0
    # 失败快响：无人通过 → fastest_idx=None
    assert by_probe["失败快响"]["fastest_idx"] is None

    # findings_matrix：按严重度降序，System 剥离 (high, has_diff=True) 在前，重复发现 (medium, has_diff=False) 在后
    assert data["findings_matrix"][0]["title"] == "System 剥离"
    assert data["findings_matrix"][0]["max_severity"] == "high"
    assert data["findings_matrix"][0]["has_diff"] is True
    assert data["findings_matrix"][1]["title"] == "重复发现"
    assert data["findings_matrix"][1]["has_diff"] is False

    # ETag / 304 与 HEAD 支持
    st304, _, body304 = _request_full(port, path, headers={"If-None-Match": hdrs["etag"]})
    assert st304 == 304 and body304 == b""
    st_head, _, body_head = _request_full(port, path, method="HEAD")
    assert st_head == 200 and body_head == b""

    # 6 份报告上限验证
    extra_names = ["scan_20261201_100000_a.json", "scan_20261201_100100_b.json"]
    for i in range(4):
        fn = f"scan_20261201_10020{i}_x.json"
        (tmp / fn).write_text(
            json.dumps(
                {"timestamp": "20261201_100200", "base_url": f"https://r{i}", "results": []}
            ),
            encoding="utf-8",
        )
        extra_names.append(fn)
    st6, body6 = _get(port, "/api/compare?files=" + ",".join(extra_names))
    assert st6 == 200
    assert len(json.loads(body6)["columns"]) == 6


def test_api_compare_legacy_json_compat_and_verdict_inference(http_server) -> None:
    """旧版 JSON（缺 model/verdict/model_ret/stream_metrics/summary）向后兼容并准确推断四态。"""
    port, tmp = http_server
    # 1) 旧版无 verdict + invalid_audit
    (tmp / "scan_legacy_invalid.json").write_text(
        json.dumps(
            {
                "timestamp": "20261023_162506",
                "base_url": "https://legacy-1.example.com",
                "results": [
                    {"name": "前置检查", "ok": False, "outcome": "invalid_audit", "latency_ms": 50}
                ],
            }
        ),
        encoding="utf-8",
    )
    # 2) 旧版无 verdict + inconclusive
    (tmp / "scan_legacy_inc.json").write_text(
        json.dumps(
            {
                "timestamp": "20261023_162558",
                "base_url": "https://legacy-2.example.com",
                "results": [
                    {"name": "基础对话", "ok": False, "outcome": "inconclusive", "latency_ms": 80}
                ],
            }
        ),
        encoding="utf-8",
    )
    # 3) 旧版无 verdict + 全通过
    (tmp / "scan_legacy_pass.json").write_text(
        json.dumps(
            {
                "timestamp": "20261023_162624",
                "base_url": "https://legacy-3.example.com",
                "results": [{"name": "基础对话", "ok": True, "latency_ms": 90}],
            }
        ),
        encoding="utf-8",
    )
    # 4) 旧版无 verdict + high_count>0 推 fail
    (tmp / "scan_legacy_fail.json").write_text(
        json.dumps(
            {
                "timestamp": "20261023_162700",
                "base_url": "https://legacy-4.example.com",
                "summary": {"high_count": 2},
                "results": [{"name": "基础对话", "ok": True, "latency_ms": 95}],
            }
        ),
        encoding="utf-8",
    )
    st, body = _get(
        port,
        "/api/compare?files=scan_legacy_invalid.json,scan_legacy_inc.json,"
        "scan_legacy_pass.json,scan_legacy_fail.json",
    )
    assert st == 200
    cols = json.loads(body)["columns"]
    assert [c["verdict"] for c in cols] == ["invalid_audit", "inconclusive", "pass", "fail"]
    assert cols[0]["avg_latency_ms"] is None


def test_api_compare_xss_escaping_and_security_guards(http_server) -> None:
    """/api/compare 对字段 XSS 转义，且严拒 <2/>6、路径穿越、非 JSON、缺失/损坏文件、非法 Host。"""
    port, tmp = http_server
    (tmp / "scan_xss_a.json").write_text(
        json.dumps(
            {
                "timestamp": "20261201_120000",
                "base_url": 'https://x.test/"><script>alert(1)</script>',
                "model": "<img src=x onerror=alert(2)>",
                "summary": {"risk_level": "HIGH"},
                "findings": [
                    {
                        "severity": "high",
                        "category": "<b>sec</b>",
                        "title": "<svg/onload=1>",
                        "reason": "<script>",
                    }
                ],
                "results": [
                    {
                        "name": "<b>探针</b>",
                        "ok": True,
                        "latency_ms": 100,
                        "model_ret": "<evil>",
                        "content_preview": "<script>x</script>",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (tmp / "scan_xss_b.json").write_text(
        json.dumps({"timestamp": "20261201_120001", "base_url": "https://b.test", "results": []}),
        encoding="utf-8",
    )
    (tmp / "relay_report_1.html").write_text("<html></html>", encoding="utf-8")
    (tmp / "scan_corrupt.json").write_text("{bad json", encoding="utf-8")
    (tmp / "scan_list.json").write_text("[1, 2, 3]", encoding="utf-8")

    # 1) XSS 转义验证
    st, body = _get(port, "/api/compare?files=scan_xss_a.json,scan_xss_b.json")
    assert st == 200
    text = body.decode("utf-8")
    assert "<script>" not in text
    assert "<img " not in text
    assert "<svg" not in text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in text
    assert "&lt;img src=x onerror=alert(2)&gt;" in text

    # 2) <2 或 >6 份（含重复去重后 <2）→ 400
    assert _get(port, "/api/compare")[0] == 400
    assert _get(port, "/api/compare?files=scan_xss_a.json")[0] == 400
    assert _get(port, "/api/compare?files=scan_xss_a.json,scan_xss_a.json")[0] == 400
    seven = ",".join(f"f{i}.json" for i in range(7))
    assert _get(port, f"/api/compare?files={seven}")[0] == 400
    # HEAD 错响应体为空
    st_err_head, _, body_err_head = _request_full(
        port, "/api/compare?files=only1.json", method="HEAD"
    )
    assert st_err_head == 400 and body_err_head == b""

    # 3) 路径穿越 → 404
    assert _get(port, "/api/compare?files=../scan_xss_a.json,scan_xss_b.json")[0] == 404
    assert _get(port, "/api/compare?files=%2e%2e/secret.json,scan_xss_b.json")[0] == 404
    assert _get(port, "/api/compare?files=sub\\scan_xss_a.json,scan_xss_b.json")[0] == 404

    # 4) 非 JSON 文件 → 400
    assert _get(port, "/api/compare?files=relay_report_1.html,scan_xss_b.json")[0] == 400

    # 5) 缺失 JSON 文件 → 404
    assert _get(port, "/api/compare?files=missing.json,scan_xss_b.json")[0] == 404

    # 6) 损坏 / 非对象 JSON → 400
    assert _get(port, "/api/compare?files=scan_corrupt.json,scan_xss_b.json")[0] == 400
    assert _get(port, "/api/compare?files=scan_list.json,scan_xss_b.json")[0] == 400

    # 7) 非法 Host → 403
    assert (
        _request(port, "/api/compare?files=scan_xss_a.json,scan_xss_b.json", host="evil.com")[0]
        == 403
    )
