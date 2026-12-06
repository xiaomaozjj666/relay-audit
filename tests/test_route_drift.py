"""Comprehensive tests for 2026 dynamic-gateway route drift, silent fallback & pool fingerprinting."""

from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import httpx
import pytest

from relay_audit import cli, reporter, serve
from relay_audit.analysis import (
    _has_route_shift_between,
    _is_valid_json_object,
    analyze_gateway_fingerprint,
    analyze_route_drift,
    analyze_silent_fallback,
)
from relay_audit.client import ApiClient, _extract_response_headers, _parse_chat_response
from relay_audit.html_self_check import check_report_html, should_block_report
from relay_audit.models import ChatResult, ScanConfig, ScanResult, Severity, Verdict
from relay_audit.patterns import DIAGNOSTIC_PREFIXES, classify_id_family


def _r(**over) -> ChatResult:
    base = {
        "name": "多轮路由_1",
        "model_req": "gpt-4o",
        "ok": True,
        "latency_ms": 120,
        "status": 200,
        "model_ret": "gpt-4o",
        "content": '{"turn":1,"status":"ok"}',
        "usage": {"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20},
        "raw_id": "chatcmpl-aaa111",
        "created": 1_700_000_000,
    }
    base.update(over)
    return ChatResult(**base)


# ── Patterns & ID prefix family classification ────────────────


def test_classify_id_family_variants() -> None:
    assert classify_id_family("chatcmpl-9f8e7d6c") == "chatcmpl"
    assert classify_id_family("gen-174000-abc") == "gen"
    assert classify_id_family("msg_01XYZ987") == "msg"
    assert classify_id_family("cmpl-12345") == "cmpl"
    assert classify_id_family("resp_998877") == "resp"
    assert classify_id_family("550e8400-e29b-41d4-a716-446655440000") == "uuid"
    assert classify_id_family("") == ""
    assert classify_id_family("   ") == ""
    assert classify_id_family("123456789") == ""
    assert classify_id_family("opaqueidwithoutseparator") == ""
    assert "多轮路由_" in DIAGNOSTIC_PREFIXES


# ── Client & Model extraction + redaction ───────────────────


def test_extract_response_headers_whitelist_and_sensitive_strip() -> None:
    assert _extract_response_headers(None) == {}
    assert _extract_response_headers("not-mapping") == {}
    raw = {
        "Content-Type": "application/json",
        "Date": "Sat, 06 Dec 2026 00:00:00 GMT",
        "Set-Cookie": "session=secret",
        "Authorization": "Bearer supersecretvalue123456",
        "X-Api-Key": "sk-secretkey1234567890123456",
        "X-Provider": "openrouter",
        "X-OmniRoute-Pool": "free-pool",
        "Via": "1.1 omniroute",
        "X-Empty": "   ",
        "CF-Ray": "ray-123",
        "OpenRouter-Processing-Ms": "42",
        "RateLimit-Remaining": "99",
    }
    extracted = _extract_response_headers(raw)
    assert extracted == {
        "x-provider": "openrouter",
        "x-omniroute-pool": "free-pool",
        "via": "1.1 omniroute",
        "cf-ray": "ray-123",
        "openrouter-processing-ms": "42",
        "ratelimit-remaining": "99",
    }
    assert "set-cookie" not in extracted
    assert "authorization" not in extracted
    assert "x-api-key" not in extracted
    assert "content-type" not in extracted


def test_client_parse_and_stream_capture_fingerprint_and_headers() -> None:
    resp = httpx.Response(
        200,
        headers={
            "X-Provider": "openai",
            "X-Fallback": "false",
            "Set-Cookie": "sid=secret",
        },
        json={
            "id": "chatcmpl-fp1",
            "created": 1_700_000_000,
            "model": "gpt-4o",
            "system_fingerprint": "fp_openai_4o_abc",
            "choices": [{"message": {"content": "OK"}}],
        },
    )
    parsed = _parse_chat_response("gpt-4o", 200, resp, 0.2)
    assert parsed.system_fingerprint == "fp_openai_4o_abc"
    assert parsed.response_headers == {"x-provider": "openai", "x-fallback": "false"}
    assert parsed.claim["system_fingerprint"] == "fp_openai_4o_abc"

    # SSE streaming captures system_fingerprint & response headers (2xx and non-2xx)
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if body["model"] == "err-model":
            return httpx.Response(
                503,
                headers={"X-Fallback-Reason": "channel_unavailable", "X-Retry-Count": "2"},
                json={"error": {"message": "quota pool exhausted"}},
            )
        sse = (
            'data: {"id":"gen-stream-1","created":1700000000,"model":"gpt-4o",'
            '"system_fingerprint":"fp_stream_xyz","choices":[{"delta":{"content":"Hi"}}]}\n\n'
            "data: [DONE]\n\n"
        )
        return httpx.Response(
            200,
            headers={"X-Gateway": "omniroute/2.1", "X-Provider": "openrouter"},
            content=sse.encode("utf-8"),
        )

    transport = httpx.MockTransport(handler)
    hc = httpx.AsyncClient(transport=transport, base_url="https://fake.test")
    client = ApiClient.__new__(ApiClient)
    client.base = "https://fake.test"
    client.headers = {}
    client.timeout = 5
    client._client = hc

    ok_stream = asyncio.run(client.chat_stream("gpt-4o", [{"role": "user", "content": "hi"}]))
    assert ok_stream.ok
    assert ok_stream.system_fingerprint == "fp_stream_xyz"
    assert ok_stream.response_headers == {"x-gateway": "omniroute/2.1", "x-provider": "openrouter"}

    err_stream = asyncio.run(client.chat_stream("err-model", [{"role": "user", "content": "hi"}]))
    assert not err_stream.ok
    assert err_stream.response_headers == {
        "x-fallback-reason": "channel_unavailable",
        "x-retry-count": "2",
    }
    asyncio.run(hc.aclose())


def test_models_to_dict_redacts_fingerprint_and_response_headers() -> None:
    chat = _r(
        system_fingerprint="fp_sk-abcdefghijklmnop123456",
        response_headers={"x-upstream": "pool sk-abcdefghijklmnop123456"},
    )
    scan = ScanResult(
        config=ScanConfig(base_url="https://api.example.com", model="gpt-4o"),
        findings=[],
        results=[chat],
        models=[],
        started_at="2026-12-06T06:00:00+00:00",
        duration_s=1.0,
    )
    data = scan.to_dict()
    entry = data["tests"][0]
    assert "sk-abcdefghijklmnop123456" not in entry["system_fingerprint"]
    assert "[REDACTED]" in entry["system_fingerprint"]
    assert "sk-abcdefghijklmnop123456" not in entry["response_headers"]["x-upstream"]
    assert "[REDACTED]" in entry["response_headers"]["x-upstream"]


# ── analyze_route_drift ─────────────────────────────────────


def test_route_drift_clean_and_compare_excluded() -> None:
    assert analyze_route_drift([]) == []
    assert analyze_route_drift([_r()]) == []
    # Stable sequence + separate compare probe must not false-positive
    seq = [
        _r(
            name="多轮路由_1",
            model_ret="gpt-4o",
            system_fingerprint="fp_1",
            raw_id="chatcmpl-1",
            response_headers={"x-provider": "openai"},
        ),
        _r(
            name="多轮路由_2",
            model_ret="gpt-4o",
            system_fingerprint="fp_1",
            raw_id="chatcmpl-2",
            response_headers={"x-provider": "openai"},
        ),
        _r(
            name="对比:claude-opus-4-6",
            model_req="claude-opus-4-6",
            model_ret="claude-opus-4-6",
            system_fingerprint="fp_claude",
            raw_id="msg_99",
            response_headers={"x-provider": "anthropic"},
        ),
        _r(name="失败项", ok=False, status=500, model_ret="other"),
    ]
    assert analyze_route_drift(seq) == []


def test_route_drift_model_alias_vs_real_switch() -> None:
    alias_seq = [
        _r(name="多轮路由_1", model_ret="gpt-4o"),
        _r(name="多轮路由_2", model_ret="gpt-4o-2024-08-06"),
    ]
    fs_alias = analyze_route_drift(alias_seq)
    assert len(fs_alias) == 1
    assert fs_alias[0].title == "会话中途返回模型漂移"
    assert fs_alias[0].severity is Severity.LOW
    assert fs_alias[0].verdict is Verdict.PASS

    drift_seq = [
        _r(name="多轮路由_1", model_ret="gpt-4o"),
        _r(name="多轮路由_2", model_ret="gpt-4o-mini"),
    ]
    fs_drift = analyze_route_drift(drift_seq)
    assert len(fs_drift) == 1
    assert fs_drift[0].severity is Severity.HIGH
    assert fs_drift[0].verdict is Verdict.FAIL
    assert "gpt-4o → gpt-4o-mini" in fs_drift[0].detail


def test_route_drift_fingerprint_two_vs_three_distinct() -> None:
    two_fps = [
        _r(name="多轮路由_1", system_fingerprint="fp_a"),
        _r(name="多轮路由_2", system_fingerprint="fp_b"),
    ]
    fs2 = analyze_route_drift(two_fps)
    assert len(fs2) == 1
    assert fs2[0].title == "会话中途 system_fingerprint 漂移"
    assert fs2[0].severity is Severity.MEDIUM

    three_fps = [
        _r(name="多轮路由_1", system_fingerprint="fp_a"),
        _r(name="多轮路由_2", system_fingerprint="fp_b"),
        _r(name="稳定性_1", system_fingerprint="fp_c"),
    ]
    fs3 = analyze_route_drift(three_fps)
    assert len(fs3) == 1
    assert fs3[0].severity is Severity.HIGH


def test_route_drift_id_family_and_routing_headers() -> None:
    id_seq = [
        _r(name="多轮路由_1", raw_id="chatcmpl-111"),
        _r(name="多轮路由_2", raw_id="msg_222"),
        _r(name="稳定性_1", raw_id="cmpl-333"),
    ]
    fs_id = analyze_route_drift(id_seq)
    assert len(fs_id) == 1
    assert fs_id[0].title == "会话中途响应 ID 前缀家族切换"
    assert fs_id[0].severity is Severity.HIGH
    assert "chatcmpl" in fs_id[0].detail and "msg" in fs_id[0].detail

    via_only = [
        _r(name="多轮路由_1", response_headers={"via": "1.1 edge-a"}),
        _r(name="多轮路由_2", response_headers={"via": "1.1 edge-b"}),
    ]
    fs_via = analyze_route_drift(via_only)
    assert len(fs_via) == 1
    assert fs_via[0].title == "会话中途上游路由头漂移"
    assert fs_via[0].severity is Severity.MEDIUM

    provider_drift = [
        _r(name="多轮路由_1", response_headers={"x-provider": "openai", "x-route": "primary"}),
        _r(name="多轮路由_2", response_headers={"x-provider": "deepseek", "x-route": "backup"}),
    ]
    fs_prov = analyze_route_drift(provider_drift)
    assert len(fs_prov) == 1
    assert fs_prov[0].severity is Severity.HIGH
    assert "x-provider" in fs_prov[0].detail and "x-route" in fs_prov[0].detail


# ── analyze_silent_fallback ─────────────────────────────────


def test_silent_fallback_benign_headers_and_explicit_free_request_no_fp() -> None:
    benign = [
        _r(
            name="基础对话",
            model_req="deepseek-r1:free",
            model_ret="deepseek-r1:free",
            content="In software engineering, fallback logic improves reliability.",
            response_headers={
                "x-fallback": "false",
                "x-fallback-reason": "none",
                "x-litellm-attempted-fallbacks": "0",
                "x-retry-count": "0",
                "x-tier": "paid",
                "x-pool": "primary-enterprise",
            },
        ),
        _r(name="空返回", model_req="gpt-4o", model_ret=""),
    ]
    assert analyze_silent_fallback(benign, headers={"x-fallback": "0"}) == []


def test_silent_fallback_headers_retries_free_tier_and_errors() -> None:
    res_litellm = _r(
        name="基础对话",
        model_req="gpt-4o",
        model_ret="gpt-4o",
        response_headers={
            "x-litellm-attempted-fallbacks": "1",
            "x-retry-count": "1",
        },
    )
    fs1 = analyze_silent_fallback([res_litellm])
    by_title = {f.title: f for f in fs1}
    assert by_title["检测到网关静默回退（Fallback）标记"].severity is Severity.HIGH
    assert by_title["网关触发上游重试/通道切换"].severity is Severity.LOW

    # Error patterns: INCONCLUSIVE 503 vs FAIL 418
    err_503 = _r(
        name="突发_1",
        ok=False,
        status=503,
        error="HTTP 503",
        content="quota pool exhausted: channel_unavailable",
    )
    fs_inc = analyze_silent_fallback([err_503])
    assert len(fs_inc) == 1
    assert fs_inc[0].title == "错误信息暴露上游配额池/回退故障"
    assert fs_inc[0].verdict is Verdict.INCONCLUSIVE
    assert "quota pool" in fs_inc[0].detail
    assert "channel_unavailable" in fs_inc[0].detail

    err_418 = _r(
        name="突发_2",
        ok=False,
        status=418,
        error="upstream_switched fallback to free_tier",
        content="",
    )
    fs_fail = analyze_silent_fallback([err_418])
    assert len(fs_fail) == 1
    assert fs_fail[0].verdict is Verdict.FAIL
    assert "upstream_switched" in fs_fail[0].detail


def test_silent_fallback_json_helper_and_load_capability_drop() -> None:
    assert _is_valid_json_object("") is False
    assert _is_valid_json_object('{"ok": true}') is True
    assert _is_valid_json_object('```json\n{"ok": true}\n```') is True
    assert _is_valid_json_object("```json\nnot-json\n```") is False
    assert _is_valid_json_object("plain prose") is False

    # Capability drop without route shift -> MEDIUM
    cap_only = [
        _r(name="突发_1", content='{"ok":true,"ts":1}'),
        _r(name="突发_2", content="Sorry, I can help with that."),
    ]
    fs_med = analyze_silent_fallback(cap_only)
    assert len(fs_med) == 1
    assert fs_med[0].title == "并发/多轮负载下出现能力或指纹降级"
    assert fs_med[0].severity is Severity.MEDIUM

    # Burst shift relative to baseline across each shift dimension -> HIGH
    assert _has_route_shift_between(
        [_r(raw_id="chatcmpl-1")],
        [_r(raw_id="gen-2")],
    )
    assert _has_route_shift_between(
        [_r(response_headers={"x-pool": "paid"})],
        [_r(response_headers={"x-pool": "backup"})],
    )
    assert not _has_route_shift_between([_r()], [_r()])

    burst_vs_base = [
        _r(name="基础对话", system_fingerprint="fp_base", content="OK"),
        _r(name="突发_1", system_fingerprint="fp_burst_degraded", content='{"ok":true}'),
    ]
    fs_high = analyze_silent_fallback(burst_vs_base)
    assert len(fs_high) == 1
    assert fs_high[0].title == "并发/多轮负载下出现能力或指纹降级"
    assert fs_high[0].severity is Severity.HIGH


# ── analyze_gateway_fingerprint ─────────────────────────────


@pytest.mark.parametrize(
    "headers,expected_vendor",
    [
        ({"x-omniroute-provider": "openai"}, "OmniRoute"),
        ({"x-oneapi-channel": "12"}, "OneAPI"),
        ({"x-newapi-channel": "7"}, "NewAPI"),
        ({"x-litellm-call-id": "call-1"}, "LiteLLM"),
        ({"x-openrouter-provider": "Anthropic"}, "OpenRouter"),
        ({"cf-aig-step": "1"}, "Cloudflare AI Gateway"),
        ({"x-portkey-trace-id": "tr-1"}, "Portkey"),
        ({"helicone-id": "h-1"}, "Helicone"),
        ({"server": "New-API/0.5"}, "NewAPI"),
        ({"x-upstream": "cluster-west"}, "通用多上游动态路由网关"),
    ],
)
def test_gateway_fingerprint_vendor_classification(
    headers: dict[str, str], expected_vendor: str
) -> None:
    fs = analyze_gateway_fingerprint(headers)
    gw = [f for f in fs if f.title == "识别到多上游网关/聚合器特征"]
    assert gw and gw[0].severity is Severity.INFO
    assert expected_vendor in gw[0].detail


def test_gateway_fingerprint_static_pool_vs_dynamic_rotation() -> None:
    assert analyze_gateway_fingerprint({}) == []

    # Static pool marker only -> INFO
    static_fs = analyze_gateway_fingerprint({"x-pool": "shared-pool-a"})
    assert any(
        f.title == "检测到共享配额池/渠道池标识" and f.severity is Severity.INFO for f in static_fs
    )

    # Monotonic remaining with stable limit -> NO rotation finding
    monotonic = [
        _r(
            name="多轮路由_1",
            response_headers={"x-ratelimit-limit": "100", "x-ratelimit-remaining": "95"},
        ),
        _r(
            name="多轮路由_2",
            response_headers={"x-ratelimit-limit": "100", "x-ratelimit-remaining": "94"},
        ),
    ]
    assert analyze_gateway_fingerprint({}, monotonic) == []

    # Upward jump in x-ratelimit-remaining -> MEDIUM rotation signal
    jumped = [
        _r(
            name="多轮路由_1",
            response_headers={"x-ratelimit-limit": "100", "x-ratelimit-remaining": "5"},
        ),
        _r(
            name="多轮路由_2",
            response_headers={"x-ratelimit-limit": "100", "x-ratelimit-remaining": "98"},
        ),
    ]
    rot_fs = analyze_gateway_fingerprint({}, jumped)
    assert any(
        f.title == "检测到共享配额池动态轮换信号"
        and f.severity is Severity.MEDIUM
        and "5 → 98" in f.detail
        for f in rot_fs
    )


# ── Reporter, HTML Self-Check & Serve Persistence ───────────


def test_reporter_serve_and_html_self_check_with_dynamic_gateway_findings(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    import rich.console

    orig_console = rich.console.Console
    monkeypatch.setattr(serve, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(rich.console, "Console", lambda *a, **kw: orig_console(*a, width=120, **kw))
    results = [
        _r(
            name="多轮路由_1",
            model_ret="gpt-4o",
            system_fingerprint="fp_pri1",
            raw_id="chatcmpl-1",
            response_headers={"x-provider": "openai", "x-gateway": "omniroute/2.1"},
        ),
        _r(
            name="多轮路由_2",
            model_ret="gpt-4o-mini",
            system_fingerprint="fp_fb9",
            raw_id="gen-2",
            response_headers={
                "x-provider": "openrouter",
                "x-fallback": "true",
                "x-tier": "free",
                "x-pool": "free-pool",
            },
        ),
    ]
    findings = (
        analyze_route_drift(results)
        + analyze_silent_fallback(results)
        + analyze_gateway_fingerprint({"x-gateway": "omniroute/2.1"}, results)
    )
    scan = ScanResult(
        config=ScanConfig(base_url="https://gw.example.com/v1", model="gpt-4o"),
        findings=findings,
        results=results,
        models=[],
        started_at="2026-12-06T06:00:00+00:00",
        duration_s=3.2,
        probe_suite="2026.12.2",
    )

    # Rich & Plain CLI show fingerprint and Fix: guidance cleanly
    reporter._print_rich(scan)
    rich_out = capsys.readouterr().out
    assert "fp:fp_pri1" in rich_out
    assert "Fix:" in rich_out

    reporter._print_plain(scan)
    plain_out = capsys.readouterr().out
    assert "Fix:" in plain_out
    assert "会话中途返回模型漂移" in plain_out

    # HTML report renders findings, fingerprint metadata, recommendations & passes strict self-check
    html = reporter.generate_html(scan)
    assert 'data-rule-id="identity.route_drift_model"' in html
    assert 'data-rule-id="identity.silent_fallback_header"' in html
    assert 'data-rule-id="model.gateway_aggregator_fingerprint"' in html
    assert "fp: fp_pri1" in html
    assert "检测到会话中途路由漂移或静默回退至降级配额池" in html
    assert "识别到多上游聚合网关或共享配额池特征" in html

    html_findings = check_report_html(html)
    assert html_findings == []
    assert should_block_report(html_findings, strict_all=True) is False

    # serve.persist_result persists system_fingerprint
    persisted_path = Path(serve.persist_result(scan, "https://gw.example.com/v1"))
    persisted = json.loads(persisted_path.read_text(encoding="utf-8"))
    assert persisted["results"][0]["system_fingerprint"] == "fp_pri1"
    assert persisted["results"][1]["system_fingerprint"] == "fp_fb9"


# ── Offline Local-HTTP E2E: Dynamic Gateway Route-Drift Relay ─


def test_e2e_local_http_dynamic_gateway_route_drift_and_fallback(
    monkeypatch, tmp_path: Path
) -> None:
    """本地 HTTP 端到端：模拟 OmniRoute 风格网关在多轮请求中静默漂移并回退至免费池。"""
    call_counter = {"n": 0}
    lock = threading.Lock()

    class DriftingGatewayHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path.startswith("/v1/models"):
                body = json.dumps({"data": [{"id": "gpt-4o"}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("X-Gateway", "omniroute/2.1")
                self.send_header("X-OmniRoute-Pool", "shared-pool-a")
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self):
            ln = int(self.headers.get("Content-Length", 0) or 0)
            req = json.loads(self.rfile.read(ln)) if ln else {}
            msgs = req.get("messages") or [{}]
            with lock:
                call_counter["n"] += 1
                idx = call_counter["n"]

            # Turn 2 of multi-turn conversation or later load triggers silent drift + free-tier fallback
            drifted = len(msgs) >= 3 or idx >= 6
            model_ret = "gpt-4o-mini" if drifted else "gpt-4o"
            raw_id = f"gen-drifted-{idx}" if drifted else f"chatcmpl-primary-{idx}"
            fp = "fp_free_fallback_9" if drifted else "fp_openai_4o_primary"
            text = "OK" if msgs[0].get("content") == "只输出OK" else '{"turn":1,"status":"ok"}'
            if drifted and len(msgs) >= 3:
                text = "第二轮已切换至免费备用渠道"

            body = json.dumps(
                {
                    "id": raw_id,
                    "created": 1_700_000_000,
                    "model": model_ret,
                    "system_fingerprint": fp,
                    "choices": [{"message": {"content": text}}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
                }
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Provider", "openrouter" if drifted else "openai")
            self.send_header("X-Tier", "free" if drifted else "paid")
            self.send_header("X-Fallback", "true" if drifted else "false")
            self.send_header("X-RateLimit-Limit", "20" if drifted else "1000")
            self.end_headers()
            self.wfile.write(body)

    server = HTTPServer(("127.0.0.1", 0), DriftingGatewayHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{server.server_address[1]}"

    monkeypatch.setenv("RELAY_API_KEY", "sk-e2e-drift-test")
    monkeypatch.setattr("relay_audit.REPORTS_DIR", tmp_path / "reports")
    monkeypatch.setattr(reporter, "REPORTS_DIR", tmp_path / "reports")
    monkeypatch.setattr(serve, "REPORTS_DIR", tmp_path / "reports")
    report_file = tmp_path / "drift_report.html"

    try:
        ec, saved_path, result = cli.execute_scan(
            cli._build_config(
                cli.build_parser().parse_args(
                    [
                        "--base-url",
                        base_url,
                        "--model",
                        "gpt-4o",
                        "--skip-safety",
                        "--output",
                        str(report_file),
                    ]
                )
            )
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    assert ec == 1
    assert saved_path == str(report_file)
    assert result is not None
    titles = {f.title for f in result.findings}
    assert "会话中途返回模型漂移" in titles
    assert "会话中途 system_fingerprint 漂移" in titles
    assert "会话中途响应 ID 前缀家族切换" in titles
    assert "会话中途上游路由头漂移" in titles
    assert "检测到网关静默回退（Fallback）标记" in titles
    assert "疑似静默降级至免费/受限配额池" in titles
    assert "识别到多上游网关/聚合器特征" in titles
    assert "检测到共享配额池动态轮换信号" in titles

    html = report_file.read_text(encoding="utf-8")
    assert check_report_html(html) == []
