"""Tests for relay_audit.client — ApiClient 全路径覆盖."""

import asyncio
import hashlib
import json

import httpx

from relay_audit import client as client_module
from relay_audit.client import ApiClient, _parse_chat_response
from relay_audit.models import Verdict


def _mk_client(handler, timeout: float = 5) -> ApiClient:
    transport = httpx.MockTransport(handler)
    hc = httpx.AsyncClient(transport=transport, base_url="https://fake.test")
    client = ApiClient.__new__(ApiClient)
    client.base = "https://fake.test"
    client.headers = {}
    client.timeout = timeout
    client._client = hc
    return client


def _run(coro):
    return asyncio.run(coro)


# ── __init__ / 上下文管理 ───────────────────────────────────


def test_init_normalizes_base_url() -> None:
    c = ApiClient("https://api.example.com/v1", "sk-abc")
    assert c.base == "https://api.example.com"
    assert c.headers["Authorization"] == "Bearer sk-abc"
    assert c.headers["Content-Type"] == "application/json"
    assert c.timeout == 60


def test_aenter_aexit() -> None:
    async def _run():
        client = ApiClient("https://api.example.com/v1", "k", 30)
        async with client as c:
            assert c._client is not None
        assert client._client is not None
        await client._client.aclose()

    asyncio.run(_run())


# ── _parse_chat_response ────────────────────────────────────


def test_parse_success() -> None:
    resp = httpx.Response(
        200,
        json={
            "id": "chatcmpl-1",
            "created": 1700000000,
            "model": "gpt-4o",
            "choices": [{"message": {"content": "hello"}}],
            "usage": {"total_tokens": 10},
        },
    )
    r = _parse_chat_response("gpt-4o", 200, resp, 1.5, "reqhash")
    assert r.ok
    assert r.verdict is Verdict.PASS
    assert r.content == "hello"
    assert r.model_ret == "gpt-4o"
    assert r.raw_id == "chatcmpl-1"
    assert r.created == 1700000000
    assert r.usage == {"total_tokens": 10}
    assert r.latency_ms == 1500
    assert r.error == ""
    assert r.request_sha256 == "reqhash"
    assert r.response_sha256 == hashlib.sha256(resp.content).hexdigest()


def test_parse_finish_reason_and_inconclusive_2xx() -> None:
    completed = httpx.Response(
        200,
        json={"choices": [{"message": {"content": "ok"}, "finish_reason": "length"}]},
    )
    r = _parse_chat_response("m", 200, completed, 0.1)
    assert r.ok
    assert r.verdict is Verdict.INCONCLUSIVE
    assert not r.passed
    assert r.finish_reason == "length"

    # 2xx 但没有可复核的内容，不能当作通过
    for response in (
        httpx.Response(200, json={"choices": []}),
        httpx.Response(200, json={"choices": [{}]}),
        httpx.Response(200, json={"error": {"message": "upstream"}}),
        httpx.Response(200, text="not json {{{"),
    ):
        r = _parse_chat_response("m", 200, response, 0.1)
        assert r.ok
        assert r.verdict is Verdict.INCONCLUSIVE


def test_parse_tool_calls() -> None:
    resp = httpx.Response(
        200,
        json={
            "choices": [{"message": {"tool_calls": [{"function": {"name": "f"}}]}}],
        },
    )
    r = _parse_chat_response("m", 200, resp, 0.1)
    assert r.ok
    assert "f" in r.content


def test_parse_error_body() -> None:
    resp = httpx.Response(500, json={"error": {"message": "boom"}})
    r = _parse_chat_response("m", 500, resp, 0.1)
    assert not r.ok
    assert r.status == 500
    assert r.error == "HTTP 500"
    assert "boom" in r.content


def test_parse_invalid_json() -> None:
    resp = httpx.Response(200, text="not json {{{")
    r = _parse_chat_response("m", 200, resp, 0.1)
    assert r.ok
    assert r.content == ""


def test_parse_non_dict_and_empty() -> None:
    resp = httpx.Response(200, text="[]")
    r = _parse_chat_response("m", 200, resp, 0.1)
    assert r.ok and r.content == ""
    resp2 = httpx.Response(200, text="")
    r2 = _parse_chat_response("m", 200, resp2, 0.1)
    assert r2.ok and r2.content == ""


def test_parse_weird_choices() -> None:
    resp = httpx.Response(200, json={"choices": "nope", "usage": "nope"})
    r = _parse_chat_response("m", 200, resp, 0.1)
    assert r.ok
    assert r.usage == {}
    assert r.content == ""


# ── chat() ──────────────────────────────────────────────────


def test_chat_body_and_success() -> None:
    captured = {}

    def handler(request):
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    r = _run(
        _mk_client(handler).chat(
            "m", [{"role": "user", "content": "hi"}], max_tokens=50, stream=True
        )
    )
    assert r.ok and r.content == "ok"
    assert captured["body"]["stream"] is True
    assert captured["body"]["max_tokens"] == 50
    assert captured["body"]["temperature"] == 0


def test_chat_response_format_and_tools() -> None:
    captured = {}

    def handler(request):
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    r = _run(
        _mk_client(handler).chat(
            "m",
            [{"role": "user", "content": "hi"}],
            response_format={"type": "json_object"},
            tools=[{"type": "function", "function": {"name": "f"}}],
        )
    )
    assert r.ok
    assert captured["body"]["response_format"] == {"type": "json_object"}
    assert captured["body"]["tool_choice"] == "auto"


def test_chat_retry_500_then_success() -> None:
    calls = 0

    def handler(request):
        nonlocal calls
        calls += 1
        if calls < 2:
            return httpx.Response(500, json={"error": "internal"})
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    r = _run(_mk_client(handler).chat("m", [{"role": "user", "content": "hi"}]))
    assert r.ok and r.content == "ok"
    assert calls == 2
    assert r.request_chars > 0


def test_chat_500_exhausts_retries() -> None:
    calls = 0

    def handler(request):
        nonlocal calls
        calls += 1
        return httpx.Response(500, json={"error": "internal"})

    r = _run(_mk_client(handler).chat("m", [{"role": "user", "content": "hi"}]))
    assert not r.ok
    assert r.status == 500
    assert calls == 3  # 初始 + 2 次重试


def test_chat_retry_exponential_backoff(monkeypatch) -> None:
    """5xx 重试使用指数退避（0.5s → 1s），且第 3 次成功后不再等待。"""
    delays: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        delays.append(seconds)

    monkeypatch.setattr(client_module.asyncio, "sleep", fake_sleep)
    calls = 0

    def handler(request):
        nonlocal calls
        calls += 1
        if calls <= 2:
            return httpx.Response(503, json={"error": "unavailable"})
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    r = _run(_mk_client(handler).chat("m", [{"role": "user", "content": "hi"}]))
    assert r.ok and r.content == "ok"
    assert calls == 3
    assert delays == [0.5, 1.0]


def test_chat_429_no_retry() -> None:
    calls = 0

    def handler(request):
        nonlocal calls
        calls += 1
        return httpx.Response(429, json={"error": "rate"})

    r = _run(_mk_client(handler).chat("m", [{"role": "user", "content": "hi"}]))
    assert not r.ok
    assert r.status == 429
    assert calls == 1


def test_chat_retry_disabled() -> None:
    calls = 0

    def handler(request):
        nonlocal calls
        calls += 1
        return httpx.Response(500, json={"error": "internal"})

    r = _run(_mk_client(handler).chat("m", [{"role": "user", "content": "hi"}], retry=False))
    assert not r.ok
    assert calls == 1


def test_chat_timeout() -> None:
    async def handler(request):
        await asyncio.sleep(0.2)
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    r = _run(_mk_client(handler, timeout=0.01).chat("m", [{"role": "user", "content": "hi"}]))
    assert not r.ok
    assert r.status == 0
    assert "timeout" in r.error


def test_chat_generic_exception() -> None:
    def handler(request):
        raise RuntimeError("boom")

    r = _run(_mk_client(handler).chat("m", [{"role": "user", "content": "hi"}]))
    assert not r.ok
    assert r.status == 0
    assert "RuntimeError" in r.error


def test_chat_http_status_error() -> None:
    """httpx.HTTPStatusError 分支（正常路径不会触发，手动抛出覆盖）。"""

    def handler(request):
        req = httpx.Request("POST", "https://fake.test/v1/chat/completions")
        raise httpx.HTTPStatusError(
            "boom",
            request=req,
            response=httpx.Response(503, json={"error": {"message": "svc down"}}),
        )

    r = _run(_mk_client(handler).chat("m", [{"role": "user", "content": "hi"}]))
    assert not r.ok
    assert r.status == 503
    assert "svc down" in r.content


# ── chat_stream() ───────────────────────────────────────────


def test_chat_stream_success() -> None:
    body = (
        b'data: {"id":"1","created":1700000000,"model":"gpt-4o",'
        b'"choices":[{"delta":{"content":"Hel"}}]}\n\n'
        b'data: {"choices":[{"delta":{"content":"lo"}}]}\n\n'
        b'data: {"choices":[{"delta":{}}],"usage":{"total_tokens":5}}\n\n'
        b"data: [DONE]\n\n"
    )

    def handler(request):
        return httpx.Response(200, content=body, headers={"content-type": "text/event-stream"})

    r = _run(_mk_client(handler).chat_stream("m", [{"role": "user", "content": "hi"}]))
    assert r.ok
    assert r.verdict is Verdict.PASS
    assert r.content == "Hello"
    assert r.streaming
    assert r.model_ret == "gpt-4o"
    assert r.raw_id == "1"
    assert r.created == 1700000000
    assert r.usage == {"total_tokens": 5}
    assert len(r.request_sha256) == 64
    assert r.request_chars > 0
    assert r.response_sha256 == hashlib.sha256(body).hexdigest()


def test_chat_stream_finish_reason_length_is_inconclusive() -> None:
    body = (
        b'data: {"choices":[{"delta":{"content":"partial"},'
        b'"finish_reason":"length"}]}\n\n'
        b"data: [DONE]\n\n"
    )

    def handler(request):
        return httpx.Response(200, content=body, headers={"content-type": "text/event-stream"})

    result = _run(_mk_client(handler).chat_stream("m", [{"role": "user", "content": "hi"}]))
    assert result.ok
    assert result.content == "partial"
    assert result.finish_reason == "length"
    assert result.verdict is Verdict.INCONCLUSIVE
    assert not result.passed


def test_chat_stream_ttft() -> None:
    """首 token 延迟被记录，且不大于总延迟；非流式路径保持 0。"""

    async def handler(request):
        await asyncio.sleep(0.05)  # 首包前延迟，确保 TTFT 可测量
        body = (
            b'data: {"choices":[{"delta":{"content":"He"}}]}\n\n'
            b'data: {"choices":[{"delta":{"content":"y"}}]}\n\n'
            b"data: [DONE]\n\n"
        )
        return httpx.Response(200, content=body, headers={"content-type": "text/event-stream"})

    r = _run(_mk_client(handler).chat_stream("m", [{"role": "user", "content": "hi"}]))
    assert r.ok and r.content == "Hey"
    assert r.ttft_ms > 0
    assert r.ttft_ms <= r.latency_ms

    # 非流式路径 TTFT 恒为 0
    r2 = _run(_mk_client(lambda req: httpx.Response(200, json={})).chat("m", []))
    assert r2.ttft_ms == 0


def test_chat_stream_skips_bad_json() -> None:
    body = b'data: not-json\n\ndata: {"choices":[{"delta":{"content":"x"}}]}\n\ndata: [DONE]\n\n'

    def handler(request):
        return httpx.Response(200, content=body)

    r = _run(_mk_client(handler).chat_stream("m", [{"role": "user", "content": "hi"}]))
    assert r.ok and r.content == "x"


def test_chat_stream_non_2xx() -> None:
    def handler(request):
        return httpx.Response(500, text="boom")

    r = _run(_mk_client(handler).chat_stream("m", [{"role": "user", "content": "hi"}]))
    assert not r.ok
    assert r.status == 500


def test_chat_stream_timeout() -> None:
    """MockTransport 不强制超时，用 stub stream 直接触发 TimeoutException 分支。"""

    class TimeoutStreamResp:
        status_code = 200

        async def aiter_lines(self):
            raise httpx.ReadTimeout("read timed out")
            yield  # 使函数成为 async generator（async for 需要）

    class TimeoutStreamCM:
        async def __aenter__(self):
            return TimeoutStreamResp()

        async def __aexit__(self, *a):
            pass

    class SlowClient:
        def stream(self, *a, **k):
            return TimeoutStreamCM()

    client = ApiClient.__new__(ApiClient)
    client.base = "https://fake.test"
    client.headers = {}
    client.timeout = 1
    client._client = SlowClient()
    r = asyncio.run(client.chat_stream("m", [{"role": "user", "content": "hi"}]))
    assert not r.ok
    assert r.error == "stream timeout"


def test_chat_stream_exception() -> None:
    async def handler(request):
        raise RuntimeError("stream boom")

    r = _run(_mk_client(handler).chat_stream("m", [{"role": "user", "content": "hi"}]))
    assert not r.ok
    assert "RuntimeError" in r.error


# ── list_models / concurrent_chat ───────────────────────────


def test_list_models_success() -> None:
    def handler(request):
        return httpx.Response(200, json={"data": [{"id": "gpt-4o"}]}, headers={"server": "nginx"})

    status, models, parsed, lat, headers = _run(_mk_client(handler).list_models())
    assert status == 200
    assert models == [{"id": "gpt-4o"}]
    assert parsed["data"] == [{"id": "gpt-4o"}]
    assert lat >= 0
    assert headers["server"] == "nginx"


def test_list_models_weird_and_error() -> None:
    def handler(request):
        return httpx.Response(200, json={"data": "nope"})

    status, models, parsed, _, _ = _run(_mk_client(handler).list_models())
    assert status == 200
    assert models == []
    assert parsed == {"data": "nope"}

    def handler2(request):
        raise RuntimeError("net down")

    status, models, parsed, _, headers = _run(_mk_client(handler2).list_models())
    assert status == 0
    assert models == []
    assert "RuntimeError" in parsed["error"]
    assert headers == {}


def test_list_models_empty_body() -> None:
    def handler(request):
        return httpx.Response(200, text="")

    status, models, parsed, _, _ = _run(_mk_client(handler).list_models())
    assert status == 200
    assert models == []
    assert parsed == {}


def test_concurrent_chat() -> None:
    def handler(request):
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    results = _run(_mk_client(handler).concurrent_chat(3, "m", [{"role": "user", "content": "hi"}]))
    assert len(results) == 3
    assert all(r.ok for r in results)


def test_concurrent_chat_errors_captured() -> None:
    # chat() 内部吞掉所有异常 → gather 不会抛，返回失败 ChatResult
    def handler(request):
        raise RuntimeError("boom")

    results = _run(_mk_client(handler).concurrent_chat(2, "m", [{"role": "user", "content": "hi"}]))
    assert len(results) == 2
    assert all(not r.ok for r in results)


def test_chat_http_status_error_oversize() -> None:
    """HTTPStatusError + 超限响应：oversize 子分支优先于错误体解析（防御注入客户端场景）。"""

    def handler(request):
        req = httpx.Request("POST", "https://fake.test/v1/chat/completions")
        raise httpx.HTTPStatusError(
            "boom",
            request=req,
            response=httpx.Response(
                503,
                headers={"content-length": str(20 * 1024 * 1024)},
            ),
        )

    r = _run(_mk_client(handler).chat("m", [{"role": "user", "content": "hi"}]))
    assert not r.ok
    assert r.status == 503
    assert "响应体超限" in r.error


# ── RA-1 & RA-2：流式分块遥测 & tool_calls 共存 ────────────


def test_parse_tool_calls_with_non_empty_content() -> None:
    """content 与 tool_calls 同时存在时必须同时保留两者，不得丢弃 tool_calls。"""
    resp = httpx.Response(
        200,
        json={
            "choices": [
                {
                    "message": {
                        "content": "我来帮你查天气",
                        "tool_calls": [
                            {
                                "id": "call_1",
                                "type": "function",
                                "function": {
                                    "name": "get_weather",
                                    "arguments": '{"location":"北京"}',
                                },
                            },
                            "ignore-non-dict",
                        ],
                    }
                }
            ]
        },
    )
    r = _parse_chat_response("m", 200, resp, 0.2)
    assert r.ok
    assert r.verdict is Verdict.PASS
    assert r.content == "我来帮你查天气"
    assert len(r.tool_calls) == 1
    assert r.tool_calls[0]["function"]["name"] == "get_weather"


def test_chat_stream_metrics_deterministic_clock(monkeypatch) -> None:
    """确定性单调时钟验证 TTFT / decode_ms / TPOT / ITL P50/P95/P99/max / buffered_ratio。"""
    # t0=10.000, chunk1=10.100 (ttft=100ms), chunk2=10.120 (+20ms),
    # chunk3=10.150 (+30ms), chunk4=10.200 (+50ms), end=10.250 (lat=250ms)
    ticks = iter([10.000, 10.100, 10.120, 10.150, 10.200, 10.250])
    monkeypatch.setattr(client_module, "_perf_counter", lambda: next(ticks))

    body = (
        b'data: {"model":"gpt-4o","choices":[{"delta":{"content":"A"}}]}\n\n'
        b'data: {"choices":[{"delta":{"content":"B"}}]}\n\n'
        b'data: {"choices":[{"delta":{"content":"C"}}]}\n\n'
        b'data: {"choices":[{"delta":{"content":"D"}}],"usage":{"completion_tokens":4}}\n\n'
        b"data: [DONE]\n\n"
    )
    r = _run(
        _mk_client(lambda req: httpx.Response(200, content=body)).chat_stream(
            "gpt-4o", [{"role": "user", "content": "hi"}]
        )
    )
    assert r.ok
    assert r.content == "ABCD"
    assert r.ttft_ms == 100
    assert r.latency_ms == 250
    sm = r.stream_metrics
    assert sm["chunk_count"] == 4
    assert sm["ttft_ms"] == 100
    assert sm["decode_ms"] == 100
    assert sm["itl_samples"] == 3
    assert sm["itl_p50_ms"] == 30.0
    assert sm["itl_p95_ms"] == 48.0
    assert sm["itl_p99_ms"] == 49.6
    assert sm["itl_max_ms"] == 50.0
    # decode=100ms, completion_tokens=4 → 3 intervals → TPOT=33.3ms, decode_tps=30.0
    assert sm["tpot_ms"] == 33.3
    assert sm["decode_tps"] == 30.0
    assert sm["buffered_ratio"] == 0.4


def test_chat_stream_metrics_single_chunk_and_zero_ms_and_empty(monkeypatch) -> None:
    """单块假流式、零耗时与空内容流均安全产出预期 stream_metrics。"""
    # 1) 单块流：t0=1.0, chunk1=2.0, end=2.01 (lat=1010ms, ttft=1000ms)
    ticks1 = iter([1.000, 2.000, 2.010])
    monkeypatch.setattr(client_module, "_perf_counter", lambda: next(ticks1))
    body1 = b'data: {"choices":[{"delta":{"content":"all-in-one"}}]}\n\ndata: [DONE]\n\n'
    r1 = _run(
        _mk_client(lambda req: httpx.Response(200, content=body1)).chat_stream(
            "m", [{"role": "user", "content": "hi"}]
        )
    )
    assert r1.stream_metrics["chunk_count"] == 1
    assert r1.stream_metrics["decode_ms"] == 0
    assert r1.stream_metrics["tpot_ms"] == 0.0
    assert r1.stream_metrics["decode_tps"] == 0.0
    assert r1.stream_metrics["itl_samples"] == 0
    assert r1.stream_metrics["buffered_ratio"] == round(1000 / 1010, 3)

    # 2) 两块零毫秒（同时间戳，测试 _percentile 单值分支与 total_lat_ms == 0 分支）
    ticks2 = iter([5.0, 5.0, 5.0, 5.0])
    monkeypatch.setattr(client_module, "_perf_counter", lambda: next(ticks2))
    body2 = (
        b'data: {"choices":[{"delta":{"content":"x"}}]}\n\n'
        b'data: {"choices":[{"delta":{"content":"y"}}]}\n\n'
        b"data: [DONE]\n\n"
    )
    r2 = _run(
        _mk_client(lambda req: httpx.Response(200, content=body2)).chat_stream(
            "m", [{"role": "user", "content": "hi"}]
        )
    )
    assert r2.stream_metrics["chunk_count"] == 2
    assert r2.stream_metrics["itl_samples"] == 1
    assert r2.stream_metrics["itl_p50_ms"] == 0.0
    assert r2.stream_metrics["tpot_ms"] == 0.0
    assert r2.stream_metrics["buffered_ratio"] == 0.0

    # 3) 空内容流（仅有 [DONE]）→ stream_metrics 为空字典
    ticks3 = iter([6.0, 6.1])
    monkeypatch.setattr(client_module, "_perf_counter", lambda: next(ticks3))
    r3 = _run(
        _mk_client(lambda req: httpx.Response(200, content=b"data: [DONE]\n\n")).chat_stream(
            "m", [{"role": "user", "content": "hi"}]
        )
    )
    assert r3.stream_metrics == {}
