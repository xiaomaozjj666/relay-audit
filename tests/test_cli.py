"""Tests for relay_audit.cli — 全分支覆盖."""

import json
import os
import stat
from pathlib import Path

import pytest

from relay_audit import cli
from relay_audit.models import ChatResult, Finding, ScanConfig, ScanResult, Severity


def _scan_result(high: int = 0) -> ScanResult:
    findings = [Finding(Severity.HIGH, f"高危{i}", "d") for i in range(high)]
    return ScanResult(
        config=ScanConfig(base_url="https://api.example.com", model="gpt-4o"),
        findings=findings,
        results=[
            ChatResult(
                "基础对话",
                "gpt-4o",
                True,
                100,
                200,
                "gpt-4o",
                "OK",
                {},
                "id1",
                1700000000,
            )
        ],
        models=[],
        started_at="2026-01-01T00:00:00+00:00",
        duration_s=1.0,
    )


# ── Key 文件 ────────────────────────────────────────────────


def test_key_path_and_roundtrip(monkeypatch, tmp_path) -> None:
    kf = str(tmp_path / ".relay_key")
    monkeypatch.setattr(cli, "_key_path", lambda: kf)
    assert cli._load_key_from_file() == ""
    cli._save_key_to_file("sk-abc")
    assert cli._load_key_from_file() == "sk-abc"
    cli._delete_key_file()
    assert cli._load_key_from_file() == ""


def test_save_key_posix(monkeypatch, tmp_path) -> None:
    kf = str(tmp_path / "key")
    monkeypatch.setattr(cli, "_key_path", lambda: kf)
    monkeypatch.setattr(cli.sys, "platform", "linux")
    cli._save_key_to_file("sk-posix")
    assert Path(kf).read_text(encoding="utf-8") == "sk-posix"
    if os.name != "nt":  # Windows 忽略 os.open 的 mode 参数
        assert stat.S_IMODE(os.stat(kf).st_mode) == 0o600


def test_save_key_win32(monkeypatch, tmp_path) -> None:
    kf = str(tmp_path / "key")
    monkeypatch.setattr(cli, "_key_path", lambda: kf)
    monkeypatch.setattr(cli.sys, "platform", "win32")
    runs = []

    class FakeProc:
        returncode = 0

    def fake_run(cmd, **kw):
        runs.append(cmd)
        return FakeProc()

    monkeypatch.setattr(cli.subprocess, "run", fake_run)
    monkeypatch.setattr(cli.os, "getlogin", lambda: "tester")
    cli._save_key_to_file("sk-win")
    assert Path(kf).read_text(encoding="utf-8") == "sk-win"
    assert runs and runs[0][0] == "icacls"
    assert not os.path.exists(kf + ".tmp")  # 临时文件已原子替换


def test_save_key_win32_icacls_nonzero_exit(monkeypatch, tmp_path, capsys) -> None:
    """icacls 非零退出必须 fail-closed：不得留下明文或报告保存成功。"""
    kf = str(tmp_path / "key")
    monkeypatch.setattr(cli, "_key_path", lambda: kf)
    monkeypatch.setattr(cli.sys, "platform", "win32")

    class FakeProc:
        returncode = 1

    monkeypatch.setattr(cli.subprocess, "run", lambda *a, **k: FakeProc())
    with pytest.raises(OSError, match="已拒绝保存"):
        cli._save_key_to_file("sk-win")
    assert not Path(kf).exists()
    assert not Path(kf + ".tmp").exists()
    assert "已保存" not in capsys.readouterr().out


def test_save_key_win32_icacls_fails(monkeypatch, tmp_path) -> None:
    """icacls 无法执行时不得用新明文覆盖已有的有效密钥。"""
    kf = str(tmp_path / "key")
    Path(kf).write_text("existing-key", encoding="utf-8")
    monkeypatch.setattr(cli, "_key_path", lambda: kf)
    monkeypatch.setattr(cli.sys, "platform", "win32")

    def boom(*a, **k):
        raise OSError("no icacls")

    monkeypatch.setattr(cli.subprocess, "run", boom)
    with pytest.raises(OSError, match="已拒绝保存"):
        cli._save_key_to_file("sk-win")
    assert Path(kf).read_text(encoding="utf-8") == "existing-key"
    assert not Path(kf + ".tmp").exists()


def test_save_key_win32_cleanup_failure_still_has_no_plaintext(monkeypatch, tmp_path) -> None:
    """即使空临时文件清理失败，也只能留下空文件，不能留下 Key。"""
    kf = str(tmp_path / "key")
    monkeypatch.setattr(cli, "_key_path", lambda: kf)
    monkeypatch.setattr(cli.sys, "platform", "win32")
    monkeypatch.setattr(
        cli.subprocess,
        "run",
        lambda *a, **k: (_ for _ in ()).throw(OSError("no icacls")),
    )
    monkeypatch.setattr(
        cli.os,
        "remove",
        lambda *a, **k: (_ for _ in ()).throw(OSError("locked")),
    )
    with pytest.raises(OSError, match="已拒绝保存"):
        cli._save_key_to_file("sk-win")
    assert not Path(kf).exists()
    assert Path(kf + ".tmp").read_text(encoding="utf-8") == ""


def test_save_key_cli_permission_failure_is_invalid_audit(monkeypatch, tmp_path, capsys) -> None:
    """--save-key 权限失败映射为 invalid_audit，不向用户抛 traceback。"""
    monkeypatch.setattr(cli, "_key_path", lambda: str(tmp_path / "key"))

    def deny(key):
        raise OSError("无法设置密钥文件权限，已拒绝保存 API Key")

    monkeypatch.setattr(cli, "_save_key_to_file", deny)
    code = cli.main(
        [
            "--base-url",
            "https://api.example.com",
            "--key",
            "sk-test",
            "--save-key",
            "--models",
        ]
    )
    assert code == 14
    assert "已拒绝保存" in capsys.readouterr().err


def test_key_path_default(monkeypatch) -> None:
    # 用 os.path.join 构造期望值：Windows 反斜杠 / POSIX 斜杠 由平台决定
    home = os.path.join("Users", "t", "home")
    monkeypatch.setattr(cli.os.path, "expanduser", lambda p: home)
    assert cli._key_path() == os.path.join(home, ".relay_key")


def test_load_key_from_file_oserror(monkeypatch, tmp_path, capsys) -> None:
    kf = str(tmp_path / "key")
    monkeypatch.setattr(cli, "_key_path", lambda: kf)
    Path(kf).write_text("sk-x", encoding="utf-8")

    def boom(path, **kw):
        raise OSError("denied")

    monkeypatch.setattr("builtins.open", boom)
    assert cli._load_key_from_file() == ""


def test_ensure_utf8_failure(monkeypatch) -> None:
    class NoReconfigure:
        def __init__(self):
            self.buf = []

        def write(self, s):
            self.buf.append(s)
            return len(s)

        def flush(self):
            pass

    out, err = NoReconfigure(), NoReconfigure()
    monkeypatch.setattr(cli.sys, "stdout", out)
    monkeypatch.setattr(cli.sys, "stderr", err)
    cli._ensure_utf8()  # 不崩溃
    assert any("无法设置 stdout 编码" in s for s in err.buf)


# ── auto_select_model ───────────────────────────────────────


def test_auto_select_model_prefers_family_order() -> None:
    ids = ["llama-3", "gpt-4o", "claude-opus-4-6", "gemini-pro"]
    assert cli.auto_select_model(ids) == ["claude-opus-4-6"]  # claude 优先
    assert cli.auto_select_model(ids, top_n=2) == ["claude-opus-4-6", "gpt-4o"]


def test_auto_select_model_filters_routers() -> None:
    ids = ["auto-router", "free", "text-embedding-3", "tts-1", "gpt-4o"]
    assert cli.auto_select_model(ids) == ["gpt-4o"]


def test_auto_select_model_all_filtered_falls_back() -> None:
    ids = ["auto", "free-router"]
    assert cli.auto_select_model(ids) == ["auto"]


def test_auto_select_model_empty() -> None:
    assert cli.auto_select_model([]) == []
    assert cli.auto_select_model(["gpt-4o"], top_n=0) == []


def test_auto_select_model_version_order() -> None:
    ids = ["gpt-4", "gpt-4o", "gpt-5"]
    assert cli.auto_select_model(ids, top_n=1) == ["gpt-5"]
    # 同分时保持候选顺序（gpt-4 先于 gpt-4o）
    assert cli.auto_select_model(ids, top_n=3) == ["gpt-5", "gpt-4", "gpt-4o"]


def test_show_models_table(capsys) -> None:
    cli.show_models_table(["gpt-4o", "claude-3", "zzz-unknown"])
    out = capsys.readouterr().out
    assert "共有 3 个模型" in out
    assert "[gpt]" in out and "[claude]" in out
    assert "[其他]" in out and "zzz-unknown" in out


def test_show_models_table_truncates(capsys) -> None:
    cli.show_models_table([f"gpt-{i}" for i in range(12)])
    out = capsys.readouterr().out
    assert "... 还有 4 个" in out


def test_show_models_table_other_truncates(capsys) -> None:
    cli.show_models_table([f"zzz-{i}" for i in range(9)])
    out = capsys.readouterr().out
    assert "[其他]" in out
    assert "... 还有 4 个" in out


# ── _build_config ───────────────────────────────────────────


def test_build_config() -> None:
    ap = cli.build_parser()
    args = ap.parse_args(
        [
            "--base-url",
            "https://x",
            "--model",
            "m",
            "--api-key-env",
            "MY_KEY",
            "--timeout",
            "30",
            "--samples",
            "5",
            "--compare",
            "a",
            "--compare",
            "b",
            "--quick",
            "--stream",
            "--json",
            "--output",
            "o.html",
            "--no-html",
            "--skip-safety",
            "--config",
            "c.json",
        ]
    )
    c = cli._build_config(args)
    assert c.base_url == "https://x"
    assert c.model == "m"
    assert c.api_key_env == "MY_KEY"
    assert c.timeout == 30
    assert c.samples == 5
    assert c.compare == ["a", "b"]
    assert c.quick and c.stream and c.skip_safety
    assert c.json_output and c.no_html
    assert c.output == "o.html"
    assert c.config_file == "c.json"


def test_build_config_samples_zero_and_str() -> None:
    """--samples 0 不被默认值吞掉；配置文件字符串 samples 做健壮转换。"""
    ap = cli.build_parser()
    args = ap.parse_args(["--base-url", "https://x", "--samples", "0"])
    assert cli._build_config(args).samples == 0

    args2 = ap.parse_args(["--base-url", "https://x"])
    args2.samples = "3"  # 模拟配置文件传入字符串
    assert cli._build_config(args2).samples == 3

    args3 = ap.parse_args(["--base-url", "https://x"])
    args3.samples = "abc"
    assert cli._build_config(args3).samples == 2  # 非法值回退默认


def test_quick_help_text_accurate() -> None:
    """--quick 帮助文本与实际行为一致（只跳过部分安全测试）。"""
    ap = cli.build_parser()
    quick = next(a for a in ap._actions if a.dest == "quick")
    assert "高级" in quick.help
    assert "部分安全" in quick.help


# ── load_config ─────────────────────────────────────────────


def test_load_config_valid(tmp_path) -> None:
    p = tmp_path / "c.json"
    p.write_text('{"base_url": "https://x", "timeout": 30}', encoding="utf-8")
    assert cli.load_config(str(p)) == {"base_url": "https://x", "timeout": 30}


def test_load_config_missing(tmp_path, capsys) -> None:
    assert cli.load_config(str(tmp_path / "nope.json")) == {}
    assert "配置文件不存在" in capsys.readouterr().err


def test_load_config_bad_json(tmp_path, capsys) -> None:
    p = tmp_path / "c.json"
    p.write_text("{bad", encoding="utf-8")
    assert cli.load_config(str(p)) == {}
    assert "JSON 格式错误" in capsys.readouterr().err


def test_load_config_not_object(tmp_path, capsys) -> None:
    p = tmp_path / "c.json"
    p.write_text("[1,2]", encoding="utf-8")
    assert cli.load_config(str(p)) == {}
    assert "顶层不是 JSON 对象" in capsys.readouterr().err


def test_load_config_oserror(tmp_path, capsys, monkeypatch) -> None:
    def boom(path, **kw):
        raise OSError("denied")

    monkeypatch.setattr("builtins.open", boom)
    assert cli.load_config(str(tmp_path / "c.json")) == {}
    assert "读取配置文件失败" in capsys.readouterr().err


# ── cmd_list_models ─────────────────────────────────────────


def test_cmd_list_models_ok(monkeypatch, capsys) -> None:
    async def fake_fetch(*a, **k):
        return ["gpt-4o", "claude-3"]

    monkeypatch.setattr(cli, "fetch_models", fake_fetch)
    monkeypatch.setattr(cli.os, "environ", {"RELAY_API_KEY": "sk"})
    assert cli.cmd_list_models(cli.build_parser().parse_args(["--base-url", "https://x"])) == 0
    assert "共有 2 个模型" in capsys.readouterr().out


def test_cmd_list_models_no_key(monkeypatch) -> None:
    monkeypatch.setattr(cli.os, "environ", {})
    monkeypatch.setattr(cli, "_load_key_from_file", lambda: "")
    assert cli.cmd_list_models(cli.build_parser().parse_args(["--base-url", "https://x"])) == 14


def test_cmd_list_models_empty(monkeypatch, capsys) -> None:
    async def fake_fetch(*a, **k):
        return []

    monkeypatch.setattr(cli, "fetch_models", fake_fetch)
    monkeypatch.setattr(cli.os, "environ", {"RELAY_API_KEY": "sk"})
    assert cli.cmd_list_models(cli.build_parser().parse_args(["--base-url", "https://x"])) == 5
    assert "无法获取模型列表" in capsys.readouterr().err


# ── execute_scan ────────────────────────────────────────────


def test_execute_scan_no_key(monkeypatch) -> None:
    monkeypatch.setattr(cli.os, "environ", {})
    monkeypatch.setattr(cli, "_load_key_from_file", lambda: "")
    cfg = ScanConfig(base_url="https://x")
    assert cli.execute_scan(cfg) == (14, "", None)


def test_execute_scan_no_models(monkeypatch, capsys) -> None:
    async def fake_fetch(*a, **k):
        return [], {}

    monkeypatch.setattr(cli, "fetch_models_with_headers", fake_fetch)
    monkeypatch.setattr(cli.os, "environ", {"RELAY_API_KEY": "sk"})
    cfg = ScanConfig(base_url="https://x")
    assert cli.execute_scan(cfg) == (5, "", None)
    assert "审计证据不足" in capsys.readouterr().err


def test_execute_scan_full_flow(monkeypatch, capsys) -> None:
    async def fake_fetch(*a, **k):
        return ["gpt-4o", "claude-3"], {"server": "nginx"}

    async def fake_run_scan(cfg):
        assert cfg.model == "claude-3"  # 自动选择（claude 优先于 gpt）
        assert cfg.model_ids == ["gpt-4o", "claude-3"]  # 预取避免重复请求
        assert cfg.model_headers == {"server": "nginx"}  # 复用响应头分析
        return _scan_result(high=0)

    captured = {}

    def fake_persist(result, url):
        captured["persisted"] = (result, url)

    def fake_save(result, out=None):
        return "report.html"

    def fake_open(url):
        captured["opened"] = url

    monkeypatch.setattr(cli, "fetch_models_with_headers", fake_fetch)
    monkeypatch.setattr(cli, "run_scan", fake_run_scan)
    monkeypatch.setattr("relay_audit.serve.persist_result", fake_persist)
    monkeypatch.setattr(cli, "save_report", fake_save)
    monkeypatch.setattr(cli.webbrowser, "open", fake_open)
    monkeypatch.setattr(cli.os, "environ", {"RELAY_API_KEY": "sk"})

    cfg = ScanConfig(base_url="https://x")
    ec, path, result = cli.execute_scan(cfg)
    assert ec == 0
    assert path == "report.html"
    assert result is not None
    assert captured["opened"].endswith("report.html")
    assert "自动选择模型" in capsys.readouterr().out


def test_execute_scan_high_exit_code(monkeypatch) -> None:
    async def fake_run_scan(cfg):
        return _scan_result(high=2)

    monkeypatch.setattr(cli, "run_scan", fake_run_scan)
    monkeypatch.setattr("relay_audit.serve.persist_result", lambda *a, **k: None)
    monkeypatch.setattr(cli, "save_report", lambda *a, **k: "")
    monkeypatch.setattr(cli.os, "environ", {"RELAY_API_KEY": "sk"})
    cfg = ScanConfig(base_url="https://x", model="m", json_output=True)
    ec, _, _ = cli.execute_scan(cfg)
    assert ec == 1


def test_execute_scan_inconclusive_exit_code(monkeypatch) -> None:
    """服务端 5xx 没测成：进程退出码 5，不再冒充通过或确定失败。"""

    async def fake_run_scan(cfg):
        result = _scan_result()
        result.results = [
            ChatResult(
                "基础对话",
                "gpt-4o",
                False,
                100,
                500,
                "",
                "",
                {},
                "",
                0,
                "HTTP 500",
            )
        ]
        return result

    monkeypatch.setattr(cli, "run_scan", fake_run_scan)
    monkeypatch.setattr("relay_audit.serve.persist_result", lambda *a, **k: None)
    monkeypatch.setattr(cli, "save_report", lambda *a, **k: "")
    monkeypatch.setattr(cli.os, "environ", {"RELAY_API_KEY": "sk"})
    cfg = ScanConfig(base_url="https://x", model="m", json_output=True)
    ec, _, _ = cli.execute_scan(cfg)
    assert ec == 5


def test_execute_scan_json_output(monkeypatch, capsys) -> None:
    """--json 时 run_scan 被静默（stdout 只有 JSON，无进度行污染）。"""

    async def fake_run_scan(cfg):
        assert cfg.quiet is True  # json_output → quiet
        return _scan_result(high=0)

    monkeypatch.setattr(cli, "run_scan", fake_run_scan)
    monkeypatch.setattr("relay_audit.serve.persist_result", lambda *a, **k: None)
    monkeypatch.setattr(cli, "save_report", lambda *a, **k: "")
    monkeypatch.setattr(cli.os, "environ", {"RELAY_API_KEY": "sk"})
    cfg = ScanConfig(base_url="https://x", model="m", json_output=True)
    cli.execute_scan(cfg)
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["risk_level"] == "LOW"
    assert "[OK]" not in out and "[i]" not in out  # 无进度/日志污染


def test_execute_scan_json_report_path_stderr_and_no_browser(monkeypatch, capsys) -> None:
    """M1：--json + HTML 报告 → 路径走 stderr、不弹浏览器，stdout 可整体 json.loads。"""

    async def fake_run_scan(cfg):
        return _scan_result(high=0)

    opened = []

    monkeypatch.setattr(cli, "run_scan", fake_run_scan)
    monkeypatch.setattr("relay_audit.serve.persist_result", lambda *a, **k: None)
    monkeypatch.setattr(cli, "save_report", lambda *a, **k: "report.html")
    monkeypatch.setattr(cli.webbrowser, "open", lambda url: opened.append(url))
    monkeypatch.setattr(cli.os, "environ", {"RELAY_API_KEY": "sk"})

    cfg = ScanConfig(base_url="https://x", model="m", json_output=True)
    ec, path, _ = cli.execute_scan(cfg)
    assert ec == 0 and path == "report.html"
    captured = capsys.readouterr()
    data = json.loads(captured.out)  # stdout 必须可整体解析（relay-audit --json | jq .）
    assert data["risk_level"] == "LOW"
    assert "报告: report.html" in captured.err  # 路径信息改走 stderr
    assert opened == []  # 未弹浏览器（自动化场景）


def test_execute_scan_warnings(monkeypatch, capsys) -> None:
    async def fake_run_scan(cfg):
        return _scan_result(high=0)

    def bad_persist(*a, **k):
        raise OSError("disk full")

    def bad_save(*a, **k):
        raise OSError("write fail")

    monkeypatch.setattr(cli, "run_scan", fake_run_scan)
    monkeypatch.setattr("relay_audit.serve.persist_result", bad_persist)
    monkeypatch.setattr(cli, "save_report", bad_save)
    monkeypatch.setattr(cli.os, "environ", {"RELAY_API_KEY": "sk"})
    cfg = ScanConfig(base_url="https://x", model="m")
    cli.execute_scan(cfg)
    err = capsys.readouterr().err
    assert "JSON 结果保存失败" in err
    assert "报告保存失败" in err


def test_execute_scan_browser_error(monkeypatch, capsys) -> None:
    """webbrowser.open 抛异常 → 打印无法打开浏览器（覆盖 except 分支）。"""

    async def fake_run_scan(cfg):
        return _scan_result(high=0)

    def bad_open(url):
        raise OSError("no browser")

    monkeypatch.setattr(cli, "run_scan", fake_run_scan)
    monkeypatch.setattr("relay_audit.serve.persist_result", lambda *a, **k: None)
    monkeypatch.setattr(cli, "save_report", lambda *a, **k: "report.html")
    monkeypatch.setattr(cli.webbrowser, "open", bad_open)
    monkeypatch.setattr(cli.os, "environ", {"RELAY_API_KEY": "sk"})
    cfg = ScanConfig(base_url="https://x", model="m")
    ec, path, _ = cli.execute_scan(cfg)
    assert ec == 0 and path == "report.html"
    assert "无法打开浏览器" in capsys.readouterr().err


def test_execute_scan_terminal_error(monkeypatch, capsys) -> None:
    async def fake_run_scan(cfg):
        return _scan_result(high=0)

    def bad_terminal(result):
        raise RuntimeError("console broken")

    monkeypatch.setattr(cli, "run_scan", fake_run_scan)
    monkeypatch.setattr("relay_audit.serve.persist_result", lambda *a, **k: None)
    monkeypatch.setattr(cli, "save_report", lambda *a, **k: "")
    monkeypatch.setattr(cli, "print_terminal", bad_terminal)
    monkeypatch.setattr(cli.os, "environ", {"RELAY_API_KEY": "sk"})
    cfg = ScanConfig(base_url="https://x", model="m")
    ec, _, _ = cli.execute_scan(cfg)
    assert ec == 0
    assert "终端输出异常" in capsys.readouterr().out


# ── interactive ─────────────────────────────────────────────


def _interactive_inputs(values):
    it = iter(values)
    return lambda prompt="": next(it)


def _mock_getpass(monkeypatch, values):
    """模拟 TTY 场景的掩码输入：钉住 isatty=True（pytest 下 stdin 是管道，
    交互模式会走 input 分支，导致各测试的应答序列错位一位）。"""
    it = iter(values)
    monkeypatch.setattr(cli.sys, "stdin", type("S", (), {"isatty": lambda self: True})())
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": next(it))


def test_interactive_flow(monkeypatch, capsys) -> None:
    async def fake_fetch(*a, **k):
        return ["gpt-4o", "claude-3", "gemini-pro"]

    async def fake_run_scan(cfg):
        return _scan_result(high=0)

    monkeypatch.setattr(cli, "fetch_models", fake_fetch)
    monkeypatch.setattr(cli, "run_scan", fake_run_scan)
    monkeypatch.setattr(cli, "_load_key_from_file", lambda: "")
    saved = {}

    def fake_save_key(key):
        saved["key"] = key

    monkeypatch.setattr(cli, "_save_key_to_file", fake_save_key)
    monkeypatch.setattr(cli, "save_report", lambda *a, **k: "interactive.html")
    monkeypatch.setattr(cli.webbrowser, "open", lambda url: None)
    _mock_getpass(monkeypatch, ["sk-test"])
    monkeypatch.setattr(
        "builtins.input",
        _interactive_inputs(["y", "https://api.example.com", "", "n"]),  # 保存/URL/模型确认/退出
    )

    assert cli.interactive() == 0
    assert saved["key"] == "sk-test"
    out = capsys.readouterr().out
    assert "并发扫描 3 个模型" in out
    assert "多模型对比" in out  # 对比汇总表
    assert "报告: interactive.html" in out
    assert "再见" in out


def test_interactive_saved_key_skips_prompt(monkeypatch, capsys) -> None:
    async def fake_fetch(*a, **k):
        return ["gpt-4o"]

    async def fake_run_scan(cfg):
        return _scan_result(high=0)

    monkeypatch.setattr(cli, "fetch_models", fake_fetch)
    monkeypatch.setattr(cli, "run_scan", fake_run_scan)
    monkeypatch.setattr(cli, "_load_key_from_file", lambda: "saved-key")
    monkeypatch.setattr(cli, "save_report", lambda *a, **k: "r.html")
    monkeypatch.setattr(cli.webbrowser, "open", lambda url: None)
    _mock_getpass(monkeypatch, ["sk-test"])
    monkeypatch.setattr("builtins.input", _interactive_inputs(["https://api.example.com", "", "n"]))
    assert cli.interactive() == 0


def test_interactive_scan_failure(monkeypatch, capsys) -> None:
    async def fake_fetch(*a, **k):
        return ["gpt-4o"]

    async def fake_run_scan(cfg):
        raise RuntimeError("boom")

    monkeypatch.setattr(cli, "fetch_models", fake_fetch)
    monkeypatch.setattr(cli, "run_scan", fake_run_scan)
    monkeypatch.setattr(cli, "_load_key_from_file", lambda: "k")
    monkeypatch.setattr(cli, "save_report", lambda *a, **k: "r.html")
    monkeypatch.setattr(cli.webbrowser, "open", lambda url: None)
    _mock_getpass(monkeypatch, ["sk-test"])
    monkeypatch.setattr("builtins.input", _interactive_inputs(["https://api.example.com", "", "n"]))
    assert cli.interactive() == 0
    err = capsys.readouterr().err
    assert "扫描失败" in err


def test_interactive_non_tty_skips_getpass(monkeypatch, capsys) -> None:
    """非 TTY（管道）调用交互模式：直接读 stdin，不碰会永久阻塞的 getpass。"""
    monkeypatch.setattr(cli, "_load_key_from_file", lambda: "")
    monkeypatch.setattr(cli.sys, "stdin", type("S", (), {"isatty": lambda self: False})())

    def getpass_must_not_run(prompt=""):
        raise AssertionError("非 TTY 下不应调用 getpass")

    monkeypatch.setattr(cli.getpass, "getpass", getpass_must_not_run)
    saved = {}
    monkeypatch.setattr(cli, "_save_key_to_file", saved.update)
    monkeypatch.setattr(cli, "save_report", lambda *a, **k: "x.html")
    monkeypatch.setattr(cli.webbrowser, "open", lambda url: None)

    async def fake_fetch(*a, **k):
        return ["gpt-4o"]

    async def fake_run_scan(cfg):
        return _scan_result(high=0)

    monkeypatch.setattr(cli, "fetch_models", fake_fetch)
    monkeypatch.setattr(cli, "run_scan", fake_run_scan)
    monkeypatch.setattr(
        "builtins.input",
        _interactive_inputs(["sk-piped", "n", "https://api.example.com", "", "n"]),
    )
    assert cli.interactive() == 0
    out = capsys.readouterr().out
    assert "并发扫描 1 个模型" in out


def test_interactive_fetch_fails(monkeypatch, capsys) -> None:
    async def fake_fetch(*a, **k):
        return []

    monkeypatch.setattr(cli, "fetch_models", fake_fetch)
    monkeypatch.setattr(cli, "_load_key_from_file", lambda: "")
    _mock_getpass(monkeypatch, ["sk-test"])
    monkeypatch.setattr(
        "builtins.input", _interactive_inputs(["n", "https://api.example.com", "n"])
    )
    assert cli.interactive() == 0
    out = capsys.readouterr().out
    assert "无法连接" in out


def test_interactive_report_failure(monkeypatch, capsys) -> None:
    async def fake_fetch(*a, **k):
        return ["gpt-4o"]

    async def fake_run_scan(cfg):
        return _scan_result(high=1)

    def bad_save(*a, **k):
        raise OSError("no report")

    monkeypatch.setattr(cli, "fetch_models", fake_fetch)
    monkeypatch.setattr(cli, "run_scan", fake_run_scan)
    monkeypatch.setattr(cli, "_load_key_from_file", lambda: "k")
    monkeypatch.setattr(cli, "save_report", bad_save)
    _mock_getpass(monkeypatch, ["sk-test"])
    monkeypatch.setattr("builtins.input", _interactive_inputs(["https://api.example.com", "", "n"]))
    assert cli.interactive() == 0
    out = capsys.readouterr().out
    assert "报告失败" in out


def test_interactive_empty_input_retries(monkeypatch, capsys) -> None:
    """空 Key/空地址/非法地址会重新提示。"""

    async def fake_fetch(*a, **k):
        return ["gpt-4o"]

    async def fake_run_scan(cfg):
        return _scan_result(high=0)

    monkeypatch.setattr(cli, "fetch_models", fake_fetch)
    monkeypatch.setattr(cli, "run_scan", fake_run_scan)
    monkeypatch.setattr(cli, "_load_key_from_file", lambda: "")
    monkeypatch.setattr(cli, "save_report", lambda *a, **k: "r.html")
    monkeypatch.setattr(cli.webbrowser, "open", lambda url: None)
    _mock_getpass(monkeypatch, ["", "sk-test"])
    monkeypatch.setattr(
        "builtins.input",
        _interactive_inputs(
            [
                "n",  # 不保存
                "",  # 空地址
                "ftp://bad",  # 非法前缀
                "https://api.example.com",
                "",  # 模型确认回车
                "n",
            ]
        ),
    )
    assert cli.interactive() == 0
    out = capsys.readouterr().out
    assert "API Key 不能为空" in out
    assert "地址不能为空" in out
    assert "需以 http:// 或 https:// 开头" in out


def test_interactive_fetch_raises_then_retry(monkeypatch, capsys) -> None:
    """fetch_models 抛异常 → 无法连接；重试 y → 再次扫描。"""

    calls = {"n": 0}

    async def fake_fetch(*a, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("network down")
        return ["gpt-4o"]

    async def fake_run_scan(cfg):
        return _scan_result(high=0)

    monkeypatch.setattr(cli, "fetch_models", fake_fetch)
    monkeypatch.setattr(cli, "run_scan", fake_run_scan)
    monkeypatch.setattr(cli, "_load_key_from_file", lambda: "k")
    monkeypatch.setattr(cli, "save_report", lambda *a, **k: "r.html")
    monkeypatch.setattr(cli.webbrowser, "open", lambda url: None)
    _mock_getpass(monkeypatch, ["sk-test", "sk-test"])
    monkeypatch.setattr(
        "builtins.input",
        _interactive_inputs(
            [
                "https://api.example.com",
                "y",  # 第一次失败 → 重试
                "https://api.example.com",
                "",  # 模型确认
                "n",  # 退出
            ]
        ),
    )
    assert cli.interactive() == 0
    out = capsys.readouterr().out
    assert "无法连接" in out
    assert "未发现高危问题" in out


def test_interactive_model_selection_by_index(monkeypatch, capsys) -> None:
    """输入序号选择模型（auto_select 顺序：claude 优先 → 序号 1 = claude-3）。"""

    async def fake_fetch(*a, **k):
        return ["gpt-4o", "claude-3", "gemini-pro"]

    async def fake_run_scan(cfg):
        return _scan_result(high=0)

    monkeypatch.setattr(cli, "fetch_models", fake_fetch)
    monkeypatch.setattr(cli, "run_scan", fake_run_scan)
    monkeypatch.setattr(cli, "_load_key_from_file", lambda: "k")
    monkeypatch.setattr(cli, "save_report", lambda *a, **k: "r.html")
    monkeypatch.setattr(cli.webbrowser, "open", lambda url: None)
    _mock_getpass(monkeypatch, ["sk-test"])
    monkeypatch.setattr(
        "builtins.input", _interactive_inputs(["https://api.example.com", "1", "n"])
    )
    assert cli.interactive() == 0
    out = capsys.readouterr().out
    assert "将检测: claude-3" in out
    assert "并发扫描 1 个模型" in out


def test_interactive_model_selection_by_name(monkeypatch, capsys) -> None:
    """输入模型名模糊匹配。"""

    async def fake_fetch(*a, **k):
        return ["gpt-4o", "claude-3"]

    async def fake_run_scan(cfg):
        return _scan_result(high=0)

    monkeypatch.setattr(cli, "fetch_models", fake_fetch)
    monkeypatch.setattr(cli, "run_scan", fake_run_scan)
    monkeypatch.setattr(cli, "_load_key_from_file", lambda: "k")
    monkeypatch.setattr(cli, "save_report", lambda *a, **k: "r.html")
    monkeypatch.setattr(cli.webbrowser, "open", lambda url: None)
    _mock_getpass(monkeypatch, ["sk-test"])
    monkeypatch.setattr(
        "builtins.input",
        _interactive_inputs(["https://api.example.com", "claude", "n"]),
    )
    assert cli.interactive() == 0
    out = capsys.readouterr().out
    assert "将检测: claude-3" in out


def test_interactive_model_selection_invalid(monkeypatch, capsys) -> None:
    """无效选择 → 保持自动选择的全部模型。"""

    async def fake_fetch(*a, **k):
        return ["gpt-4o", "claude-3", "gemini-pro"]

    async def fake_run_scan(cfg):
        return _scan_result(high=0)

    monkeypatch.setattr(cli, "fetch_models", fake_fetch)
    monkeypatch.setattr(cli, "run_scan", fake_run_scan)
    monkeypatch.setattr(cli, "_load_key_from_file", lambda: "k")
    monkeypatch.setattr(cli, "save_report", lambda *a, **k: "r.html")
    monkeypatch.setattr(cli.webbrowser, "open", lambda url: None)
    _mock_getpass(monkeypatch, ["sk-test"])
    monkeypatch.setattr(
        "builtins.input",
        _interactive_inputs(["https://api.example.com", "99,zzz", "n"]),
    )
    assert cli.interactive() == 0
    out = capsys.readouterr().out
    assert "并发扫描 3 个模型" in out


def test_interactive_getpass_fallback(monkeypatch, capsys) -> None:
    """getpass 不可用（无 TTY）→ 回退明文 input。"""

    async def fake_fetch(*a, **k):
        return ["gpt-4o"]

    async def fake_run_scan(cfg):
        return _scan_result(high=0)

    monkeypatch.setattr(cli, "fetch_models", fake_fetch)
    monkeypatch.setattr(cli, "run_scan", fake_run_scan)
    monkeypatch.setattr(cli, "_load_key_from_file", lambda: "k")
    monkeypatch.setattr(cli, "save_report", lambda *a, **k: "r.html")
    monkeypatch.setattr(cli.webbrowser, "open", lambda url: None)

    def bad_getpass(prompt=""):
        raise OSError("no tty")

    monkeypatch.setattr(cli.getpass, "getpass", bad_getpass)
    monkeypatch.setattr(
        "builtins.input",
        _interactive_inputs(["sk-test", "https://api.example.com", "", "n"]),
    )
    assert cli.interactive() == 0


def test_interactive_getpass_interrupt(monkeypatch) -> None:
    """getpass 抛 KeyboardInterrupt → 向上传播（不吞取消信号）。"""

    def bad_getpass(prompt=""):
        raise KeyboardInterrupt()

    monkeypatch.setattr(cli.sys, "stdin", type("S", (), {"isatty": lambda self: True})())
    monkeypatch.setattr(cli.getpass, "getpass", bad_getpass)
    monkeypatch.setattr(cli, "_load_key_from_file", lambda: "")
    with pytest.raises(KeyboardInterrupt):
        cli.interactive()


def test_interactive_getpass_generic_error_falls_back(monkeypatch, capsys) -> None:
    """getpass 抛其他异常 → 回退明文 input 继续流程。"""
    monkeypatch.setattr(cli.sys, "stdin", type("S", (), {"isatty": lambda self: True})())

    def bad_getpass(prompt=""):
        raise RuntimeError("no terminal")

    monkeypatch.setattr(cli.getpass, "getpass", bad_getpass)
    monkeypatch.setattr(cli, "_load_key_from_file", lambda: "")
    monkeypatch.setattr(cli, "_save_key_to_file", lambda k: None)
    monkeypatch.setattr(cli, "save_report", lambda *a, **k: "r.html")
    monkeypatch.setattr(cli.webbrowser, "open", lambda url: None)

    async def fake_fetch(*a, **k):
        return ["gpt-4o"]

    async def fake_run_scan(cfg):
        return _scan_result(high=0)

    monkeypatch.setattr(cli, "fetch_models", fake_fetch)
    monkeypatch.setattr(cli, "run_scan", fake_run_scan)
    monkeypatch.setattr(
        "builtins.input",
        _interactive_inputs(["sk-fallback", "n", "https://api.example.com", "", "n"]),
    )
    assert cli.interactive() == 0
    assert "并发扫描 1 个模型" in capsys.readouterr().out


def test_interactive_model_selection_empty_parts(monkeypatch, capsys) -> None:
    """选择输入含空段（如 1,,2）时跳过空段。"""

    async def fake_fetch(*a, **k):
        return ["gpt-4o", "claude-3", "gemini-pro"]

    async def fake_run_scan(cfg):
        return _scan_result(high=0)

    monkeypatch.setattr(cli, "fetch_models", fake_fetch)
    monkeypatch.setattr(cli, "run_scan", fake_run_scan)
    monkeypatch.setattr(cli, "_load_key_from_file", lambda: "k")
    monkeypatch.setattr(cli, "save_report", lambda *a, **k: "r.html")
    monkeypatch.setattr(cli.webbrowser, "open", lambda url: None)
    _mock_getpass(monkeypatch, ["sk-test"])
    monkeypatch.setattr(
        "builtins.input", _interactive_inputs(["https://api.example.com", "1,,2", "n"])
    )
    assert cli.interactive() == 0
    out = capsys.readouterr().out
    assert "将检测: claude-3, gpt-4o" in out
    assert "并发扫描 2 个模型" in out


def test_interactive_persist_failure(monkeypatch, capsys) -> None:
    async def fake_fetch(*a, **k):
        return ["gpt-4o"]

    async def fake_run_scan(cfg):
        return _scan_result(high=0)

    def bad_persist(*a, **k):
        raise OSError("save failed")

    monkeypatch.setattr(cli, "fetch_models", fake_fetch)
    monkeypatch.setattr(cli, "run_scan", fake_run_scan)
    monkeypatch.setattr(cli, "_load_key_from_file", lambda: "k")
    monkeypatch.setattr("relay_audit.serve.persist_result", bad_persist)
    monkeypatch.setattr(cli, "save_report", lambda *a, **k: "r.html")
    monkeypatch.setattr(cli.webbrowser, "open", lambda url: None)
    _mock_getpass(monkeypatch, ["sk-test"])
    monkeypatch.setattr("builtins.input", _interactive_inputs(["https://api.example.com", "", "n"]))
    assert cli.interactive() == 0
    assert "保存扫描结果失败" in capsys.readouterr().err


def test_interactive_browser_failure(monkeypatch, capsys) -> None:
    async def fake_fetch(*a, **k):
        return ["gpt-4o"]

    async def fake_run_scan(cfg):
        return _scan_result(high=0)

    def bad_open(url):
        raise OSError("no browser")

    monkeypatch.setattr(cli, "fetch_models", fake_fetch)
    monkeypatch.setattr(cli, "run_scan", fake_run_scan)
    monkeypatch.setattr(cli, "_load_key_from_file", lambda: "k")
    monkeypatch.setattr(cli, "save_report", lambda *a, **k: "r.html")
    monkeypatch.setattr(cli.webbrowser, "open", bad_open)
    _mock_getpass(monkeypatch, ["sk-test"])
    monkeypatch.setattr("builtins.input", _interactive_inputs(["https://api.example.com", "", "n"]))
    assert cli.interactive() == 0
    assert "无法打开浏览器" in capsys.readouterr().err


# ── main ────────────────────────────────────────────────────


def test_main_no_args_interactive(monkeypatch) -> None:
    monkeypatch.setattr(cli, "interactive", lambda: 42)
    assert cli.main([]) == 42


def test_main_interactive_interrupt(monkeypatch) -> None:
    def boom():
        raise KeyboardInterrupt()

    monkeypatch.setattr(cli, "interactive", boom)
    assert cli.main([]) == 130


def test_main_interactive_error(monkeypatch) -> None:
    def boom():
        raise RuntimeError("bad")

    monkeypatch.setattr(cli, "interactive", boom)
    assert cli.main([]) == 1


def test_main_serve(monkeypatch) -> None:
    captured = {}

    def fake_run_server(port, open_browser=True):
        captured["port"] = port
        captured["open"] = open_browser

    monkeypatch.setattr("relay_audit.serve.run_server", fake_run_server)
    assert cli.main(["--serve", "4321"]) == 0
    assert captured == {"port": 4321, "open": True}
    assert cli.main(["--serve"]) == 0
    assert captured["port"] == 8080


def test_main_serve_no_browser(monkeypatch) -> None:
    """--serve --no-browser：只监听，不自动打开浏览器。"""
    captured = {}

    def fake_run_server(port, open_browser=True):
        captured["open"] = open_browser

    monkeypatch.setattr("relay_audit.serve.run_server", fake_run_server)
    assert cli.main(["--serve", "--no-browser"]) == 0
    assert captured["open"] is False


def test_main_save_key_from_env(monkeypatch) -> None:
    """--save-key 未给 --key 时应保存环境变量里的 Key（此前静默无效）。"""
    monkeypatch.setenv("RELAY_API_KEY", "sk-env")
    saved: list[str] = []
    monkeypatch.setattr(cli, "_save_key_to_file", lambda k: saved.append(k))
    monkeypatch.setattr(cli, "execute_scan", lambda cfg: (0, "", None))
    assert cli.main(["--base-url", "https://api.example.com", "--save-key"]) == 0
    assert saved == ["sk-env"]


def test_main_save_key_from_flag(monkeypatch) -> None:
    """--key + --save-key：保存 --key 的值并写回环境变量。"""
    monkeypatch.delenv("RELAY_API_KEY", raising=False)
    saved: list[str] = []
    monkeypatch.setattr(cli, "_save_key_to_file", lambda k: saved.append(k))
    monkeypatch.setattr(cli, "execute_scan", lambda cfg: (0, "", None))
    assert (
        cli.main(["--base-url", "https://api.example.com", "--key", "sk-flag", "--save-key"]) == 0
    )
    assert saved == ["sk-flag"]
    assert os.environ["RELAY_API_KEY"] == "sk-flag"
    monkeypatch.delenv("RELAY_API_KEY", raising=False)  # main() 直写环境，交回 monkeypatch 兜底清理


def test_main_save_key_no_source_warns(monkeypatch, capsys) -> None:
    """--save-key 但既无 --key 也无环境变量 → 显式告警，不落盘。"""
    monkeypatch.delenv("RELAY_API_KEY", raising=False)
    saved: list[str] = []
    monkeypatch.setattr(cli, "_save_key_to_file", lambda k: saved.append(k))
    monkeypatch.setattr(cli, "execute_scan", lambda cfg: (0, "", None))
    assert cli.main(["--base-url", "https://api.example.com", "--save-key"]) == 0
    assert saved == []
    assert "未找到可保存的 Key" in capsys.readouterr().err


def test_main_refresh_sus(monkeypatch, tmp_path, capsys) -> None:
    """--refresh-sus 拉取成功 → 打印版本与缓存路径，返回 0。"""
    monkeypatch.setenv("RELAY_AUDIT_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr("relay_audit.susdata.refresh", lambda: "2099.01.0")
    assert cli.main(["--refresh-sus"]) == 0
    out = capsys.readouterr().out
    assert "2099.01.0" in out
    assert "sus_patterns.json" in out


def test_main_refresh_sus_failure(monkeypatch, tmp_path, capsys) -> None:
    """--refresh-sus 拉取失败 → 友好报错，返回 1，不影响现有规则。"""

    def boom():
        raise RuntimeError("network down")

    monkeypatch.setenv("RELAY_AUDIT_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr("relay_audit.susdata.refresh", boom)
    assert cli.main(["--refresh-sus"]) == 1
    assert "规则集刷新失败" in capsys.readouterr().err


def test_main_version_flag(capsys) -> None:
    """--version 输出版本号并以 0 退出。"""
    from relay_audit import __version__

    with pytest.raises(SystemExit) as e:
        cli.main(["--version"])
    assert e.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_execute_scan_models_auth_error(monkeypatch, capsys) -> None:
    """自动选模型时 models 接口 401 → 明确鉴权提示，退出码 2。"""

    def auth_boom(*a, **k):
        raise cli.ModelsAuthError("HTTP 401")

    monkeypatch.setattr(cli, "fetch_models_with_headers", auth_boom)
    monkeypatch.setattr(cli.os, "environ", {"RELAY_API_KEY": "sk-x"})
    config = cli.ScanConfig(base_url="https://x", model="")
    assert cli.execute_scan(config) == (14, "", None)
    assert "鉴权失败" in capsys.readouterr().err


def test_cmd_list_models_auth_error(monkeypatch, capsys) -> None:
    def auth_boom(*a, **k):
        raise cli.ModelsAuthError("HTTP 403")

    monkeypatch.setattr(cli, "fetch_models", auth_boom)
    args = cli.build_parser().parse_args(["--base-url", "https://x", "--models"])
    assert cli.cmd_list_models(args) == 14
    assert "鉴权失败" in capsys.readouterr().err


def test_interactive_models_auth_error(monkeypatch, capsys) -> None:
    """交互模式鉴权失败 → 明确提示后询问重试，输入 n 退出。

    input 按序应答：URL 必须给合法地址（否则交互循环不会往下走），
    之后重试询问回答 n。
    """
    monkeypatch.setattr(cli, "_load_key_from_file", lambda: "sk-saved")
    monkeypatch.setattr(cli.os, "environ", {})
    _mock_getpass(monkeypatch, ["sk-in"])
    answers = iter(["http://127.0.0.1:1", "n"])
    monkeypatch.setattr("builtins.input", lambda p="": next(answers))

    def auth_boom(*a, **k):
        raise cli.ModelsAuthError("HTTP 401")

    monkeypatch.setattr(cli, "fetch_models", auth_boom)
    assert cli.interactive() == 0
    assert "鉴权失败" in capsys.readouterr().out


def test_main_serve_port_busy(monkeypatch, capsys) -> None:
    """端口被占用 → 友好提示并返回 1，不裸抛 traceback。"""

    def busy(port, open_browser=True):
        raise OSError("address in use")

    monkeypatch.setattr("relay_audit.serve.run_server", busy)
    assert cli.main(["--serve", "9999"]) == 1
    err = capsys.readouterr().err
    assert "端口 9999 可能被占用" in err


def test_main_config_merge(monkeypatch, tmp_path) -> None:
    cfg = tmp_path / "c.json"
    cfg.write_text(
        json.dumps({"base_url": "https://cfg.example.com", "model": "cfg-model", "timeout": 30}),
        encoding="utf-8",
    )
    captured = {}

    def fake_execute(c):
        captured["config"] = c
        return 0, "", None

    monkeypatch.setattr(cli, "execute_scan", fake_execute)
    assert cli.main(["--config", str(cfg)]) == 0
    assert captured["config"].base_url == "https://cfg.example.com"
    assert captured["config"].model == "cfg-model"
    assert captured["config"].timeout == 30


def test_main_config_cli_overrides(monkeypatch, tmp_path) -> None:
    cfg = tmp_path / "c.json"
    cfg.write_text(
        json.dumps({"base_url": "https://cfg.example.com", "model": "cfg-model"}),
        encoding="utf-8",
    )
    captured = {}

    def fake_execute(c):
        captured["config"] = c
        return 0, "", None

    monkeypatch.setattr(cli, "execute_scan", fake_execute)
    cli.main(["--config", str(cfg), "--model", "cli-model"])
    assert captured["config"].model == "cli-model"


def test_main_config_merge_explicit_zero(monkeypatch, tmp_path) -> None:
    """显式传入 --samples 0 不应被配置文件覆盖（回归：0 == False 曾被误判为未设置）。"""
    cfg = tmp_path / "c.json"
    cfg.write_text(
        json.dumps({"base_url": "https://cfg.example.com", "samples": 3}),
        encoding="utf-8",
    )
    captured = {}

    def fake_execute(c):
        captured["config"] = c
        return 0, "", None

    monkeypatch.setattr(cli, "execute_scan", fake_execute)
    cli.main(["--config", str(cfg), "--samples", "0"])
    assert captured["config"].samples == 0
    assert captured["config"].base_url == "https://cfg.example.com"

    captured.clear()
    cli.main(["--config", str(cfg)])
    assert captured["config"].samples == 3  # 未显式提供时配置文件生效


def test_main_config_merge_explicit_flags(monkeypatch, tmp_path) -> None:
    """CLI 显式提供的开关（--quick/--json）优先于配置文件，未提供的由配置文件补充。"""
    cfg = tmp_path / "c.json"
    cfg.write_text(json.dumps({"quick": True, "stream": True, "json": True}), encoding="utf-8")
    captured = {}

    def fake_execute(c):
        captured["config"] = c
        return 0, "", None

    monkeypatch.setattr(cli, "execute_scan", fake_execute)
    cli.main(["--config", str(cfg), "--base-url", "https://x", "--quick"])
    assert captured["config"].quick is True  # CLI 显式提供
    assert captured["config"].stream is True  # 仅配置文件提供
    assert captured["config"].json_output is True


def test_main_key_and_save_key(monkeypatch) -> None:
    saved = {}

    def fake_save(key):
        saved["key"] = key

    monkeypatch.setattr(cli, "_save_key_to_file", fake_save)
    monkeypatch.setattr(cli.os, "environ", {})
    monkeypatch.setattr(cli, "execute_scan", lambda c: (0, "", None))
    assert cli.main(["--base-url", "https://x", "--key", "sk-cli", "--save-key"]) == 0
    assert cli.os.environ["RELAY_API_KEY"] == "sk-cli"
    assert saved["key"] == "sk-cli"


def test_main_list_models(monkeypatch) -> None:
    monkeypatch.setattr(cli, "cmd_list_models", lambda args: 0)
    assert cli.main(["--base-url", "https://x", "--models"]) == 0


def test_main_execute_scan_error(monkeypatch) -> None:
    def boom(c):
        raise RuntimeError("scan exploded")

    monkeypatch.setattr(cli, "execute_scan", boom)
    assert cli.main(["--base-url", "https://x"]) == 14


def test_main_execute_scan_interrupt(monkeypatch) -> None:
    def boom(c):
        raise KeyboardInterrupt()

    monkeypatch.setattr(cli, "execute_scan", boom)
    assert cli.main(["--base-url", "https://x"]) == 130


def test_main_missing_base_url(monkeypatch) -> None:
    with pytest.raises(SystemExit) as e:
        cli.main(["--json"])
    assert e.value.code == 14


def test_main_invalid_base_url(monkeypatch) -> None:
    """--base-url 不带 http(s) 前缀 → invalid_audit。"""
    with pytest.raises(SystemExit) as e:
        cli.main(["--base-url", "ftp://x", "--json"])
    assert e.value.code == 14


def test_main_argv_none_uses_sys_argv(monkeypatch) -> None:
    captured = {}

    def fake_execute(c):
        captured["config"] = c
        return 0, "", None

    monkeypatch.setattr(cli.sys, "argv", ["relay-audit", "--base-url", "https://x"])
    monkeypatch.setattr(cli, "execute_scan", fake_execute)
    assert cli.main(None) == 0
    assert captured["config"].base_url == "https://x"


@pytest.mark.parametrize("bad_port", ["0", "-1", "65536", "70000"])
def test_main_serve_invalid_port_returns_invalid_audit(bad_port: str) -> None:
    """--serve 端口越界返回 invalid_audit (14)，而非 OverflowError 崩溃。"""
    with pytest.raises(SystemExit) as e:
        cli.main(["--serve", bad_port])
    assert e.value.code == 14


@pytest.mark.parametrize("bad_timeout", ["0", "-5"])
def test_main_invalid_timeout_returns_invalid_audit(bad_timeout: str) -> None:
    """--timeout <= 0 返回 invalid_audit (14)，而非 httpx.Timeout 抛 ValueError。"""
    with pytest.raises(SystemExit) as e:
        cli.main(["--base-url", "https://api.example.com", "--timeout", bad_timeout])
    assert e.value.code == 14
