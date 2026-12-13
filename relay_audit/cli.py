"""命令行入口 + 交互模式 — 只需 Key 和地址"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import getpass
import json
import os
import subprocess
import sys
import webbrowser
from pathlib import Path
from typing import Any, NoReturn

from . import __version__
from .models import ChatResult, Finding, ModelInfo, ScanConfig, ScanResult
from .reporter import (
    compute_pass_rate,
    print_json,
    print_model_comparison,
    print_terminal,
    save_report,
)
from .scanner import ModelsAuthError, fetch_models, fetch_models_with_headers, run_scan

# ── 工具函数 ──────────────────────────────────────────────────


def _key_path() -> str:
    return os.path.join(os.path.expanduser("~"), ".relay_key")


def _load_key_from_file() -> str:
    kf = _key_path()
    if os.path.isfile(kf):
        try:
            with open(kf, encoding="utf-8") as f:
                return f.read().strip()
        except OSError:
            pass
    return ""


def _save_key_to_file(key: str) -> None:
    kf = _key_path()
    if sys.platform == "win32":
        # 先创建空临时文件并收紧 ACL，成功后才写入明文；icacls 失败时
        # 磁盘上不会留下宽松权限的明文，也不会替换已有的有效密钥文件。
        kf_tmp = kf + ".tmp"
        with open(kf_tmp, "w", encoding="utf-8"):
            pass
        try:
            # getpass.getuser() 走环境变量回退链（USERNAME 等），
            # 无控制台进程（计划任务/服务）下比 os.getlogin() 健壮
            user = getpass.getuser()
            proc = subprocess.run(
                ["icacls", kf_tmp, "/inheritance:r", "/grant:r", f"{user}:F"],
                capture_output=True,
                check=False,
            )
            if proc.returncode != 0:
                raise OSError(f"icacls 退出码 {proc.returncode}")
        except Exception as exc:
            try:
                os.remove(kf_tmp)
            except OSError:
                pass
            raise OSError("无法设置密钥文件权限，已拒绝保存 API Key") from exc
        with open(kf_tmp, "w", encoding="utf-8") as f:
            f.write(key)
        os.replace(kf_tmp, kf)
    else:
        fd = os.open(kf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(key)
    print(f"  [v] 已保存到 {kf}")


def _delete_key_file() -> None:
    kf = _key_path()
    if os.path.isfile(kf):
        os.remove(kf)


def _ensure_utf8() -> None:
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except Exception:
            print("  [!] 无法设置 stdout 编码", file=sys.stderr)


# ── 模型自动选择 ──────────────────────────────────────────────

PREFERRED_ORDER = [
    "claude",
    "gpt",
    "gemini",
    "deepseek",
    "qwen",
    "kimi",
    "glm",
    "llama",
    "step",
    "mistral",
]

MODEL_FAMILIES = [
    "claude",
    "gpt",
    "gemini",
    "deepseek",
    "qwen",
    "llama",
    "mistral",
    "glm",
    "phi",
    "cohere",
    "yi",
    "gemma",
    "minicpm",
    "kimi",
    "doubao",
    "ernie",
    "hunyuan",
    "baichuan",
    "step",
    "spark",
]


def auto_select_model(model_ids: list[str], top_n: int = 1) -> list[str]:
    """从模型列表中智能选择最强的 N 个模型"""
    import re

    router_keywords = ["auto", "router", "pool", "default", "free", "fallback"]
    candidates = [
        m
        for m in model_ids
        if not any(k in m.lower() for k in router_keywords)
        and not m.startswith("text-embedding")
        and not m.startswith("tts-")
    ]
    if not candidates:
        candidates = model_ids

    def version_score(name: str) -> tuple:
        nums = re.findall(r"(\d+)\.?(\d*)?", name)
        parts = []
        for a, b in nums:
            parts.append(int(a))
            if b:
                parts.append(int(b))
        return tuple(parts) if parts else (0,)

    lower = [m.lower() for m in candidates]

    per_family: list[tuple[str, tuple]] = []
    for pref in PREFERRED_ORDER:
        matches = [
            (candidates[i], version_score(candidates[i]))
            for i, lw in enumerate(lower)
            if pref in lw
        ]
        if matches:
            matches.sort(key=lambda x: x[1], reverse=True)
            per_family.append(matches[0])

    if len(per_family) < top_n:
        used = {m for m, _ in per_family}
        all_scored = [(candidates[i], version_score(candidates[i])) for i in range(len(candidates))]
        all_scored.sort(key=lambda x: x[1], reverse=True)
        for name, score in all_scored:
            if name not in used:
                per_family.append((name, score))
                used.add(name)
                if len(per_family) >= top_n:
                    break

    selected = [name for name, _ in per_family]
    return selected[:top_n] if selected else (candidates[:1] if candidates else [])


def show_models_table(model_ids: list[str]) -> None:
    """在终端展示模型列表"""
    print(f"\n  该 API 共有 {len(model_ids)} 个模型：")
    families: dict[str, list[str]] = {}
    for m in model_ids:
        key = "其他"
        m_lower = m.lower()
        for fam in MODEL_FAMILIES:
            if fam in m_lower:
                key = fam
                break
        families.setdefault(key, []).append(m)

    for fam in MODEL_FAMILIES:
        if fam in families:
            models = families.pop(fam)
            print(f"  [{fam}] {', '.join(models[:8])}")
            if len(models) > 8:
                print(f"         ... 还有 {len(models) - 8} 个")

    if families:
        for fam, models in families.items():
            print(f"  [{fam}] {', '.join(models[:5])}")
            if len(models) > 5:
                print(f"         ... 还有 {len(models) - 5} 个")


# ── 扫描执行 ──────────────────────────────────────────────────


def _build_config(args: argparse.Namespace) -> ScanConfig:
    # samples 支持 0（不采样）；配置文件传入字符串时做健壮转换
    try:
        samples = int(args.samples) if args.samples is not None else 2
    except (TypeError, ValueError):
        samples = 2
    return ScanConfig(
        base_url=args.base_url,
        model=args.model or "",
        api_key_env=args.api_key_env or "RELAY_API_KEY",
        timeout=args.timeout or 60,
        samples=samples,
        compare=[m for m in (args.compare or []) if m],
        quick=bool(args.quick),
        stream=bool(args.stream),
        skip_safety=bool(args.skip_safety),
        json_output=bool(args.json),
        output=args.output,
        no_html=bool(args.no_html),
        config_file=args.config,
        smoke=bool(getattr(args, "smoke", False)),
        bundle_output=getattr(args, "bundle", None),
    )


def execute_scan(config: ScanConfig) -> tuple[int, str, ScanResult | None]:
    """加载 key 并执行扫描"""
    # --json 时抑制进度/日志输出，保证 stdout 只有 JSON（管道可解析）
    if config.json_output:
        config.quiet = True

    key = os.environ.get(config.api_key_env, "") or _load_key_from_file()
    if not key:
        print("错误: API Key 未设置（通过环境变量或 --key）", file=sys.stderr)
        return 14, "", None

    os.environ[config.api_key_env] = key

    if not config.model:
        if not config.quiet:
            print("  [i] 未指定模型，正在获取模型列表...")
        try:
            ids, model_headers = asyncio.run(
                fetch_models_with_headers(config.base_url, key, config.timeout)
            )
        except ModelsAuthError:
            print(
                "  [x] 鉴权失败：Key 无效、未开通或已被封禁（模型列表返回 401/403）",
                file=sys.stderr,
            )
            return 14, "", None
        if not ids:
            print("  [x] 无法获取模型列表，审计证据不足；可用 --model 手动指定", file=sys.stderr)
            return 5, "", None
        selected = auto_select_model(ids)
        if not selected:  # pragma: no cover — 非空 ids 时 auto_select_model 总会选出模型
            print("  [x] 无法自动选择模型，请用 --model 手动指定", file=sys.stderr)
            return 14, "", None
        config.model = selected[0]
        config.model_ids = ids  # 避免 run_scan 再次请求 /v1/models
        config.model_headers = model_headers  # 复用响应头做代理/CDN 分析
        if not config.quiet:
            print(f"  [i] 自动选择模型: {selected[0]}")

    result = asyncio.run(run_scan(config))
    exit_code = result.exit_code

    if config.bundle_output:
        try:
            from .audit_bundle import export_audit_bundle

            bundle_path = export_audit_bundle(
                result, config.bundle_output, config.command, exit_code
            )
            print(f"  证据包: {bundle_path}", file=sys.stderr if config.json_output else sys.stdout)
        except Exception as exc:
            print(f"  [x] 证据包写入失败，审计无效: {exc}", file=sys.stderr)
            return 14, "", result

    # 保存 JSON 结果
    try:
        from .serve import persist_result

        persist_result(result, config.base_url)
    except Exception as e:
        print(f"  [w] JSON 结果保存失败: {e}", file=sys.stderr)

    report_path = ""
    if not config.no_html:
        try:
            report_path = save_report(result, config.output)
        except Exception as _rpt_err:
            print(f"  [w] 报告保存失败: {_rpt_err}", file=sys.stderr)

    if config.json_output:
        print_json(result)
    else:
        try:
            print_terminal(result)
        except Exception as e:
            print(f"  [i] 终端输出异常: {e}")

    if report_path:
        if config.json_output:
            # --json 模式：stdout 必须是纯 JSON（供 jq 等管道解析），路径信息走 stderr
            print(f"  报告: {report_path}", file=sys.stderr)
        else:
            print(f"  报告: {report_path}")
            try:
                # as_uri() 要求绝对路径（相对路径在 Windows 上会抛 ValueError）
                webbrowser.open(Path(report_path).resolve().as_uri())
            except Exception:
                print("  [!] 无法打开浏览器", file=sys.stderr)

    return result.exit_code, report_path, result


# ── 展示模型列表 ─────────────────────────────────────────────


def cmd_list_models(args: argparse.Namespace) -> int:
    key = (
        args.key or os.environ.get(args.api_key_env or "RELAY_API_KEY", "") or _load_key_from_file()
    )
    if not key:
        print("错误: API Key 未设置", file=sys.stderr)
        return 14
    try:
        ids = asyncio.run(fetch_models(args.base_url, key, args.timeout or 60))
    except ModelsAuthError:
        print("  [x] 鉴权失败：Key 无效、未开通或已被封禁", file=sys.stderr)
        return 14
    if not ids:
        print("  [x] 无法获取模型列表，证据不足", file=sys.stderr)
        return 5
    show_models_table(ids)
    return 0


# ── 交互模式 ──────────────────────────────────────────────────


def interactive() -> int:
    """交互模式 — 只需 Key 和地址，全自动检测"""
    # 启用 Windows 终端 ANSI/UTF-8 转义码支持（VIRTUAL_TERMINAL_PROCESSING）
    if sys.platform == "win32":
        os.system("")  # type: ignore

    while True:
        print()
        print("  +------------------------------------------+")
        print("  |  Relay Audit - 中转 API 检测工具 v" + __version__ + "  |")
        print("  +------------------------------------------+")
        print()

        # API Key 用 getpass 掩码输入（无 TTY 时回退明文 input）
        def _prompt_key() -> str:
            # Windows 的 getpass 走控制台而非 stdin：管道/重定向调用交互模式
            # 会永久阻塞（实测），非 TTY 时直接读 stdin
            if not sys.stdin.isatty():
                return input("  [1/3] API Key > ").strip()
            try:
                return getpass.getpass("  [1/3] API Key > ").strip()
            except (EOFError, KeyboardInterrupt):
                raise
            except Exception:
                return input("  [1/3] API Key > ").strip()

        key = _prompt_key()
        while not key:
            print("  [x] API Key 不能为空")
            key = _prompt_key()
        os.environ["RELAY_API_KEY"] = key

        if not _load_key_from_file():
            save = input("  保存 Key 以便下次自动读取？(y/N): ").strip().lower()
            if save in ("y", "yes"):
                _save_key_to_file(key)

        while True:
            url = input("  [2/3] API 地址 > ").strip()
            if not url:
                print("  [x] 地址不能为空")
                continue
            if not url.startswith(("http://", "https://")):
                print("  [x] 地址需以 http:// 或 https:// 开头")
                continue
            break

        print("  [3/3] 正在获取模型列表...")
        try:
            ids = asyncio.run(fetch_models(url, key, 30))
        except ModelsAuthError:
            print("  [x] 鉴权失败：Key 无效、未开通或已被封禁")
            ids = []
        except Exception as e:
            print(f"  [x] 获取模型列表失败: {e}")
            ids = []
        if not ids:
            print("  [x] 无法连接，请检查地址和 Key 是否正确")
            retry = input("  重试？(y/N): ").strip().lower()
            if retry in ("y", "yes"):
                continue
            break

        show_models_table(ids)

        models_to_test = auto_select_model(ids, top_n=3)
        print(f"\n  自动选择 {len(models_to_test)} 个最强模型: {', '.join(models_to_test)}")

        # 允许用户确认或挑选模型：回车=全部，序号(如 1,2) 或模型名
        choice = input("  回车全部检测；或输入序号/模型名: ").strip()
        if choice:
            chosen: list[str] = []
            for part in choice.split(","):
                part = part.strip()
                if not part:
                    continue
                if part.isdigit():
                    i = int(part)
                    if 1 <= i <= len(models_to_test):
                        chosen.append(models_to_test[i - 1])
                else:
                    chosen.extend(m for m in ids if part.lower() in m.lower())
            if chosen:
                models_to_test = chosen[:3]
                print(f"  将检测: {', '.join(models_to_test)}")

        print(f"  [i] 并发扫描 {len(models_to_test)} 个模型...", flush=True)

        async def _scan_one(model: str, url: str = url) -> tuple[str, ScanResult | None]:
            cfg = ScanConfig(base_url=url, model=model, no_html=True, quiet=True)
            try:
                result = await run_scan(cfg)
                try:
                    from .serve import persist_result

                    persist_result(result, url)
                except Exception:
                    print("  [!] 保存扫描结果失败", file=sys.stderr)
                return model, result
            except Exception as e:
                print(f"  [x] {model}: 扫描失败 - {e}", file=sys.stderr)
                return model, None

        async def _run_all_scans(
            models: list[str] = models_to_test,
        ) -> list[tuple[str, ScanResult | None]]:
            return await asyncio.gather(*[_scan_one(m) for m in models])

        scan_results: list[tuple[str, ScanResult | None]] = asyncio.run(_run_all_scans())

        all_findings: list[Finding] = []
        all_results_list: list[ChatResult] = []
        total_duration = 0.0
        comparison_rows: list[dict[str, Any]] = []
        for model, scan_result in scan_results:
            if not scan_result:
                print(f"  [x] {model}: 扫描失败")
                continue
            for f in scan_result.findings:
                f.model_name = model
            all_findings.extend(scan_result.findings)
            all_results_list.extend(scan_result.results)
            # 各模型并发扫描，总耗时取最长而非累加
            total_duration = max(total_duration, scan_result.duration_s)
            ok_passed, ok_total = compute_pass_rate(scan_result.results)
            ok_lats = [r.latency_ms for r in scan_result.results if r.ok]
            avg_lat = int(sum(ok_lats) / len(ok_lats)) if ok_lats else 0
            comparison_rows.append(
                {
                    "model": model,
                    "risk": scan_result.risk_level,
                    "high": scan_result.high_count,
                    "med": scan_result.med_count,
                    "low": scan_result.low_count,
                    "passed": f"{ok_passed}/{ok_total}",
                    "avg_lat": avg_lat,
                }
            )
            high = scan_result.high_count
            if high:
                print(f"  [!] {model}: 发现 {high} 个高危问题")
            else:
                print(f"  [OK] {model}: 未发现高危问题")

        print_model_comparison(comparison_rows)

        try:
            from .scanner import PROBE_SUITE_VERSION

            final_config = ScanConfig(base_url=url, model=", ".join(models_to_test))
            model_infos = [ModelInfo(id=m) for m in ids]
            final_result = ScanResult(
                config=final_config,
                findings=all_findings,
                results=all_results_list,
                models=model_infos,
                started_at=dt.datetime.now(dt.timezone.utc).isoformat(),
                duration_s=total_duration,
                probe_suite=PROBE_SUITE_VERSION,
            )
            report_path = save_report(final_result)
            print(f"  报告: {report_path}")
            try:
                webbrowser.open(Path(report_path).resolve().as_uri())
            except Exception:
                print("  [!] 无法打开浏览器", file=sys.stderr)
        except Exception as e:
            print(f"  [x] 报告失败: {e}")

        again = input("\n  检测另一个？(y/N): ").strip().lower()
        if again not in ("y", "yes"):
            break

    print("  再见。")
    return 0


# ── 配置加载 ──────────────────────────────────────────────────


def load_config(path: str) -> dict[str, Any]:
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
            if not isinstance(data, dict):
                print(f"  [w] 配置文件 {path} 顶层不是 JSON 对象，已忽略", file=sys.stderr)
                return {}
            return data
    except FileNotFoundError:
        print(f"  [x] 配置文件不存在: {path}", file=sys.stderr)
    except json.JSONDecodeError as e:
        print(f"  [x] 配置文件 JSON 格式错误: {path}: {e}", file=sys.stderr)
    except OSError as e:
        print(f"  [x] 读取配置文件失败: {path}: {e}", file=sys.stderr)
    return {}


# ── CLI ───────────────────────────────────────────────────────


class AuditArgumentParser(argparse.ArgumentParser):
    """参数/配置错误统一映射为 invalid_audit（14）。"""

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(14, f"{self.prog}: error: {message}\n")


def _build_check_html_parser() -> AuditArgumentParser:
    """独立解析 `relay-audit check-html <path> [--json] [--strict]` 子命令。"""
    sub = AuditArgumentParser(
        prog="relay-audit check-html",
        description="离线自检独立 HTML 报告的完整性、离线自包含、无障碍结构与 CJK 宽度预算。",
    )
    sub.add_argument("path", help="待自检的 HTML 报告文件路径")
    sub.add_argument("--json", action="store_true", help="输出 JSON 格式自检结果")
    sub.add_argument(
        "--strict",
        action="store_true",
        help="严格模式：包含 warning 在内的任何发现均返回非零退出码",
    )
    return sub


def cmd_check_html(path: str, *, json_output: bool = False, strict: bool = False) -> int:
    """执行独立 HTML 报告离线自检，返回 0(通过) / 1(阻断) / 14(读取无效)。"""
    from .html_self_check import (
        HTML_SELF_CHECK_GROUPS,
        HTML_SELF_CHECK_RULE_COUNT,
        check_report_html,
        should_block_report,
    )

    try:
        raw_bytes = Path(path).read_bytes()
    except OSError as exc:
        print(f"  [x] HTML 报告无法读取: {exc}", file=sys.stderr)
        return 14

    html_text = raw_bytes.decode("utf-8", errors="replace")
    findings = check_report_html(html_text)
    blocked = should_block_report(findings, strict_errors=True, strict_all=strict)
    error_count = sum(1 for f in findings if f.severity == "error")
    warning_count = sum(1 for f in findings if f.severity == "warning")
    payload = {
        "ok": not blocked,
        "blocked": blocked,
        "path": str(path),
        "strict": strict,
        "rule_count": HTML_SELF_CHECK_RULE_COUNT,
        "rule_groups": dict(HTML_SELF_CHECK_GROUPS),
        "error_count": error_count,
        "warning_count": warning_count,
        "findings": [f.to_dict() for f in findings],
    }

    if json_output:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        status_cn = "通过" if not blocked else "阻断"
        print(
            f"  HTML 自检: {status_cn} "
            f"(规则 {HTML_SELF_CHECK_RULE_COUNT} 条 | 错误 {error_count} | 警告 {warning_count})"
        )
        for finding in findings:
            level = "ERROR" if finding.severity == "error" else "WARN"
            print(f"    - [{level}][{finding.rule_id}] {finding.message}")
            print(f"      {finding.fix}")
    return 1 if blocked else 0


def build_parser() -> argparse.ArgumentParser:
    ap = AuditArgumentParser(
        description="Relay Audit - OpenAI-compatible 中转 API 检测工具。只需提供 Key 和地址即可使用。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""示例:
  # 最简用法（自动选模型）
  set RELAY_API_KEY=sk-xxx
  relay-audit --base-url https://api.example.com

  # 指定模型
  relay-audit --base-url https://api.example.com --model claude-opus-4-6

  # 只看模型列表
  relay-audit --base-url https://api.example.com --models

  # 快速模式
  relay-audit --quick --base-url https://api.example.com

  # 离线自检导出的独立 HTML 报告
  relay-audit check-html report.html --json --strict

  # 无参数 = 交互模式
  relay-audit
""",
    )
    ap.add_argument(
        "--version",
        action="version",
        version=f"relay-audit {__version__}",
        help="显示版本号",
    )
    ap.add_argument("--base-url", help="API 端点地址")
    ap.add_argument("--model", default="", help="检测模型名（不填则自动选择）")
    ap.add_argument("--key", help="API Key（优先于环境变量）")
    ap.add_argument(
        "--api-key-env",
        default="RELAY_API_KEY",
        help="API Key 环境变量名 (默认 RELAY_API_KEY)",
    )
    ap.add_argument("--timeout", type=int, default=60, help="请求超时秒数 (默认 60)")
    ap.add_argument("--samples", type=int, default=2, help="稳定性采样次数 (默认 2)")
    ap.add_argument("--compare", action="append", default=[], help="对比模型（可多次使用）")
    ap.add_argument("--quick", action="store_true", help="快速模式（跳过高级与部分安全测试）")
    ap.add_argument("--smoke", action="store_true", help="冒烟模式（单端点前置检查 + 基础探针）")
    ap.add_argument(
        "--adversarial", action="store_true", help="运行本地对抗 fixture 门禁，不访问网络"
    )
    ap.add_argument("--stream", action="store_true", help="启用流式响应测试")
    ap.add_argument("--json", action="store_true", help="输出 JSON 格式结果")
    ap.add_argument("--output", help="报告输出路径")
    ap.add_argument("--bundle", help="导出可复核审计证据包（单 JSON）")
    ap.add_argument("--verify-bundle", metavar="PATH", help="复核证据包哈希链、四态语义与整体清单")
    ap.add_argument("--check-html", metavar="PATH", help="离线自检导出的独立 HTML 报告")
    ap.add_argument(
        "--strict",
        action="store_true",
        help="配合 check-html / --check-html：将警告也视为阻断失败",
    )
    ap.add_argument("--no-html", action="store_true", help="不生成 HTML 报告")
    ap.add_argument("--skip-safety", action="store_true", help="跳过安全测试")
    ap.add_argument("--config", help="JSON 配置文件路径")
    ap.add_argument(
        "--snapshot",
        action="store_true",
        help="扫描完成后写入纵向基准快照（默认 <报告目录>/benchmarks）",
    )
    ap.add_argument("--benchmark-dir", help="配合 --snapshot：快照输出目录")
    ap.add_argument(
        "--save-key",
        action="store_true",
        help="将 API Key 保存到 ~/.relay_key 以便下次自动读取",
    )
    ap.add_argument(
        "--serve",
        type=int,
        nargs="?",
        const=8080,
        metavar="PORT",
        help="启动报告查看服务器（默认端口 8080），可浏览历史扫描结果",
    )
    ap.add_argument(
        "--no-browser",
        action="store_true",
        help="配合 --serve：只监听端口，不自动打开浏览器（远机/容器场景）",
    )
    ap.add_argument(
        "--refresh-sus",
        action="store_true",
        help="在线刷新可疑模型名规则集（厂商发新版后更新判定阈值，无需升级工具）",
    )
    ap.add_argument(
        "--models",
        "--list-models",
        action="store_true",
        dest="list_models",
        help="只展示可用模型列表，不跑测试",
    )
    return ap


def main(argv: list[str] | None = None) -> int:
    _ensure_utf8()

    if argv is None:
        argv = sys.argv[1:]

    ap = build_parser()

    if not argv:
        try:
            return interactive()
        except KeyboardInterrupt:
            print("\n\n  [i] 已取消")
            return 130
        except Exception as e:
            print(f"\n  [x] 发生错误: {e}", file=sys.stderr)
            print("  [i] 按任意键退出", file=sys.stderr)
            return 1

    if argv[0] == "check-html":
        ch_args = _build_check_html_parser().parse_args(argv[1:])
        return cmd_check_html(
            ch_args.path,
            json_output=bool(ch_args.json),
            strict=bool(ch_args.strict),
        )

    args = ap.parse_args(argv)

    if args.check_html:
        return cmd_check_html(
            args.check_html,
            json_output=bool(args.json),
            strict=bool(args.strict),
        )

    if args.verify_bundle:
        from .audit_bundle import verify_audit_bundle

        try:
            verification = verify_audit_bundle(args.verify_bundle)
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            print(f"  [x] 证据包无效: {exc}", file=sys.stderr)
            return 14
        if args.json:
            print(json.dumps(verification, ensure_ascii=False))
        else:
            print(f"  证据包复核: {'通过' if verification['ok'] else '失败'}")
            for error in verification["errors"]:
                print(f"    - {error}")
        return 0 if verification["ok"] else 1

    if args.adversarial:
        from .adversarial import run_fixture_suite

        try:
            suite = run_fixture_suite()
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            print(f"  [x] 对抗 fixture 无效: {exc}", file=sys.stderr)
            return 14
        if args.json:
            print(json.dumps(suite, ensure_ascii=False, indent=2))
        else:
            for case in suite["cases"]:
                mark = "✓" if case["ok"] else "✗"
                print(f"  {mark} {case['id']}: {case['actual']} (预期 {case['expected']})")
            print(f"  对抗门禁: {suite['total'] - suite['failed']}/{suite['total']} 通过")
        return suite["exit_code"]

    if args.serve is not None:
        if not (1 <= args.serve <= 65535):
            ap.error("--serve 端口必须在 1-65535 之间")
        from .serve import run_server

        try:
            run_server(port=args.serve, open_browser=not args.no_browser)
        except OSError as e:
            print(
                f"  [x] 无法启动报告服务器：端口 {args.serve} 可能被占用 ({e})",
                file=sys.stderr,
            )
            return 1
        return 0

    if args.refresh_sus:
        from relay_audit import susdata

        try:
            version = susdata.refresh()
        except Exception as e:
            print(f"  [x] 规则集刷新失败: {e}", file=sys.stderr)
            return 1
        print(f"  [v] 可疑模型名规则集已更新: v{version}")
        print(f"  缓存: {susdata.cache_path()}")
        return 0

    if args.config:
        cfg = load_config(args.config)
        # 仅当某参数未被 CLI 显式提供（当前值仍等于 argparse 默认值）时，
        # 才允许配置文件覆盖。不能用"值是否为 falsy"判断——
        # 显式传入的 --samples 0 会因 0 == False 被误判为未设置而遭覆盖。
        # 用空 argv 重新解析得到默认值快照，避免依赖 argparse 私有结构。
        arg_defaults = vars(ap.parse_args([]))
        config_keys = [
            "base_url",
            "model",
            "timeout",
            "samples",
            "compare",
            "quick",
            "stream",
            "json",
            "output",
            "no_html",
            "skip_safety",
            "api_key_env",
        ]
        for key in config_keys:
            if key in cfg and getattr(args, key, None) == arg_defaults.get(key):
                setattr(args, key, cfg[key])

    if not args.base_url:
        ap.error("--base-url 是必填参数")
    if not args.base_url.startswith(("http://", "https://")):
        ap.error("--base-url 需以 http:// 或 https:// 开头")
    if args.timeout is not None and args.timeout <= 0:
        ap.error("--timeout 必须大于 0")

    if args.key:
        os.environ[args.api_key_env or "RELAY_API_KEY"] = args.key
    if args.save_key:
        # --key 与环境变量两条来路都支持保存：此前只在给了 --key 时生效，
        # 仅用环境变量 + --save-key 的合法用法会静默无效。
        key_to_save = args.key or os.environ.get(args.api_key_env or "RELAY_API_KEY", "")
        if key_to_save:
            try:
                _save_key_to_file(key_to_save)
            except OSError as exc:
                print(f"  [x] {exc}", file=sys.stderr)
                return 14
        else:
            print(
                "  [!] --save-key 未找到可保存的 Key：请用 --key 提供或先设置环境变量",
                file=sys.stderr,
            )

    if args.list_models:
        return cmd_list_models(args)

    config = _build_config(args)
    from .audit_bundle import sanitize_command

    config.command = sanitize_command(["relay-audit", *argv])
    try:
        ec, _, result = execute_scan(config)
        if args.snapshot and result is not None:
            from .benchmark import capture_result

            try:
                snapshot_path = capture_result(result, args.benchmark_dir)
                print(
                    f"  快照: {snapshot_path}",
                    file=sys.stderr if config.json_output else sys.stdout,
                )
            except Exception as e:
                print(f"  [w] 快照写入失败: {e}", file=sys.stderr)
        return ec
    except KeyboardInterrupt:
        print("\n  [i] 已取消")
        return 130
    except Exception as e:
        print(f"\n  [x] 扫描配置或执行无效: {e}", file=sys.stderr)
        return 14


if __name__ == "__main__":  # pragma: no cover — 入口守卫，由 relay_audit/__main__.py 覆盖
    raise SystemExit(main())
