"""Generate fresh README screenshots (report-sample.png & serve-dashboard.png).

Starts bundled mock relay instances (standard + mid-scan 401 ban simulation),
runs real ``relay-audit`` scans into an isolated temporary reports directory,
and captures both the generated HTML report (with findings expanded) and the
``relay-audit --serve`` multi-run history dashboard via Playwright.

Usage:
    python scripts/capture_screenshots.py
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = REPO_ROOT / "docs" / "screenshots"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_http(url: str, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.5) as resp:
                if resp.status < 500:
                    return
        except Exception:
            time.sleep(0.25)
    raise RuntimeError(f"Service did not become ready in time: {url}")


def _capture_with_playwright(html_file: Path, serve_url: str, out_dir: Path) -> None:
    """Use Playwright (Python if available, else Node @playwright/test via Edge)."""
    script = f"""
const pwPath = process.env.PW_MODULE || "@playwright/test";
const {{ chromium }} = require(pwPath);

(async () => {{
  let browser;
  try {{
    browser = await chromium.launch({{ channel: "msedge" }});
  }} catch {{
    browser = await chromium.launch();
  }}
  const ctx = await browser.newContext({{
    viewport: {{ width: 1280, height: 860 }},
    deviceScaleFactor: 1,
  }});
  const page = await ctx.newPage();

  await page.goto({html_file.as_uri()!r}, {{ waitUntil: "networkidle" }});
  await page.waitForTimeout(500);
  // 展开低危/信息分组，完整呈现多等级检出项
  await page.evaluate(() => {{
    for (const s of document.querySelectorAll("details > summary")) {{
      if ((s.textContent || "").includes("低危")) {{
        s.click();
        break;
      }}
    }}
  }});
  await page.waitForTimeout(300);
  await page.screenshot({{
    path: {str(out_dir / "report-sample.png")!r},
    fullPage: true,
  }});

  await page.setViewportSize({{ width: 1280, height: 680 }});
  await page.goto({serve_url!r}, {{ waitUntil: "networkidle" }});
  await page.waitForTimeout(700);
  await page.screenshot({{
    path: {str(out_dir / "serve-dashboard.png")!r},
  }});

  await browser.close();
}})().catch((err) => {{
  console.error(err);
  process.exit(1);
}});
"""
    try:
        from playwright.sync_api import sync_playwright  # type: ignore[import-not-found]

        with sync_playwright() as pw:
            try:
                browser = pw.chromium.launch(channel="msedge")
            except Exception:
                browser = pw.chromium.launch()
            page = browser.new_page(viewport={"width": 1280, "height": 860})
            page.goto(html_file.as_uri(), wait_until="networkidle")
            page.wait_for_timeout(500)
            page.evaluate(
                """() => {
                    for (const s of document.querySelectorAll("details > summary")) {
                        if ((s.textContent || "").includes("低危")) { s.click(); break; }
                    }
                }"""
            )
            page.wait_for_timeout(300)
            page.screenshot(path=str(out_dir / "report-sample.png"), full_page=True)
            page.set_viewport_size({"width": 1280, "height": 680})
            page.goto(serve_url, wait_until="networkidle")
            page.wait_for_timeout(700)
            page.screenshot(path=str(out_dir / "serve-dashboard.png"))
            browser.close()
        return
    except ImportError:
        pass

    env = os.environ.copy()
    subprocess.run(["node", "-e", script], check=True, env=env)


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    mock_port = _free_port()
    ban_port = _free_port()
    serve_port = _free_port()

    with tempfile.TemporaryDirectory(prefix="relay-audit-shots-") as tmp:
        reports_dir = Path(tmp) / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        env["RELAY_AUDIT_REPORTS_DIR"] = str(reports_dir)
        env["RELAY_API_KEY"] = "sk-mock-demo-key-1234567890"
        env["PYTHONUTF8"] = "1"

        mock_proc = subprocess.Popen(
            [
                sys.executable,
                str(REPO_ROOT / "scripts" / "mock_relay.py"),
                "--port",
                str(mock_port),
            ],
            cwd=str(REPO_ROOT),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        ban_proc = subprocess.Popen(
            [
                sys.executable,
                str(REPO_ROOT / "scripts" / "mock_relay.py"),
                "--port",
                str(ban_port),
                "--ban-after",
                "10",
            ],
            cwd=str(REPO_ROOT),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        serve_proc: subprocess.Popen[bytes] | None = None
        try:
            _wait_http(f"http://127.0.0.1:{mock_port}/v1/models")
            _wait_http(f"http://127.0.0.1:{ban_port}/v1/models")

            # 1) 完整流式审计（身份替换 + 可疑模型名 + 多供应商聚合）
            subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "relay_audit",
                    "--base-url",
                    f"http://127.0.0.1:{mock_port}",
                    "--model",
                    "gpt-4o",
                    "--stream",
                ],
                cwd=str(REPO_ROOT),
                env=env,
                check=False,
            )
            # 2) 中途封号模拟（演示 401 USER_INACTIVE 与证据不足单独归类）
            subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "relay_audit",
                    "--base-url",
                    f"http://127.0.0.1:{ban_port}",
                    "--model",
                    "claude-opus-4-6",
                    "--quick",
                ],
                cwd=str(REPO_ROOT),
                env=env,
                check=False,
            )
            # 3) 匹配模型身份快速扫描（形成多目标/多状态历史记录）
            subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "relay_audit",
                    "--base-url",
                    f"http://127.0.0.1:{mock_port}",
                    "--model",
                    "glm-4.7",
                    "--quick",
                ],
                cwd=str(REPO_ROOT),
                env=env,
                check=False,
            )

            html_reports = sorted(reports_dir.glob("relay_report_*.html"), reverse=True)
            if not html_reports:
                raise RuntimeError("No HTML report was generated by mock scan")
            target_html = max(html_reports, key=lambda p: p.stat().st_size)

            serve_proc = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "relay_audit",
                    "--serve",
                    str(serve_port),
                    "--no-browser",
                ],
                cwd=str(REPO_ROOT),
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            _wait_http(f"http://127.0.0.1:{serve_port}/api/reports")
            _capture_with_playwright(target_html, f"http://127.0.0.1:{serve_port}/", OUT_DIR)
            print("Generated:", OUT_DIR / "report-sample.png")
            print("Generated:", OUT_DIR / "serve-dashboard.png")
        finally:
            if serve_proc is not None:
                serve_proc.terminate()
                serve_proc.wait(timeout=5)
            mock_proc.terminate()
            mock_proc.wait(timeout=5)
            ban_proc.terminate()
            ban_proc.wait(timeout=5)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
