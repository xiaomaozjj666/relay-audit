"""Zero-dependency standalone HTML report self-check gate.

Validates exported HTML reports for:
- Document completeness & UTF-8 encoding integrity (no truncation, no mojibake U+FFFD)
- Strict offline self-containment (zero external remote asset URLs or CSS imports)
- Accessibility landmarks & inline SVG labeling (<title>, <main>, SVG labels)
- CJK-aware header/badge width budgets (0.60em narrow / 1.0em East Asian Wide)
"""

from __future__ import annotations

import dataclasses
import re
import unicodedata
from collections.abc import Sequence
from html.parser import HTMLParser
from typing import Literal

SeverityLevel = Literal["error", "warning"]

HEADER_BADGE_WIDTH_BUDGET_EM: float = 44.0
NARROW_CHAR_ADVANCE_EM: float = 0.60
WIDE_CHAR_ADVANCE_EM: float = 1.0

_BADGE_CLASSES: frozenset[str] = frozenset(
    {
        "risk-level",
        "badge",
        "badge-type",
        "tag",
        "cat",
        "stat-pill",
        "model-tag",
        "model-chip",
        "stream-tag",
        "cmp-sev",
        "cmp-diff-pill",
        "cmp-fast-tag",
    }
)
_HEADER_TAGS: frozenset[str] = frozenset({"h1", "h2", "h3"})
_VOID_ELEMENTS: frozenset[str] = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)
_CLOSING_BODY_RE = re.compile(r"</body\s*>", re.IGNORECASE)
_CLOSING_HTML_RE = re.compile(r"</html\s*>", re.IGNORECASE)
_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_CSS_REMOTE_IMPORT_RE = re.compile(
    r"@import\s+(?:url\(\s*)?['\"]?\s*(https?://|//)[^\s'\"();]+",
    re.IGNORECASE,
)
_CSS_REMOTE_URL_RE = re.compile(
    r"url\(\s*['\"]?\s*(https?://|//)[^)'\"\s]+",
    re.IGNORECASE,
)


@dataclasses.dataclass(frozen=True)
class HtmlSelfCheckRule:
    """Metadata describing a single HTML self-check rule."""

    rule_id: str
    group: str
    default_severity: SeverityLevel
    summary: str


HTML_SELF_CHECK_RULES: tuple[HtmlSelfCheckRule, ...] = (
    HtmlSelfCheckRule(
        "doc.truncated",
        "document",
        "error",
        "HTML 文档完整闭合（包含 </body> 与 </html>）",
    ),
    HtmlSelfCheckRule(
        "doc.mojibake",
        "document",
        "error",
        "HTML 文档不含 UTF-8 替换乱码字符 U+FFFD",
    ),
    HtmlSelfCheckRule(
        "offline.remote-asset",
        "offline",
        "error",
        "禁止外链静态资源 URL（src / srcset / <link href> / <object data> / <base href>）",
    ),
    HtmlSelfCheckRule(
        "offline.remote-css",
        "offline",
        "error",
        "禁止外部 CSS @import 与 url(http(s)://... / //...)",
    ),
    HtmlSelfCheckRule(
        "a11y.missing-title",
        "accessibility",
        "error",
        "文档必须包含非空 <title>",
    ),
    HtmlSelfCheckRule(
        "a11y.missing-main",
        "accessibility",
        "error",
        "文档必须包含 <main> 或 role='main' 主地标",
    ),
    HtmlSelfCheckRule(
        "a11y.unlabeled-svg",
        "accessibility",
        "error",
        "内联 <svg> 必须提供无障碍标签或标记 aria-hidden='true'",
    ),
    HtmlSelfCheckRule(
        "layout.header-width-budget",
        "layout",
        "warning",
        "标题元素（h1/h2/h3）视觉宽度不超 44em CJK 预算",
    ),
    HtmlSelfCheckRule(
        "layout.badge-width-budget",
        "layout",
        "warning",
        "徽章/标签元素视觉宽度不超 44em CJK 预算",
    ),
)


def _compute_groups(rules: Sequence[HtmlSelfCheckRule]) -> dict[str, int]:
    groups: dict[str, int] = {}
    for rule in rules:
        groups[rule.group] = groups.get(rule.group, 0) + 1
    return groups


HTML_SELF_CHECK_GROUPS: dict[str, int] = _compute_groups(HTML_SELF_CHECK_RULES)
HTML_SELF_CHECK_RULE_COUNT: int = len(HTML_SELF_CHECK_RULES)


@dataclasses.dataclass(frozen=True)
class HtmlSelfCheckFinding:
    """Single actionable finding emitted by the HTML self-check gate."""

    rule_id: str
    severity: SeverityLevel
    message: str
    fix: str

    def to_dict(self) -> dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "fix": self.fix,
        }


def estimate_visual_width_em(text: str) -> float:
    """Estimate single-line visual width in em (0.60 narrow / 1.0 East Asian Wide)."""
    collapsed = " ".join(text.split())
    total = 0.0
    for ch in collapsed:
        eaw = unicodedata.east_asian_width(ch)
        total += WIDE_CHAR_ADVANCE_EM if eaw in ("W", "F") else NARROW_CHAR_ADVANCE_EM
    return round(total, 2)


def _is_remote_url(value: str) -> bool:
    candidate = value.strip().lower()
    return candidate.startswith(("http://", "https://", "//"))


def _scan_css_for_remote_urls(css: str) -> list[str]:
    cleaned = _CSS_COMMENT_RE.sub("", css)
    hits: list[str] = []
    for match in _CSS_REMOTE_IMPORT_RE.finditer(cleaned):
        hits.append(match.group(0).strip())
    for match in _CSS_REMOTE_URL_RE.finditer(cleaned):
        snippet = match.group(0).strip()
        if not any(snippet in existing for existing in hits):
            hits.append(snippet)
    return hits


@dataclasses.dataclass
class _SvgState:
    decorative: bool
    has_label: bool


@dataclasses.dataclass
class _TextCapture:
    kind: Literal["header", "badge"]
    label: str
    depth: int
    chunks: list[str] = dataclasses.field(default_factory=list)


class _ReportHtmlInspector(HTMLParser):
    """Single-pass zero-dep HTML parser collecting self-check facts."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.has_main_landmark = False
        self.doc_titles: list[str] = []
        self.remote_assets: list[str] = []
        self.remote_css_hits: list[str] = []
        self.unlabeled_svg_count = 0
        self.captured_headers: list[tuple[str, str]] = []
        self.captured_badges: list[tuple[str, str]] = []

        self._depth = 0
        self._in_style = False
        self._style_chunks: list[str] = []
        self._in_title = False
        self._title_chunks: list[str] = []
        self._svg_stack: list[_SvgState] = []
        self._captures: list[_TextCapture] = []

    def _record_remote_css(self, css: str, source: str) -> None:
        for hit in _scan_css_for_remote_urls(css):
            self.remote_css_hits.append(f"{source}: {hit}")

    def _check_asset_attrs(self, tag: str, attr_map: dict[str, str]) -> None:
        for attr in ("src", "poster"):
            val = attr_map.get(attr, "")
            if _is_remote_url(val):
                self.remote_assets.append(f'<{tag} {attr}="{val.strip()}">')
        srcset = attr_map.get("srcset", "")
        if srcset:
            for item in srcset.split(","):
                parts = item.strip().split()
                if parts and _is_remote_url(parts[0]):
                    self.remote_assets.append(f'<{tag} srcset="{parts[0]}">')
        if tag in ("link", "base"):
            href = attr_map.get("href", "")
            if _is_remote_url(href):
                self.remote_assets.append(f'<{tag} href="{href.strip()}">')
        if tag == "object":
            data_url = attr_map.get("data", "")
            if _is_remote_url(data_url):
                self.remote_assets.append(f'<object data="{data_url.strip()}">')

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        is_void = tag_l in _VOID_ELEMENTS
        if not is_void:
            self._depth += 1
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        self._check_asset_attrs(tag_l, attr_map)

        inline_style = attr_map.get("style", "")
        if inline_style:
            self._record_remote_css(inline_style, f"<{tag_l} style>")

        if tag_l == "main" or attr_map.get("role", "").strip().lower() == "main":
            self.has_main_landmark = True

        if tag_l == "style":
            self._in_style = True
            self._style_chunks = []
        elif tag_l == "title":
            self._in_title = True
            self._title_chunks = []
        elif tag_l == "svg":
            decorative = attr_map.get("aria-hidden", "").strip().lower() == "true"
            has_label = bool(
                attr_map.get("aria-label", "").strip()
                or attr_map.get("aria-labelledby", "").strip()
                or attr_map.get("title", "").strip()
            )
            self._svg_stack.append(_SvgState(decorative=decorative, has_label=has_label))

        if not is_void:
            if tag_l in _HEADER_TAGS:
                self._captures.append(_TextCapture("header", f"<{tag_l}>", self._depth))
            else:
                classes = {c for c in attr_map.get("class", "").split() if c}
                matched_badge = sorted(classes & _BADGE_CLASSES)
                if matched_badge:
                    self._captures.append(
                        _TextCapture("badge", f"<{tag_l}.{matched_badge[0]}>", self._depth)
                    )

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag.lower() not in _VOID_ELEMENTS:
            self.handle_endtag(tag)

    def handle_data(self, data: str) -> None:
        if self._in_style:
            self._style_chunks.append(data)
        if self._in_title:
            self._title_chunks.append(data)
        if self._captures:
            for cap in self._captures:
                cap.chunks.append(data)

    def _flush_capture(self, cap: _TextCapture) -> None:
        text = " ".join("".join(cap.chunks).split())
        if text:
            if cap.kind == "header":
                self.captured_headers.append((cap.label, text))
            else:
                self.captured_badges.append((cap.label, text))

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l in _VOID_ELEMENTS:
            return
        if tag_l == "style" and self._in_style:
            self._record_remote_css("".join(self._style_chunks), "<style>")
            self._in_style = False
            self._style_chunks = []
        elif tag_l == "title" and self._in_title:
            title_text = "".join(self._title_chunks).strip()
            if self._svg_stack:
                if title_text:
                    self._svg_stack[-1].has_label = True
            else:
                self.doc_titles.append(title_text)
            self._in_title = False
            self._title_chunks = []
        elif tag_l == "svg" and self._svg_stack:
            state = self._svg_stack.pop()
            if not state.decorative and not state.has_label:
                self.unlabeled_svg_count += 1

        while self._captures and self._captures[-1].depth >= self._depth:
            self._flush_capture(self._captures.pop())

        self._depth = max(0, self._depth - 1)

    def finalize(self) -> None:
        """Flush any unclosed <style>, <svg>, or captured text frames after EOF."""
        if self._in_style:
            # Python <= 3.12.10 leaves unclosed CDATA in self.rawdata on close().
            pending_css = "".join(self._style_chunks) + self.rawdata
            if pending_css:
                self._record_remote_css(pending_css, "<style>")
            self._in_style = False
            self._style_chunks = []
        while self._svg_stack:
            state = self._svg_stack.pop()
            if not state.decorative and not state.has_label:
                self.unlabeled_svg_count += 1
        while self._captures:
            self._flush_capture(self._captures.pop())


def check_report_html(html: str) -> list[HtmlSelfCheckFinding]:
    """Run all standalone HTML report quality-gate checks and return findings."""
    findings: list[HtmlSelfCheckFinding] = []

    if not html or not html.strip():
        findings.append(
            HtmlSelfCheckFinding(
                rule_id="doc.truncated",
                severity="error",
                message="HTML 报告内容为空或仅包含空白字符。",
                fix="Fix: 重新生成完整 HTML 报告并检查磁盘空间与写入流是否被截断。",
            )
        )
        return findings

    missing_closers: list[str] = []
    if not _CLOSING_BODY_RE.search(html):
        missing_closers.append("</body>")
    if not _CLOSING_HTML_RE.search(html):
        missing_closers.append("</html>")
    if missing_closers:
        findings.append(
            HtmlSelfCheckFinding(
                rule_id="doc.truncated",
                severity="error",
                message=f"HTML 报告疑似截断，缺少闭合标签: {', '.join(missing_closers)}。",
                fix="Fix: 补齐缺失的 </body> / </html> 闭合标签并重新导出完整报告。",
            )
        )

    mojibake_count = html.count("\ufffd")
    if mojibake_count:
        findings.append(
            HtmlSelfCheckFinding(
                rule_id="doc.mojibake",
                severity="error",
                message=f"检测到 {mojibake_count} 个 UTF-8 替换字符 (U+FFFD)，报告存在乱码风险。",
                fix="Fix: 以 UTF-8 编码重新生成并保存报告，排查上游响应中的非法字节序列。",
            )
        )

    inspector = _ReportHtmlInspector()
    inspector.feed(html)
    inspector.close()
    inspector.finalize()

    for asset in inspector.remote_assets:
        findings.append(
            HtmlSelfCheckFinding(
                rule_id="offline.remote-asset",
                severity="error",
                message=f"检测到外部网络资源引用（破坏离线自包含）: {asset}",
                fix="Fix: 移除所有 http(s):// 或 // 外部资源 URL，改用内联脚本/样式或 data: URI。",
            )
        )

    for css_hit in inspector.remote_css_hits:
        findings.append(
            HtmlSelfCheckFinding(
                rule_id="offline.remote-css",
                severity="error",
                message=f"检测到外部 CSS 资源引用（破坏离线自包含）: {css_hit}",
                fix="Fix: 移除 CSS 中的外部 @import 与 url(http(s)://... / //...)，改用本地字体栈或内联资源。",
            )
        )

    if not any(t.strip() for t in inspector.doc_titles):
        findings.append(
            HtmlSelfCheckFinding(
                rule_id="a11y.missing-title",
                severity="error",
                message="HTML 报告缺少非空 <title> 元素。",
                fix="Fix: 在 <head> 中添加非空 <title>（例如 <title>Relay Audit | 端点地址</title>）。",
            )
        )

    if not inspector.has_main_landmark:
        findings.append(
            HtmlSelfCheckFinding(
                rule_id="a11y.missing-main",
                severity="error",
                message='HTML 报告缺少 <main> 或 role="main" 主内容地标。',
                fix='Fix: 使用 <main>...</main> 或 role="main" 包裹报告核心内容区域。',
            )
        )

    if inspector.unlabeled_svg_count:
        findings.append(
            HtmlSelfCheckFinding(
                rule_id="a11y.unlabeled-svg",
                severity="error",
                message=f"发现 {inspector.unlabeled_svg_count} 个未标注无障碍名称的内联 <svg> 图形。",
                fix='Fix: 为信息性 <svg> 添加 aria-label / aria-labelledby / <title> 子元素，装饰性图标请标注 aria-hidden="true"。',
            )
        )

    for label, text in inspector.captured_headers:
        width = estimate_visual_width_em(text)
        if width > HEADER_BADGE_WIDTH_BUDGET_EM:
            preview = text if len(text) <= 40 else text[:37] + "..."
            findings.append(
                HtmlSelfCheckFinding(
                    rule_id="layout.header-width-budget",
                    severity="warning",
                    message=(
                        f"标题 {label} 视觉宽度 {width:.1f}em 超过 "
                        f"{HEADER_BADGE_WIDTH_BUDGET_EM:.0f}em 预算: {preview!r}"
                    ),
                    fix=(
                        f"Fix: 精简 {label} 文本至 <= {HEADER_BADGE_WIDTH_BUDGET_EM:.0f}em "
                        "（约 44 个中文字符或 73 个英文字符），或将补充细节移至副标题/详情区。"
                    ),
                )
            )

    for label, text in inspector.captured_badges:
        width = estimate_visual_width_em(text)
        if width > HEADER_BADGE_WIDTH_BUDGET_EM:
            preview = text if len(text) <= 40 else text[:37] + "..."
            findings.append(
                HtmlSelfCheckFinding(
                    rule_id="layout.badge-width-budget",
                    severity="warning",
                    message=(
                        f"徽章/标签 {label} 视觉宽度 {width:.1f}em 超过 "
                        f"{HEADER_BADGE_WIDTH_BUDGET_EM:.0f}em 预算: {preview!r}"
                    ),
                    fix=(
                        f"Fix: 缩短不可折行标签 {label} 至 <= {HEADER_BADGE_WIDTH_BUDGET_EM:.0f}em，"
                        "或改为多行描述单元格并设置 overflow-wrap: anywhere。"
                    ),
                )
            )

    return findings


def should_block_report(
    findings: Sequence[HtmlSelfCheckFinding],
    *,
    strict_errors: bool = True,
    strict_all: bool = False,
) -> bool:
    """Pure decision gate determining whether HTML self-check findings block release."""
    if strict_all:
        return bool(findings)
    if strict_errors:
        return any(f.severity == "error" for f in findings)
    return False
