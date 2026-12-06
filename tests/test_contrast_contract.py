"""Strict design-token WCAG 2.x contrast contract for HTML report & web console CSS.

Inspired by diagram-design/scripts/verify-contrast.py:
- Parses EVERY color custom property across Light & Dark themes in both
  `relay_audit/reporter.py` (standalone report) and `relay_audit/serve.py` (web console).
- Alpha-composites translucent `rgba(...)` colors over their real canvas background.
- Rejects ANY unclassified color token (prevents silent contrast regressions).
- Enforces WCAG 2.x contrast (`>= 4.5:1` normal text, `>= 3.0:1` essential non-text).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

import pytest

RGBA = tuple[float, float, float, float]
RGB = tuple[float, float, float]
TokenRole = Literal["text", "non-text", "background", "decorative"]

REPO_ROOT = Path(__file__).resolve().parent.parent
REPORTER_PATH = REPORTER_FILE = REPO_ROOT / "relay_audit" / "reporter.py"
SERVE_PATH = REPO_ROOT / "relay_audit" / "serve.py"

_HEX_COLOR_RE = re.compile(r"^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$")
_RGBA_COLOR_RE = re.compile(
    r"^rgba?\(\s*(\d+(?:\.\d+)?)\s*,\s*(\d+(?:\.\d+)?)\s*,\s*(\d+(?:\.\d+)?)"
    r"(?:\s*,\s*(\d*\.?\d+))?\s*\)$"
)
_DECL_RE = re.compile(r"(--[a-z0-9-]+)\s*:\s*([^;]+);")
_ROOT_BLOCK_RE = re.compile(
    r'(:root(?:\[data-theme="dark"\]|:not\(\[data-theme="light"\]\))?)\s*\{\{?([^}]+)\}\}?'
)


def parse_css_color(raw: str) -> RGBA | None:
    """Parse hex (`#rgb`/`#rrggbb`) or `rgb()`/`rgba()` into (r, g, b, alpha)."""
    val = raw.strip()
    hex_m = _HEX_COLOR_RE.fullmatch(val)
    if hex_m:
        digits = hex_m.group(1)
        if len(digits) == 3:
            digits = "".join(c * 2 for c in digits)
        return (
            float(int(digits[0:2], 16)),
            float(int(digits[2:4], 16)),
            float(int(digits[4:6], 16)),
            1.0,
        )
    rgba_m = _RGBA_COLOR_RE.fullmatch(val)
    if rgba_m:
        r, g, b = float(rgba_m.group(1)), float(rgba_m.group(2)), float(rgba_m.group(3))
        alpha = float(rgba_m.group(4)) if rgba_m.group(4) is not None else 1.0
        return (r, g, b, alpha)
    return None


def alpha_composite(fg: RGBA, bg: RGB) -> RGB:
    """Porter-Duff source-over composite of translucent fg over opaque bg."""
    alpha = max(0.0, min(1.0, fg[3]))
    return (
        fg[0] * alpha + bg[0] * (1.0 - alpha),
        fg[1] * alpha + bg[1] * (1.0 - alpha),
        fg[2] * alpha + bg[2] * (1.0 - alpha),
    )


def relative_luminance(rgb: RGB) -> float:
    """WCAG 2.x relative luminance (IEC 61966-2-1 sRGB transfer function)."""

    def _linear(channel: float) -> float:
        srgb = channel / 255.0
        if srgb <= 0.04045:
            return srgb / 12.92
        return float(((srgb + 0.055) / 1.055) ** 2.4)

    return 0.2126 * _linear(rgb[0]) + 0.7152 * _linear(rgb[1]) + 0.0722 * _linear(rgb[2])


def contrast_ratio(c1: RGB, c2: RGB) -> float:
    """WCAG 2.x contrast ratio in [1.0, 21.0]."""
    l1 = relative_luminance(c1)
    l2 = relative_luminance(c2)
    lighter, darker = max(l1, l2), min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)


def extract_theme_color_tokens(source_path: Path) -> dict[str, dict[str, RGBA]]:
    """Extract all screen-theme CSS color custom properties from a Python template file."""
    text = source_path.read_text(encoding="utf-8")
    # Screen themes live before @media print (if present)
    screen_css = text.split("@media print")[0]
    themes: dict[str, dict[str, RGBA]] = {}
    for match in _ROOT_BLOCK_RE.finditer(screen_css):
        selector = match.group(1)
        body = match.group(2)
        color_tokens: dict[str, RGBA] = {}
        for prop, raw_val in _DECL_RE.findall(body):
            parsed = parse_css_color(raw_val)
            if parsed is not None:
                color_tokens[prop] = parsed
        themes[selector] = color_tokens
    return themes


def assert_all_tokens_classified(
    tokens: dict[str, RGBA],
    roles: dict[str, TokenRole],
    *,
    label: str,
) -> None:
    """Fail if any declared color token is unclassified or if the role table is stale."""
    unclassified = sorted(set(tokens) - set(roles))
    assert not unclassified, (
        f"[{label}] Unclassified color token(s) found: {unclassified}. "
        "Add each token to the role classification table with its WCAG contrast contract."
    )
    stale = sorted(set(roles) - set(tokens))
    assert not stale, f"[{label}] Stale role-table token(s) no longer declared in CSS: {stale}."


# ── Explicit token classification tables ────────────────────

REPORTER_TOKEN_ROLES: dict[str, TokenRole] = {
    # Canvas / surface / badge-fill backgrounds
    "--bg": "background",
    "--card": "background",
    "--surface": "background",
    "--surface-soft": "background",
    "--red-bg": "background",
    "--amber-bg": "background",
    "--green-bg": "background",
    "--blue-bg": "background",
    "--stream-bg": "background",
    "--fail-row": "background",
    "--pending-row": "background",
    # Foreground text tokens (>= 4.5:1)
    "--text": "text",
    "--muted": "text",
    "--subtle": "text",
    "--red": "text",
    "--amber": "text",
    "--green": "text",
    "--blue": "text",
    "--purple": "text",
    "--on-focus": "text",
    # Essential non-text UI indicators (>= 3.0:1)
    "--focus": "non-text",
    # Decorative structural hairline borders
    "--border": "decorative",
    "--row-border": "decorative",
    "--red-border": "decorative",
}

REPORTER_CONTRAST_PAIRS: list[tuple[str, str, float]] = [
    ("--text", "--bg", 4.5),
    ("--text", "--card", 4.5),
    ("--text", "--surface", 4.5),
    ("--text", "--surface-soft", 4.5),
    ("--muted", "--bg", 4.5),
    ("--muted", "--card", 4.5),
    ("--muted", "--surface", 4.5),
    ("--muted", "--surface-soft", 4.5),
    ("--subtle", "--bg", 4.5),
    ("--subtle", "--card", 4.5),
    ("--subtle", "--surface", 4.5),
    ("--subtle", "--surface-soft", 4.5),
    ("--red", "--card", 4.5),
    ("--red", "--red-bg", 4.5),
    ("--red", "--fail-row", 4.5),
    ("--amber", "--card", 4.5),
    ("--amber", "--amber-bg", 4.5),
    ("--amber", "--pending-row", 4.5),
    ("--green", "--card", 4.5),
    ("--green", "--green-bg", 4.5),
    ("--blue", "--card", 4.5),
    ("--blue", "--surface-soft", 4.5),
    ("--blue", "--blue-bg", 4.5),
    ("--blue", "--stream-bg", 4.5),
    ("--purple", "--card", 4.5),
    ("--purple", "--pending-row", 4.5),
    ("--on-focus", "--focus", 4.5),
    ("--focus", "--card", 3.0),
    ("--focus", "--bg", 3.0),
]

SERVE_TOKEN_ROLES: dict[str, TokenRole] = {
    # Canvas / surface / badge-fill backgrounds
    "--bg": "background",
    "--card": "background",
    "--surface": "background",
    "--hover": "background",
    "--accent-soft": "background",
    "--high-bg": "background",
    "--med-bg": "background",
    "--low-bg": "background",
    "--unk-bg": "background",
    "--html-bg": "background",
    "--json-bg": "background",
    # Foreground text tokens (>= 4.5:1)
    "--text": "text",
    "--muted": "text",
    "--subtle": "text",
    "--accent": "text",
    "--accent-hover": "text",
    "--on-accent": "text",
    "--high": "text",
    "--med": "text",
    "--low": "text",
    "--on-low": "text",
    "--unk": "text",
    "--html-fg": "text",
    "--json-fg": "text",
    # Essential non-text UI indicators (>= 3.0:1)
    "--focus": "non-text",
    # Decorative hairline dividers
    "--border": "decorative",
    "--row": "decorative",
    "--accent-border": "decorative",
}

SERVE_CONTRAST_PAIRS: list[tuple[str, str, float]] = [
    ("--text", "--bg", 4.5),
    ("--text", "--card", 4.5),
    ("--text", "--surface", 4.5),
    ("--text", "--hover", 4.5),
    ("--muted", "--bg", 4.5),
    ("--muted", "--card", 4.5),
    ("--muted", "--surface", 4.5),
    ("--subtle", "--bg", 4.5),
    ("--subtle", "--card", 4.5),
    ("--subtle", "--surface", 4.5),
    ("--accent", "--card", 4.5),
    ("--accent", "--surface", 4.5),
    ("--accent", "--accent-soft", 4.5),
    ("--accent-hover", "--card", 4.5),
    ("--on-accent", "--accent", 4.5),
    ("--on-accent", "--accent-hover", 4.5),
    ("--high", "--card", 4.5),
    ("--high", "--high-bg", 4.5),
    ("--med", "--card", 4.5),
    ("--med", "--med-bg", 4.5),
    ("--low", "--card", 4.5),
    ("--low", "--low-bg", 4.5),
    ("--on-low", "--low", 4.5),
    ("--unk", "--card", 4.5),
    ("--unk", "--unk-bg", 4.5),
    ("--html-fg", "--html-bg", 4.5),
    ("--json-fg", "--json-bg", 4.5),
    ("--focus", "--card", 3.0),
    ("--focus", "--bg", 3.0),
]


def _resolve_opaque_rgb(token: str, theme_tokens: dict[str, RGBA], canvas: RGB) -> RGB:
    raw = theme_tokens[token]
    if raw[3] < 1.0:
        return alpha_composite(raw, canvas)
    return (raw[0], raw[1], raw[2])


def _assert_theme_contrast(
    label: str,
    theme_tokens: dict[str, RGBA],
    roles: dict[str, TokenRole],
    pairs: list[tuple[str, str, float]],
) -> None:
    assert_all_tokens_classified(theme_tokens, roles, label=label)
    canvas = (theme_tokens["--card"][0], theme_tokens["--card"][1], theme_tokens["--card"][2])

    # Every text and non-text token MUST be tested in at least one explicit contrast pair.
    checked_fgs = {fg for fg, _, _ in pairs}
    required_fgs = {tok for tok, role in roles.items() if role in ("text", "non-text")}
    assert required_fgs <= checked_fgs, (
        f"[{label}] Unchecked text/non-text token(s): {sorted(required_fgs - checked_fgs)}"
    )

    failures: list[str] = []
    for fg_tok, bg_tok, minimum in pairs:
        bg_rgb = _resolve_opaque_rgb(bg_tok, theme_tokens, canvas)
        fg_raw = theme_tokens[fg_tok]
        fg_rgb = alpha_composite(fg_raw, bg_rgb) if fg_raw[3] < 1.0 else fg_raw[:3]
        actual = contrast_ratio(fg_rgb, bg_rgb)
        if actual < minimum:
            failures.append(f"{fg_tok} on {bg_tok} = {actual:.2f}:1 (need >= {minimum:.1f}:1)")
    assert not failures, f"[{label}] WCAG contrast failures:\n  " + "\n  ".join(failures)


# ── Contract Tests ──────────────────────────────────────────


def test_reporter_css_tokens_classified_and_wcag_compliant() -> None:
    themes = extract_theme_color_tokens(REPORTER_PATH)
    expected_selectors = {
        ":root",
        ':root:not([data-theme="light"])',
        ':root[data-theme="dark"]',
    }
    assert set(themes) == expected_selectors
    # Dark theme blocks (prefers-color-scheme and explicit data-theme="dark") must stay identical.
    assert themes[':root:not([data-theme="light"])'] == themes[':root[data-theme="dark"]']

    for selector, tokens in themes.items():
        _assert_theme_contrast(
            f"reporter.py {selector}",
            tokens,
            REPORTER_TOKEN_ROLES,
            REPORTER_CONTRAST_PAIRS,
        )


def test_serve_css_tokens_classified_and_wcag_compliant() -> None:
    themes = extract_theme_color_tokens(SERVE_PATH)
    expected_selectors = {
        ":root",
        ':root:not([data-theme="light"])',
        ':root[data-theme="dark"]',
    }
    assert set(themes) == expected_selectors
    assert themes[':root:not([data-theme="light"])'] == themes[':root[data-theme="dark"]']

    for selector, tokens in themes.items():
        _assert_theme_contrast(
            f"serve.py {selector}",
            tokens,
            SERVE_TOKEN_ROLES,
            SERVE_CONTRAST_PAIRS,
        )


def test_static_white_text_severity_badges_meet_wcag_aa() -> None:
    """Hardcoded white-text severity/risk badge fills in reporter.py & serve.py must be >= 4.5:1."""
    white: RGB = (255.0, 255.0, 255.0)
    rep_src = REPORTER_PATH.read_text(encoding="utf-8")
    srv_src = SERVE_PATH.read_text(encoding="utf-8")

    badge_patterns = [
        (
            "reporter.py .tag-*",
            rep_src,
            r"\.tag-(?:critical|high|medium|low|info)\s*\{\{\s*background:\s*(#[0-9a-fA-F]{3,6})",
        ),
        (
            "serve.py .cmp-sev-*",
            srv_src,
            r"\.cmp-sev-(?:critical|high|medium|low|info)\{background:(#[0-9a-fA-F]{3,6})",
        ),
    ]
    for label, src, pattern in badge_patterns:
        hex_colors = re.findall(pattern, src)
        assert len(hex_colors) == 5, f"{label}: expected 5 severity badges, got {hex_colors}"
        for hx in hex_colors:
            rgba = parse_css_color(hx)
            assert rgba is not None
            ratio = contrast_ratio(white, rgba[:3])
            assert ratio >= 4.5, f"{label} #fff on {hx} = {ratio:.2f}:1 (< 4.5:1)"

    # Also verify risk_color map in reporter.py
    risk_match = re.search(r"risk_color\s*=\s*\{([^}]+)\}", rep_src)
    assert risk_match is not None
    risk_hexes = re.findall(r"#[0-9a-fA-F]{6}", risk_match.group(1))
    assert len(risk_hexes) == 3
    for hx in risk_hexes:
        rgba = parse_css_color(hx)
        assert rgba is not None
        assert contrast_ratio(white, rgba[:3]) >= 4.5


def test_alpha_compositing_and_unclassified_token_rejection() -> None:
    """Self-test contrast math, rgba() compositing, and unclassified-token failure guard."""
    # Exact black vs white = 21.0:1
    assert contrast_ratio((0.0, 0.0, 0.0), (255.0, 255.0, 255.0)) == pytest.approx(21.0, abs=0.01)

    # 50% translucent white over dark slate (#1e293b = 30, 41, 59)
    comp = alpha_composite((255.0, 255.0, 255.0, 0.5), (30.0, 41.0, 59.0))
    assert comp == pytest.approx((142.5, 148.0, 157.0))

    # Any newly introduced unclassified token MUST fail the contract
    with pytest.raises(AssertionError, match="Unclassified color token"):
        assert_all_tokens_classified(
            {"--bg": (255.0, 255.0, 255.0, 1.0), "--surprise-accent": (10.0, 20.0, 30.0, 1.0)},
            {"--bg": "background"},
            label="synthetic",
        )
