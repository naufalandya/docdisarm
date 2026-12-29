from __future__ import annotations

import html as html_lib
import re
from html.parser import HTMLParser
from pathlib import Path

from docdisarm.domain.models import DisarmPolicy, Finding, Severity, VectorCategory
from docdisarm.domain.unicode_vectors import (
    contrast_ratio_rgb,
    preview_text,
    scan_unicode_stego,
    strip_unicode_stego,
)

_MD_REF_COMMENT_RE = re.compile(
    r"^[ \t]*\[(?://|comment)\]:\s*#\s*(?:\(([^)]*)\)|\"([^\"]*)\"|'([^']*)')[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)
_COLOR_HEX_RE = re.compile(r"(?:^|;)\s*color\s*:\s*#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})\b", re.IGNORECASE)
_COLOR_WHITE_RE = re.compile(r"(?:^|;)\s*color\s*:\s*(white|transparent)\b", re.IGNORECASE)
_FONT_SIZE_RE = re.compile(r"(?:^|;)\s*font-size\s*:\s*(\d+(?:\.\d+)?)\s*(?:px|pt|em|rem|%)?\b", re.IGNORECASE)
_CSS_HIDE_RE = re.compile(
    r"(?:^|;)\s*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$)|"
    r"text-indent\s*:\s*-\d{3,}px|left\s*:\s*-\d{3,}px|clip\s*:\s*rect\(\s*0)",
    re.IGNORECASE,
)
_VOID_TAGS = frozenset({
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr",
})
_ACTIVE_DROP_TAGS = frozenset({"script", "style", "noscript", "template"})


def _parse_hex_rgb(hex_str: str) -> tuple[int, int, int]:
    if len(hex_str) == 3:
        hex_str = "".join(c * 2 for c in hex_str)
    return int(hex_str[0:2], 16), int(hex_str[2:4], 16), int(hex_str[4:6], 16)


def _classify_html_tag(
    tag: str,
    attrs: list[tuple[str, str | None]],
    policy: DisarmPolicy,
) -> tuple[str, str, VectorCategory, Severity] | None:
    t = tag.lower()
    if t in _ACTIVE_DROP_TAGS:
        cat = VectorCategory.ACTIVE_SCRIPT if t == "script" else VectorCategory.HIDDEN_STRUCTURE
        sev = Severity.CRITICAL if t == "script" else Severity.MEDIUM
        return ("CDR-HTML-001", f"Embedded <{t}> block stripped before AI ingestion", cat, sev)

    attr_map = {k.lower(): (v or "") for k, v in attrs}
    if "hidden" in attr_map:
        return ("CDR-HTML-003", "HTML hidden attribute", VectorCategory.HIDDEN_STRUCTURE, Severity.HIGH)

    style = attr_map.get("style", "")
    if style:
        if _CSS_HIDE_RE.search(style):
            return (
                "CDR-HTML-003",
                "CSS hidden element (display:none/visibility/opacity/off-screen)",
                VectorCategory.INVISIBLE_TEXT,
                Severity.HIGH,
            )
        sz_m = _FONT_SIZE_RE.search(style)
        if sz_m and float(sz_m.group(1)) < policy.min_font_size_pt:
            return (
                "CDR-HTML-003",
                f"Micro/zero CSS font-size ({sz_m.group(1)})",
                VectorCategory.MICRO_FONT_TEXT,
                Severity.HIGH,
            )
        if _COLOR_WHITE_RE.search(style):
            return (
                "CDR-HTML-003",
                "White/transparent CSS text color",
                VectorCategory.LOW_CONTRAST_TEXT,
                Severity.HIGH,
            )
        hex_m = _COLOR_HEX_RE.search(style)
        if hex_m:
            rgb = _parse_hex_rgb(hex_m.group(1))
            ratio = contrast_ratio_rgb(rgb, (255, 255, 255))
            if ratio < policy.min_contrast_ratio:
                return (
                    "CDR-HTML-003",
                    f"Low-contrast CSS text (#{hex_m.group(1)}, ratio {ratio:.2f})",
                    VectorCategory.LOW_CONTRAST_TEXT,
                    Severity.HIGH,
                )

    if attr_map.get("aria-hidden", "").strip().lower() == "true":
        return ("CDR-HTML-003", "aria-hidden element carrying hidden text", VectorCategory.INVISIBLE_TEXT, Severity.MEDIUM)

    return None


class _HtmlDisarmParser(HTMLParser):
    """Nesting-safe HTML scanner and reconstructor (zero regex tag-matching bugs)."""

    def __init__(self, fmt: str, policy: DisarmPolicy, disarm_mode: bool) -> None:
        super().__init__(convert_charrefs=False)
        self._fmt = fmt
        self._policy = policy
        self._disarm_mode = disarm_mode
        self.findings: list[Finding] = []
        self.out: list[str] = []
        self.comment_count = 0
        self.hidden_elem_count = 0
        self.script_count = 0

        # Active drop frame when inside a hidden/script element
        self._drop_tag: str | None = None
        self._drop_depth = 0
        self._drop_meta: tuple[str, str, VectorCategory, Severity] | None = None
        self._drop_text: list[str] = []

    def _emit_drop_finding(self) -> None:
        if self._drop_meta is None:
            return
        rid, desc, cat, sev = self._drop_meta
        tag = self._drop_tag or "element"
        payload = " ".join("".join(self._drop_text).split())
        # Ignore empty aria-hidden icon tags (<i aria-hidden="true"></i>)
        if "aria-hidden" in desc and len(payload) < 24:
            return
        if rid == "CDR-HTML-001":
            self.script_count += 1
            loc = f"<{tag}>[{self.script_count}]"
        else:
            self.hidden_elem_count += 1
            loc = f"<{tag}>[{self.hidden_elem_count}]"
        self.findings.append(
            Finding(
                rule_id=rid,
                category=cat,
                severity=sev,
                format_name=self._fmt,
                location=loc,
                summary=desc,
                payload_preview=preview_text(payload, self._policy.max_preview_chars),
                disarmed=self._disarm_mode,
            )
        )

    def handle_decl(self, decl: str) -> None:
        if self._drop_depth == 0:
            self.out.append(f"<!{decl}>")

    def handle_comment(self, data: str) -> None:
        if self._drop_depth > 0:
            return
        if self._policy.strip_comments:
            body = data.strip()
            if body:
                self.comment_count += 1
                self.findings.append(
                    Finding(
                        rule_id="CDR-HTML-002",
                        category=VectorCategory.COMMENT_OR_ANNOTATION,
                        severity=Severity.HIGH,
                        format_name=self._fmt,
                        location=f"html-comment[{self.comment_count}]",
                        summary="HTML comment hidden from rendered page",
                        payload_preview=preview_text(body, self._policy.max_preview_chars),
                        disarmed=self._disarm_mode,
                    )
                )
            if not self._disarm_mode:
                self.out.append(f"<!--{data}-->")
        else:
            self.out.append(f"<!--{data}-->")

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if self._drop_depth > 0:
            if t == self._drop_tag and t not in _VOID_TAGS:
                self._drop_depth += 1
            return

        verdict = _classify_html_tag(t, attrs, self._policy)
        if verdict is not None:
            if t in _VOID_TAGS:
                return
            self._drop_tag = t
            self._drop_depth = 1
            self._drop_meta = verdict
            self._drop_text = []
            return

        raw = self.get_starttag_text()
        if raw is not None:
            self.out.append(raw)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self._drop_depth > 0:
            return
        if _classify_html_tag(tag, attrs, self._policy) is not None:
            return
        raw = self.get_starttag_text()
        if raw is not None:
            self.out.append(raw)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if self._drop_depth > 0:
            if t == self._drop_tag:
                self._drop_depth -= 1
                if self._drop_depth == 0:
                    self._emit_drop_finding()
                    self._drop_tag = None
                    self._drop_meta = None
                    self._drop_text = []
            return
        self.out.append(f"</{tag}>")

    def handle_data(self, data: str) -> None:
        if self._drop_depth > 0:
            self._drop_text.append(data)
            return
        self.out.append(data)

    def handle_entityref(self, name: str) -> None:
        token = f"&{name};"
        if self._drop_depth > 0:
            self._drop_text.append(html_lib.unescape(token))
        else:
            self.out.append(token)

    def handle_charref(self, name: str) -> None:
        token = f"&#{name};"
        if self._drop_depth > 0:
            self._drop_text.append(html_lib.unescape(token))
        else:
            self.out.append(token)


class TextMarkupHandler:
    """Handler for plain text, Markdown, and HTML files."""

    def __init__(self, fmt: str, exts: tuple[str, ...]) -> None:
        self._fmt = fmt
        self._exts = exts

    @property
    def format_name(self) -> str:
        return self._fmt

    @property
    def extensions(self) -> tuple[str, ...]:
        return self._exts

    def sniff(self, data: bytes, filename: str = "") -> bool:
        ext = Path(filename).suffix.lower() if filename else ""
        if ext in self._exts:
            return True
        if self._fmt == "html" and not ext:
            head = data[:512].lstrip().lower()
            return head.startswith((b"<!doctype html", b"<html", b"<head", b"<body"))
        return False

    def _process(
        self,
        data: bytes,
        policy: DisarmPolicy,
        *,
        disarm_mode: bool,
    ) -> tuple[bytes, list[Finding], list[str]]:
        text = data.decode("utf-8", errors="replace")
        findings: list[Finding] = []
        actions: list[str] = []

        # 1. Unicode steganography (Tag-Block, BiDi, zero-width, variation selectors)
        if policy.strip_unicode_stego:
            uni_findings = scan_unicode_stego(
                text,
                format_name=self._fmt,
                location="document",
                max_preview_chars=policy.max_preview_chars,
                disarmed=disarm_mode,
            )
            findings.extend(uni_findings)
            if disarm_mode and uni_findings:
                text, removed = strip_unicode_stego(text)
                actions.append(f"Stripped {removed} invisible Unicode steganography codepoints")

        # 2. Markdown hidden reference-link comments: [//]: # (hidden prompt)
        if self._fmt == "markdown" and policy.strip_comments:
            md_matches = list(_MD_REF_COMMENT_RE.finditer(text))
            for idx, m in enumerate(md_matches, 1):
                payload = next((g for g in m.groups() if g is not None), "")
                findings.append(
                    Finding(
                        rule_id="CDR-MD-001",
                        category=VectorCategory.COMMENT_OR_ANNOTATION,
                        severity=Severity.HIGH,
                        format_name=self._fmt,
                        location=f"markdown-comment[{idx}]",
                        summary="Hidden Markdown reference comment",
                        payload_preview=preview_text(payload, policy.max_preview_chars),
                        disarmed=disarm_mode,
                    )
                )
            if disarm_mode and md_matches:
                text = _MD_REF_COMMENT_RE.sub("", text)
                actions.append(f"Removed {len(md_matches)} hidden Markdown reference comment(s)")

        # 3. Nesting-safe HTML parser (handles HTML and inline raw HTML inside Markdown)
        if self._fmt in {"html", "markdown"} and ("<" in text and ">" in text):
            parser = _HtmlDisarmParser(self._fmt, policy, disarm_mode)
            parser.feed(text)
            parser.close()
            findings.extend(parser.findings)
            if disarm_mode and parser.findings:
                text = "".join(parser.out)
                if parser.script_count:
                    actions.append(f"Removed {parser.script_count} <script>/<style>/<template> block(s)")
                if parser.comment_count:
                    actions.append(f"Removed {parser.comment_count} HTML comment(s)")
                if parser.hidden_elem_count:
                    actions.append(f"Removed {parser.hidden_elem_count} CSS/attribute-hidden HTML element(s)")

        return text.encode("utf-8"), findings, actions

    def scan(self, data: bytes, policy: DisarmPolicy) -> list[Finding]:
        _, findings, _ = self._process(data, policy, disarm_mode=False)
        return findings

    def disarm(self, data: bytes, policy: DisarmPolicy) -> tuple[bytes, list[Finding], list[str]]:
        return self._process(data, policy, disarm_mode=True)
