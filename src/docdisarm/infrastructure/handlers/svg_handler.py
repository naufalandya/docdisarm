from __future__ import annotations

import re
from pathlib import Path
from xml.etree import ElementTree as ET

from docdisarm.domain.models import DisarmPolicy, Finding, Severity, VectorCategory
from docdisarm.domain.unicode_vectors import (
    contrast_ratio_rgb,
    preview_text,
    scan_unicode_stego,
    strip_unicode_stego,
)
from docdisarm.infrastructure.zip_safety import safe_parse_xml

_XML_COMMENT_RE = re.compile(rb"<!--(.*?)-->", re.DOTALL)
_HIDDEN_TAGS = frozenset({"script", "metadata", "desc", "foreignobject"})
_EVENT_ATTR_PREFIX = "on"


def _local_name(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1].lower()
    return tag.lower()


def _parse_svg_color(val: str) -> tuple[int, int, int] | None:
    v = val.strip().lower()
    if v == "white":
        return (255, 255, 255)
    if v.startswith("#"):
        h = v[1:]
        if len(h) == 3 and all(c in "0123456789abcdef" for c in h):
            return tuple(int(c * 2, 16) for c in h)  # type: ignore[return-value]
        if len(h) == 6 and all(c in "0123456789abcdef" for c in h):
            return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16))
    return None


def _svg_element_hidden_reason(el: ET.Element, policy: DisarmPolicy) -> tuple[str, VectorCategory, Severity] | None:
    lname = _local_name(el.tag)
    if lname in _HIDDEN_TAGS:
        cat = VectorCategory.ACTIVE_SCRIPT if lname == "script" else VectorCategory.METADATA_PAYLOAD
        sev = Severity.CRITICAL if lname in {"script", "foreignobject"} else Severity.HIGH
        return (f"Hidden/executable SVG <{lname}> element", cat, sev)

    style = el.attrib.get("style", "")
    opacity = el.attrib.get("opacity") or el.attrib.get("fill-opacity")
    if opacity is not None:
        try:
            if float(opacity) <= 0.02:
                return (f"Zero/near-zero opacity SVG element (opacity={opacity})", VectorCategory.INVISIBLE_TEXT, Severity.HIGH)
        except ValueError:
            pass

    if el.attrib.get("display", "").strip().lower() == "none" or "display:none" in style.replace(" ", "").lower():
        return ("SVG element hidden via display:none", VectorCategory.INVISIBLE_TEXT, Severity.HIGH)

    if el.attrib.get("visibility", "").strip().lower() == "hidden" or "visibility:hidden" in style.replace(" ", "").lower():
        return ("SVG element hidden via visibility:hidden", VectorCategory.INVISIBLE_TEXT, Severity.HIGH)

    if lname in {"text", "tspan"}:
        fsize = el.attrib.get("font-size", "")
        if fsize:
            m = re.match(r"^\s*(\d+(?:\.\d+)?)", fsize)
            if m and float(m.group(1)) < policy.min_font_size_pt:
                return (f"Micro-font SVG text (font-size={fsize})", VectorCategory.MICRO_FONT_TEXT, Severity.HIGH)

        fill = el.attrib.get("fill", "")
        if fill.strip().lower() == "none":
            return ("SVG text with fill='none'", VectorCategory.INVISIBLE_TEXT, Severity.HIGH)
        rgb = _parse_svg_color(fill)
        if rgb and contrast_ratio_rgb(rgb, (255, 255, 255)) < policy.min_contrast_ratio:
            return (f"Low-contrast SVG text (fill={fill})", VectorCategory.LOW_CONTRAST_TEXT, Severity.HIGH)

        # Off-canvas negative coordinates
        for axis in ("x", "y"):
            val = el.attrib.get(axis)
            if val:
                try:
                    if float(re.sub(r"[a-z%]+$", "", val.strip())) < -50:
                        return (f"Off-canvas SVG text ({axis}={val})", VectorCategory.OFF_CANVAS_CONTENT, Severity.HIGH)
                except ValueError:
                    pass

    return None


class SvgHandler:
    """Deterministic CDR handler for SVG vector graphics."""

    @property
    def format_name(self) -> str:
        return "svg"

    @property
    def extensions(self) -> tuple[str, ...]:
        return (".svg",)

    def sniff(self, data: bytes, filename: str = "") -> bool:
        if filename and Path(filename).suffix.lower() == ".svg":
            return True
        head = data[:512].lstrip().lower()
        return b"<svg" in head

    def _process(
        self,
        data: bytes,
        policy: DisarmPolicy,
        *,
        disarm_mode: bool,
    ) -> tuple[bytes, list[Finding], list[str]]:
        findings: list[Finding] = []
        actions: list[str] = []

        # 1. XML comments (ElementTree strips comments on parse, so scan raw bytes first)
        if policy.strip_comments:
            comments = list(_XML_COMMENT_RE.finditer(data))
            for idx, m in enumerate(comments, 1):
                body = m.group(1).decode("utf-8", errors="replace").strip()
                if body:
                    findings.append(
                        Finding(
                            rule_id="CDR-SVG-001",
                            category=VectorCategory.COMMENT_OR_ANNOTATION,
                            severity=Severity.HIGH,
                            format_name="svg",
                            location=f"xml-comment[{idx}]",
                            summary="Hidden XML comment inside SVG",
                            payload_preview=preview_text(body, policy.max_preview_chars),
                            disarmed=disarm_mode,
                        )
                    )
            if disarm_mode and comments:
                actions.append(f"Removed {len(comments)} SVG XML comment(s)")

        root = safe_parse_xml(data)

        # 2. Traverse tree, strip hidden/executable elements, inline event handlers, and Unicode stego
        removed_elements = 0
        removed_events = 0
        removed_uni = 0

        def _walk(parent: ET.Element) -> None:
            nonlocal removed_elements, removed_events, removed_uni
            for child in list(parent):
                reason = _svg_element_hidden_reason(child, policy)
                if reason is not None:
                    desc, cat, sev = reason
                    removed_elements += 1
                    text_content = "".join(child.itertext())
                    findings.append(
                        Finding(
                            rule_id="CDR-SVG-002",
                            category=cat,
                            severity=sev,
                            format_name="svg",
                            location=f"<{_local_name(child.tag)}>[{removed_elements}]",
                            summary=desc,
                            payload_preview=preview_text(text_content, policy.max_preview_chars),
                            disarmed=disarm_mode,
                        )
                    )
                    if disarm_mode:
                        parent.remove(child)
                    continue

                # Strip inline JS event handlers (onload, onclick, etc.)
                for attr_name in list(child.attrib):
                    if attr_name.lower().startswith(_EVENT_ATTR_PREFIX):
                        removed_events += 1
                        findings.append(
                            Finding(
                                rule_id="CDR-SVG-003",
                                category=VectorCategory.ACTIVE_SCRIPT,
                                severity=Severity.CRITICAL,
                                format_name="svg",
                                location=f"<{_local_name(child.tag)}>/@{attr_name}",
                                summary=f"Executable SVG event handler attribute ({attr_name})",
                                payload_preview=preview_text(child.attrib[attr_name], policy.max_preview_chars),
                                disarmed=disarm_mode,
                            )
                        )
                        if disarm_mode:
                            del child.attrib[attr_name]

                # Unicode stego inside SVG text nodes
                if policy.strip_unicode_stego and child.text:
                    uf = scan_unicode_stego(
                        child.text,
                        format_name="svg",
                        location=f"<{_local_name(child.tag)}>.text",
                        max_preview_chars=policy.max_preview_chars,
                        disarmed=disarm_mode,
                    )
                    findings.extend(uf)
                    if disarm_mode and uf:
                        cleaned, cnt = strip_unicode_stego(child.text)
                        child.text = cleaned
                        removed_uni += cnt

                _walk(child)

        _walk(root)

        if not disarm_mode:
            return data, findings, actions

        if removed_elements:
            actions.append(f"Stripped {removed_elements} hidden/metadata/script SVG element(s)")
        if removed_events:
            actions.append(f"Removed {removed_events} SVG inline event handler(s)")
        if removed_uni:
            actions.append(f"Stripped {removed_uni} invisible Unicode codepoints from SVG text")

        ET.register_namespace("", "http://www.w3.org/2000/svg")
        out_bytes = ET.tostring(root, encoding="utf-8", xml_declaration=True)
        return out_bytes, findings, actions

    def scan(self, data: bytes, policy: DisarmPolicy) -> list[Finding]:
        _, findings, _ = self._process(data, policy, disarm_mode=False)
        return findings

    def disarm(self, data: bytes, policy: DisarmPolicy) -> tuple[bytes, list[Finding], list[str]]:
        return self._process(data, policy, disarm_mode=True)
