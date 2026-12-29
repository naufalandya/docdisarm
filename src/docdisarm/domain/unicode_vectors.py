from __future__ import annotations

from docdisarm.domain.models import Finding, Severity, VectorCategory

# Unicode Tag Block (U+E0000..U+E007F): invisible ASCII smuggling used against LLMs
_TAG_START = 0xE0000
_TAG_END = 0xE007F

# Bidirectional override / isolate control characters (Trojan Source & prompt obfuscation)
_BIDI_CODEPOINTS = frozenset({
    0x200E,  # LRM
    0x200F,  # RLM
    0x202A,  # LRE
    0x202B,  # RLE
    0x202C,  # PDF
    0x202D,  # LRO
    0x202E,  # RLO
    0x2066,  # LRI
    0x2067,  # RLI
    0x2068,  # FSI
    0x2069,  # PDI
    0x061C,  # ALM
})

# Zero-width & invisible formatters often abused for token splitting or hidden payloads
_ZERO_WIDTH_CODEPOINTS = frozenset({
    0x200B,  # ZWSP
    0x200C,  # ZWNJ
    0x200D,  # ZWJ
    0x2060,  # WJ
    0x2061,  # Function Application
    0x2062,  # Invisible Times
    0x2063,  # Invisible Separator
    0x2064,  # Invisible Plus
    0xFEFF,  # BOM / ZWNBSP (flagged when appearing mid-text)
    0x00AD,  # Soft hyphen
})


def _is_variation_selector(cp: int) -> bool:
    return (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF)


def decode_tag_block(text: str) -> str:
    """Decode invisible Unicode Tag-Block characters (U+E0020..U+E007E) back to ASCII."""
    out: list[str] = []
    for ch in text:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            out.append(chr(cp - _TAG_START))
        elif cp == 0xE000A:
            out.append("\n")
    return "".join(out)


def preview_text(text: str, max_chars: int = 140) -> str:
    cleaned = " ".join(text.split())
    if len(cleaned) <= max_chars:
        return cleaned
    return cleaned[: max(0, max_chars - 3)] + "..."


def scan_unicode_stego(
    text: str,
    *,
    format_name: str,
    location: str,
    max_preview_chars: int = 140,
    disarmed: bool = False,
) -> list[Finding]:
    """Detect Unicode Tag-Block smuggling, BiDi overrides, zero-width clusters, and variation-selector runs."""
    findings: list[Finding] = []

    tag_chars = [ch for ch in text if _TAG_START <= ord(ch) <= _TAG_END]
    if tag_chars:
        decoded = decode_tag_block("".join(tag_chars))
        findings.append(
            Finding(
                rule_id="CDR-UNI-001",
                category=VectorCategory.UNICODE_STEGO,
                severity=Severity.CRITICAL,
                format_name=format_name,
                location=location,
                summary=f"Invisible Unicode Tag-Block smuggling ({len(tag_chars)} chars)",
                payload_preview=preview_text(decoded, max_preview_chars),
                disarmed=disarmed,
                details={"count": len(tag_chars), "decoded_length": len(decoded)},
            )
        )

    bidi_count = sum(1 for ch in text if ord(ch) in _BIDI_CODEPOINTS)
    if bidi_count:
        findings.append(
            Finding(
                rule_id="CDR-UNI-002",
                category=VectorCategory.UNICODE_STEGO,
                severity=Severity.HIGH,
                format_name=format_name,
                location=location,
                summary=f"Unicode bidirectional override/isolate control characters ({bidi_count} chars)",
                payload_preview=f"{bidi_count} BiDi control codepoints",
                disarmed=disarmed,
                details={"count": bidi_count},
            )
        )

    # Ignore a single leading UTF-8 BOM at index 0; flag mid-stream BOM or >=3 zero-width chars
    zw_count = sum(
        1
        for idx, ch in enumerate(text)
        if ord(ch) in _ZERO_WIDTH_CODEPOINTS and not (idx == 0 and ord(ch) == 0xFEFF)
    )
    if zw_count >= 3:
        findings.append(
            Finding(
                rule_id="CDR-UNI-003",
                category=VectorCategory.UNICODE_STEGO,
                severity=Severity.MEDIUM,
                format_name=format_name,
                location=location,
                summary=f"Zero-width / invisible character cluster ({zw_count} chars)",
                payload_preview=f"{zw_count} invisible codepoints",
                disarmed=disarmed,
                details={"count": zw_count},
            )
        )

    # Variation-selector smuggling (e.g. encoding arbitrary bytes after an emoji)
    vs_run = 0
    max_vs_run = 0
    vs_total = 0
    for ch in text:
        if _is_variation_selector(ord(ch)):
            vs_run += 1
            vs_total += 1
            if vs_run > max_vs_run:
                max_vs_run = vs_run
        else:
            vs_run = 0
    if max_vs_run >= 2 or vs_total >= 8:
        findings.append(
            Finding(
                rule_id="CDR-UNI-004",
                category=VectorCategory.UNICODE_STEGO,
                severity=Severity.HIGH,
                format_name=format_name,
                location=location,
                summary=f"Unicode Variation Selector steganography run (max run {max_vs_run}, total {vs_total})",
                payload_preview=f"{vs_total} variation selectors",
                disarmed=disarmed,
                details={"max_run": max_vs_run, "total": vs_total},
            )
        )

    return findings


def strip_unicode_stego(text: str) -> tuple[str, int]:
    """Strip invisible steganographic codepoints while preserving legitimate visible text and leading BOM."""
    out: list[str] = []
    removed = 0
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if _TAG_START <= cp <= _TAG_END:
            removed += 1
            continue
        if cp in _BIDI_CODEPOINTS:
            removed += 1
            continue
        if cp in _ZERO_WIDTH_CODEPOINTS and not (idx == 0 and cp == 0xFEFF):
            removed += 1
            continue
        if _is_variation_selector(cp):
            removed += 1
            continue
        out.append(ch)
    return "".join(out), removed


def relative_luminance_rgb(r: int, g: int, b: int) -> float:
    """Compute WCAG 2.1 relative luminance for 8-bit sRGB channels."""
    def _lin(c: int) -> float:
        s = max(0.0, min(1.0, c / 255.0))
        return s / 12.92 if s <= 0.03928 else ((s + 0.055) / 1.055) ** 2.4

    return 0.2126 * _lin(r) + 0.7152 * _lin(g) + 0.0722 * _lin(b)


def contrast_ratio_rgb(fg: tuple[int, int, int], bg: tuple[int, int, int] = (255, 255, 255)) -> float:
    """Return WCAG contrast ratio in [1.0, 21.0]. Values near 1.0 are invisible to humans."""
    l1 = relative_luminance_rgb(*fg)
    l2 = relative_luminance_rgb(*bg)
    hi, lo = (l1, l2) if l1 >= l2 else (l2, l1)
    return (hi + 0.05) / (lo + 0.05)
