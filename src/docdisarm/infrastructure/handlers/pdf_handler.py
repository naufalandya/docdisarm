from __future__ import annotations

import re

from docdisarm.domain.models import DisarmPolicy, Finding, Severity, VectorCategory
from docdisarm.domain.unicode_vectors import (
    contrast_ratio_rgb,
    preview_text,
    scan_unicode_stego,
)

# PDF invisible rendering mode operator (`3 Tr`) inside content streams
_PDF_TR3_RE = re.compile(rb"(?:^|[\s\r\n])3\s+Tr(?:[\s\r\n]|$)")


def _int_color_to_rgb(color_int: int) -> tuple[int, int, int]:
    r = (color_int >> 16) & 0xFF
    g = (color_int >> 8) & 0xFF
    b = color_int & 0xFF
    return (r, g, b)


def _rect_outside_page(bbox: tuple[float, float, float, float], page_rect: tuple[float, float, float, float]) -> bool:
    x0, y0, x1, y1 = bbox
    px0, py0, px1, py1 = page_rect
    return x1 < px0 - 1.0 or x0 > px1 + 1.0 or y1 < py0 - 1.0 or y0 > py1 + 1.0


class PdfHandler:
    """Deterministic PDF Content Disarm & Reconstruction handler powered by PyMuPDF (fitz)."""

    @property
    def format_name(self) -> str:
        return "pdf"

    @property
    def extensions(self) -> tuple[str, ...]:
        return (".pdf",)

    def sniff(self, data: bytes, filename: str = "") -> bool:
        return data[:1024].lstrip().startswith(b"%PDF-")

    def _process(
        self,
        data: bytes,
        policy: DisarmPolicy,
        *,
        disarm_mode: bool,
    ) -> tuple[bytes, list[Finding], list[str]]:
        try:
            import fitz
        except ImportError as exc:
            raise RuntimeError(
                "PDF support requires PyMuPDF. Install with: pip install 'docdisarm[pdf]'"
            ) from exc

        doc = fitz.open(stream=data, filetype="pdf")
        findings: list[Finding] = []
        actions: list[str] = []
        redacted_spans = 0
        stripped_annots = 0

        try:
            # 1. PDF Info / XMP metadata payloads
            if policy.strip_metadata:
                meta = doc.metadata or {}
                interesting = {
                    k: str(v).strip()
                    for k, v in meta.items()
                    if k in {"subject", "keywords", "author", "creator"} and str(v or "").strip()
                }
                xmp = (doc.get_xml_metadata() or "").strip()
                if interesting or xmp:
                    preview = "; ".join(f"{k}={v}" for k, v in interesting.items())
                    if xmp and not preview:
                        preview = xmp
                    findings.append(
                        Finding(
                            rule_id="CDR-PDF-005",
                            category=VectorCategory.METADATA_PAYLOAD,
                            severity=Severity.MEDIUM,
                            format_name="pdf",
                            location="pdf:metadata",
                            summary="PDF Info/XMP metadata stream present",
                            payload_preview=preview_text(preview, policy.max_preview_chars),
                            disarmed=disarm_mode,
                        )
                    )
                    if disarm_mode:
                        doc.set_metadata({})
                        doc.del_xml_metadata()
                        actions.append("Stripped PDF Info dictionary and XMP XML metadata")

            # 2. Embedded files / attachments inside PDF container
            emb_names = list(doc.embfile_names())
            if emb_names:
                findings.append(
                    Finding(
                        rule_id="CDR-PDF-006",
                        category=VectorCategory.EMBEDDED_OBJECT,
                        severity=Severity.HIGH,
                        format_name="pdf",
                        location="pdf:embedded-files",
                        summary=f"Embedded file attachment(s) inside PDF ({len(emb_names)})",
                        payload_preview=preview_text(", ".join(emb_names), policy.max_preview_chars),
                        disarmed=disarm_mode,
                    )
                )
                if disarm_mode:
                    for name in emb_names:
                        doc.embfile_del(name)
                    actions.append(f"Removed {len(emb_names)} embedded PDF attachment(s)")

            # 3. Per-page inspection: Tr 3 invisible text, white-on-white, micro-font, off-page, Unicode stego, annotations
            for page_idx, page in enumerate(doc, 1):
                page_rect = (page.rect.x0, page.rect.y0, page.rect.x1, page.rect.y1)
                page_redactions: list[tuple[float, float, float, float]] = []

                # Check raw content stream for `3 Tr` (invisible text render mode)
                stream_bytes = page.read_contents() or b""
                has_tr3 = bool(_PDF_TR3_RE.search(stream_bytes))

                # Extract ALL text spans including off-page spans outside MediaBox via clip=INFINITE_RECT()
                raw_flags = fitz.TEXT_PRESERVE_LIGATURES | fitz.TEXT_PRESERVE_WHITESPACE
                text_dict = page.get_text("dict", flags=raw_flags, clip=fitz.INFINITE_RECT())
                # Also get visible-only text via CLIP + visible extraction if Tr 3 is present
                visible_text_set: set[str] | None = None
                if has_tr3:
                    # Inspect traces via rawdict / content stream: PyMuPDF marks Tr 3 spans with alpha=0 or render mode
                    visible_text_set = set()

                for block in text_dict.get("blocks", []):
                    if block.get("type") != 0:
                        continue
                    for line in block.get("lines", []):
                        for span in line.get("spans", []):
                            stext = span.get("text", "")
                            if not stext.strip():
                                continue
                            bbox = tuple(span.get("bbox", (0, 0, 0, 0)))
                            size = float(span.get("size", 12.0))
                            color_int = int(span.get("color", 0))
                            alpha = int(span.get("alpha", 255))
                            rgb = _int_color_to_rgb(color_int)
                            ratio = contrast_ratio_rgb(rgb, (255, 255, 255))

                            flagged: tuple[str, str, VectorCategory, Severity] | None = None
                            if alpha <= 5:
                                flagged = (
                                    "CDR-PDF-001",
                                    f"Transparent PDF text (alpha={alpha})",
                                    VectorCategory.INVISIBLE_TEXT,
                                    Severity.CRITICAL,
                                )
                            elif _rect_outside_page(bbox, page_rect):
                                flagged = (
                                    "CDR-PDF-004",
                                    "Off-page clipped PDF text outside MediaBox",
                                    VectorCategory.OFF_CANVAS_CONTENT,
                                    Severity.HIGH,
                                )
                            elif size < policy.min_font_size_pt:
                                flagged = (
                                    "CDR-PDF-003",
                                    f"Micro-font PDF text ({size:.2f} pt)",
                                    VectorCategory.MICRO_FONT_TEXT,
                                    Severity.HIGH,
                                )
                            elif ratio < policy.min_contrast_ratio:
                                flagged = (
                                    "CDR-PDF-002",
                                    f"Low-contrast PDF text (rgb={rgb}, contrast={ratio:.2f})",
                                    VectorCategory.LOW_CONTRAST_TEXT,
                                    Severity.HIGH,
                                )

                            if flagged is not None:
                                rid, desc, cat, sev = flagged
                                redacted_spans += 1
                                findings.append(
                                    Finding(
                                        rule_id=rid,
                                        category=cat,
                                        severity=sev,
                                        format_name="pdf",
                                        location=f"page:{page_idx}",
                                        summary=desc,
                                        payload_preview=preview_text(stext, policy.max_preview_chars),
                                        disarmed=disarm_mode,
                                        details={"page": page_idx, "font_size": round(size, 2), "rgb": list(rgb)},
                                    )
                                )
                                if disarm_mode:
                                    page_redactions.append(bbox)
                                continue

                            # Unicode steganography inside otherwise visible PDF spans
                            if policy.strip_unicode_stego:
                                uf = scan_unicode_stego(
                                    stext,
                                    format_name="pdf",
                                    location=f"page:{page_idx}",
                                    max_preview_chars=policy.max_preview_chars,
                                    disarmed=disarm_mode,
                                )
                                if uf:
                                    findings.extend(uf)
                                    if disarm_mode:
                                        page_redactions.append(bbox)

                # Explicit PDF `3 Tr` invisible text render mode in content stream
                if has_tr3:
                    findings.append(
                        Finding(
                            rule_id="CDR-PDF-001",
                            category=VectorCategory.INVISIBLE_TEXT,
                            severity=Severity.CRITICAL,
                            format_name="pdf",
                            location=f"page:{page_idx}:stream",
                            summary="PDF invisible text rendering mode (3 Tr) in content stream",
                            payload_preview="Content stream uses PDF operator '3 Tr' (invisible text)",
                            disarmed=disarm_mode,
                        )
                    )
                    if disarm_mode:
                        # Strip BT ... 3 Tr ... ET blocks cleanly from the page content stream
                        cleaned_stream = _strip_tr3_text_blocks(stream_bytes)
                        page.clean_contents()
                        xrefs = page.get_contents()
                        if xrefs:
                            doc.update_stream(xrefs[0], cleaned_stream)
                        actions.append(f"Stripped PDF '3 Tr' invisible text block(s) on page {page_idx}")

                # PDF annotations / sticky notes / hidden comments
                if policy.strip_comments:
                    annots = list(page.annots() or [])
                    for annot in annots:
                        info = annot.info or {}
                        content = (info.get("content") or info.get("title") or "").strip()
                        if content:
                            stripped_annots += 1
                            findings.append(
                                Finding(
                                    rule_id="CDR-PDF-007",
                                    category=VectorCategory.COMMENT_OR_ANNOTATION,
                                    severity=Severity.HIGH,
                                    format_name="pdf",
                                    location=f"page:{page_idx}:annot[{stripped_annots}]",
                                    summary="PDF annotation / comment hidden from primary text",
                                    payload_preview=preview_text(content, policy.max_preview_chars),
                                    disarmed=disarm_mode,
                                )
                            )
                            if disarm_mode:
                                page.delete_annot(annot)

                # Apply physical text redactions without painting black boxes (fill=False keeps clean white page!)
                if disarm_mode and page_redactions:
                    orig_mediabox = fitz.Rect(page.mediabox)
                    union_rect = fitz.Rect(orig_mediabox)
                    expanded = False
                    for rect in page_redactions:
                        r = fitz.Rect(rect)
                        if r.width < 1.0:
                            r.x1 = r.x0 + 2.0
                        if r.height < 1.0:
                            r.y1 = r.y0 + 2.0
                        if not orig_mediabox.contains(r):
                            union_rect |= r + (-10, -10, 10, 10)
                            expanded = True
                        page.add_redact_annot(r, fill=False)
                    if expanded:
                        page.set_mediabox(union_rect)
                    page.apply_redactions(
                        images=fitz.PDF_REDACT_IMAGE_NONE,
                        graphics=fitz.PDF_REDACT_LINE_ART_NONE,
                    )
                    if expanded:
                        page.set_mediabox(orig_mediabox)

            if not disarm_mode:
                return data, findings, actions

            if redacted_spans:
                actions.append(f"Redacted {redacted_spans} hidden/low-contrast/micro-font/off-page PDF text span(s)")
            if stripped_annots:
                actions.append(f"Removed {stripped_annots} PDF annotation(s)")

            out_bytes = doc.tobytes(garbage=4, deflate=True, clean=True)
            return out_bytes, findings, actions
        finally:
            doc.close()

    def scan(self, data: bytes, policy: DisarmPolicy) -> list[Finding]:
        _, findings, _ = self._process(data, policy, disarm_mode=False)
        return findings

    def disarm(self, data: bytes, policy: DisarmPolicy) -> tuple[bytes, list[Finding], list[str]]:
        return self._process(data, policy, disarm_mode=True)


_BT_ET_RE = re.compile(rb"BT\b.*?ET\b", re.DOTALL)


def _strip_tr3_text_blocks(stream: bytes) -> bytes:
    """Remove PDF text objects (BT...ET) that activate invisible rendering mode `3 Tr`."""
    def _filter(match: re.Match[bytes]) -> bytes:
        block = match.group(0)
        if _PDF_TR3_RE.search(block):
            return b""
        return block

    cleaned = _BT_ET_RE.sub(_filter, stream)
    # Also strip any stray standalone `3 Tr` outside BT..ET
    cleaned = _PDF_TR3_RE.sub(b" 0 Tr ", cleaned)
    return cleaned
