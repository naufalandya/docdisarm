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
_PDF_ACTIVE_ACTION_KEYS = ("OpenAction", "AA", "JavaScript", "JS", "Launch")
_PDF_ACTIVE_SUBTYPES = frozenset({"/JavaScript", "/Launch"})
_PDF_PROP_REF_RE = re.compile(r"/([A-Za-z0-9_.\-]+)\s+(\d+)\s+0\s+R")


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
            import pymupdf
        except ImportError as exc:
            raise RuntimeError(
                "PDF support requires PyMuPDF. Install with: pip install 'docdisarm[pdf]'"
            ) from exc

        doc = pymupdf.open(stream=data, filetype="pdf")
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

            # 2b. PDF Optional Content Groups / hidden OCG layers (CDR-PDF-008)
            ocgs = doc.get_ocgs() or {}
            hidden_ocg_xrefs: dict[int, str] = {}
            visible_ocg_xrefs: list[int] = []
            for ocg_xref, info in ocgs.items():
                if info.get("on") is False:
                    hidden_ocg_xrefs[int(ocg_xref)] = str(info.get("name") or f"ocg-{ocg_xref}")
                else:
                    visible_ocg_xrefs.append(int(ocg_xref))

            if hidden_ocg_xrefs:
                for ocg_xref, ocg_name in hidden_ocg_xrefs.items():
                    findings.append(
                        Finding(
                            rule_id="CDR-PDF-008",
                            category=VectorCategory.HIDDEN_STRUCTURE,
                            severity=Severity.HIGH,
                            format_name="pdf",
                            location=f"pdf:ocg[{ocg_xref}]",
                            summary=f"Hidden PDF Optional Content Group (OCG) layer '{ocg_name}' (off by default)",
                            payload_preview=preview_text(ocg_name, policy.max_preview_chars),
                            disarmed=disarm_mode,
                            details={"ocg_xref": ocg_xref, "name": ocg_name},
                        )
                    )
                if disarm_mode:
                    cat_xref = doc.pdf_catalog()
                    if not visible_ocg_xrefs:
                        doc.xref_set_key(cat_xref, "OCProperties", "null")
                    else:
                        vis_refs = " ".join(f"{x} 0 R" for x in visible_ocg_xrefs)
                        doc.xref_set_key(
                            cat_xref,
                            "OCProperties",
                            f"<</OCGs[{vis_refs}]/D<</ON[{vis_refs}]/OFF[]/Order[{vis_refs}]/RBGroups[]>>>>",
                        )
                    actions.append(f"Removed {len(hidden_ocg_xrefs)} hidden PDF OCG layer(s)")

            # 2c. PDF active JavaScript / OpenAction / AA / Launch actions (CDR-PDF-009)
            active_actions_removed = 0
            cat_xref = doc.pdf_catalog()
            # Check inline /Names/JavaScript on catalog as well
            try:
                nj_type, nj_val = doc.xref_get_key(cat_xref, "Names/JavaScript")
                if nj_type != "null":
                    active_actions_removed += 1
                    findings.append(
                        Finding(
                            rule_id="CDR-PDF-009",
                            category=VectorCategory.ACTIVE_SCRIPT,
                            severity=Severity.CRITICAL,
                            format_name="pdf",
                            location=f"pdf:xref[{cat_xref}]/Names/JavaScript",
                            summary="PDF catalog /Names/JavaScript active script tree",
                            payload_preview=preview_text(nj_val, policy.max_preview_chars),
                            disarmed=disarm_mode,
                            details={"xref": cat_xref, "key": "Names/JavaScript"},
                        )
                    )
                    if disarm_mode:
                        doc.xref_set_key(cat_xref, "Names/JavaScript", "null")
            except Exception:
                pass

            for xref in range(1, doc.xref_length()):
                try:
                    keys = doc.xref_get_keys(xref)
                except Exception:
                    continue
                if not keys:
                    continue
                key_set = set(keys)
                flagged_keys: list[tuple[str, str]] = []
                for k in _PDF_ACTIVE_ACTION_KEYS:
                    if k in key_set:
                        vtype, vval = doc.xref_get_key(xref, k)
                        if vtype != "null":
                            flagged_keys.append((k, vval))
                if "S" in key_set:
                    stype, sval = doc.xref_get_key(xref, "S")
                    if stype == "name" and sval in _PDF_ACTIVE_SUBTYPES:
                        if not any(k in {"JS", "JavaScript", "Launch"} for k, _ in flagged_keys):
                            flagged_keys.append((f"S={sval}", doc.xref_object(xref, compressed=True)))
                        if disarm_mode:
                            doc.xref_set_key(xref, "S", "null")
                            for extra_k in ("F", "Win", "Unix", "Mac"):
                                if extra_k in key_set:
                                    doc.xref_set_key(xref, extra_k, "null")

                for k, vval in flagged_keys:
                    active_actions_removed += 1
                    findings.append(
                        Finding(
                            rule_id="CDR-PDF-009",
                            category=VectorCategory.ACTIVE_SCRIPT,
                            severity=Severity.CRITICAL,
                            format_name="pdf",
                            location=f"pdf:xref[{xref}]/{k}",
                            summary=f"PDF active action / script key ({k})",
                            payload_preview=preview_text(vval, policy.max_preview_chars),
                            disarmed=disarm_mode,
                            details={"xref": xref, "key": k},
                        )
                    )
                    if disarm_mode and not k.startswith("S="):
                        doc.xref_set_key(xref, k, "null")

            if disarm_mode and active_actions_removed:
                actions.append(f"Removed {active_actions_removed} active PDF JavaScript/OpenAction/AA/Launch action(s)")

            # 3. Per-page inspection: Tr 3 invisible text, hidden OCG streams, white-on-white, micro-font, off-page, Unicode stego, annotations
            for page_idx, page in enumerate(doc, 1):
                page_rect = (page.rect.x0, page.rect.y0, page.rect.x1, page.rect.y1)
                page_redactions: list[tuple[float, float, float, float]] = []

                # Check raw content stream for `3 Tr` (invisible text render mode)
                stream_bytes = page.read_contents() or b""
                has_tr3 = bool(_PDF_TR3_RE.search(stream_bytes))

                # Extract ALL text spans including off-page spans outside MediaBox via clip=INFINITE_RECT()
                raw_flags = pymupdf.TEXT_PRESERVE_LIGATURES | pymupdf.TEXT_PRESERVE_WHITESPACE
                text_dict = page.get_text("dict", flags=raw_flags, clip=pymupdf.INFINITE_RECT())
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

                # Explicit PDF `3 Tr` invisible text render mode & hidden OCG marked-content stripping
                stream_modified = False
                cleaned_stream = stream_bytes

                if hidden_ocg_xrefs and disarm_mode:
                    hidden_prop_names = _find_page_ocg_prop_names(doc, page.xref, set(hidden_ocg_xrefs))
                    if hidden_prop_names:
                        cleaned_stream = _strip_ocg_blocks(cleaned_stream, hidden_prop_names)
                        stream_modified = True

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
                        cleaned_stream = _strip_tr3_text_blocks(cleaned_stream)
                        stream_modified = True
                        actions.append(f"Stripped PDF '3 Tr' invisible text block(s) on page {page_idx}")

                if disarm_mode and stream_modified:
                    page.clean_contents()
                    xrefs = page.get_contents()
                    if xrefs:
                        doc.update_stream(xrefs[0], cleaned_stream)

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
                    orig_mediabox = pymupdf.Rect(page.mediabox)
                    union_rect = pymupdf.Rect(orig_mediabox)
                    expanded = False
                    for rect in page_redactions:
                        r = pymupdf.Rect(rect)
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
                        images=pymupdf.PDF_REDACT_IMAGE_NONE,
                        graphics=pymupdf.PDF_REDACT_LINE_ART_NONE,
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


def _find_page_ocg_prop_names(doc: object, page_xref: int, hidden_xrefs: set[int]) -> set[str]:
    """Find PDF page /Resources /Properties names (e.g. 'MC0') pointing to hidden OCG xrefs."""
    names: set[str] = set()
    try:
        # Resolve /Resources dict (inline or indirect)
        res_type, res_val = doc.xref_get_key(page_xref, "Resources")  # type: ignore[attr-defined]
        res_text = ""
        if res_type == "xref":
            res_xref = int(res_val.split()[0])
            res_text = doc.xref_object(res_xref)  # type: ignore[attr-defined]
            # Also follow indirect /Properties if present
            pt, pv = doc.xref_get_key(res_xref, "Properties")  # type: ignore[attr-defined]
            if pt == "xref":
                res_text += "\n" + doc.xref_object(int(pv.split()[0]))  # type: ignore[attr-defined]
        elif res_type == "dict":
            res_text = res_val
        for prop_name, ref_num in _PDF_PROP_REF_RE.findall(res_text):
            if int(ref_num) in hidden_xrefs:
                names.add(prop_name)
    except Exception:
        pass
    return names


def _strip_ocg_blocks(stream: bytes, hidden_prop_names: set[str]) -> bytes:
    """Strip `/OC /<name> BDC ... EMC` marked-content blocks for hidden OCG layers."""
    if not hidden_prop_names:
        return stream
    escaped = b"|".join(re.escape(n.encode("ascii")) for n in sorted(hidden_prop_names))
    pattern = re.compile(rb"/OC\s+/(?:" + escaped + rb")\s+BDC\b.*?EMC\b", re.DOTALL)
    return pattern.sub(b"", stream)
