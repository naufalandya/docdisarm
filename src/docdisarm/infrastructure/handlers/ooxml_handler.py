from __future__ import annotations

import io
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

from docdisarm.domain.models import DisarmPolicy, Finding, Severity, VectorCategory
from docdisarm.domain.unicode_vectors import (
    contrast_ratio_rgb,
    preview_text,
    scan_unicode_stego,
    strip_unicode_stego,
)
from docdisarm.infrastructure.zip_safety import safe_parse_xml, validate_zip_archive

_W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_A_NS = "http://schemas.openxmlformats.org/drawingml/2006/main"
_P_NS = "http://schemas.openxmlformats.org/presentationml/2006/main"
_S_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"

# Register common OOXML prefixes so rewritten XML stays valid for Word/Excel/PowerPoint
ET.register_namespace("w", _W_NS)
ET.register_namespace("a", _A_NS)
ET.register_namespace("p", _P_NS)
ET.register_namespace("r", "http://schemas.openxmlformats.org/officeDocument/2006/relationships")


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _attr_val(el: ET.Element, suffix: str) -> str | None:
    for k, v in el.attrib.items():
        if k == suffix or k.endswith("}" + suffix):
            return v
    return None


def _hex6_rgb(val: str | None) -> tuple[int, int, int] | None:
    if not val:
        return None
    h = val.strip().lstrip("#").upper()
    if len(h) == 8:  # ARGB in SpreadsheetML (e.g. FFFFFFFF)
        h = h[2:]
    if len(h) == 6 and all(c in "0123456789ABCDEF" for c in h):
        return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16))
    return None


def _is_zip_with_member(data: bytes, marker: str) -> bool:
    if not data.startswith(b"PK\x03\x04"):
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            names = set(zf.namelist())
            return any(n == marker or n.startswith(marker) for n in names)
    except zipfile.BadZipFile:
        return False


def _scan_and_strip_docprops(
    zf: zipfile.ZipFile,
    *,
    format_name: str,
    policy: DisarmPolicy,
    disarm_mode: bool,
    findings: list[Finding],
) -> set[str]:
    """Flag custom/core document properties carrying non-trivial text payloads."""
    drop_members: set[str] = set()
    if not policy.strip_metadata:
        return drop_members

    for member in ("docProps/custom.xml", "docProps/core.xml"):
        if member not in zf.namelist():
            continue
        raw = zf.read(member)
        root = safe_parse_xml(raw)
        # Flag custom.xml always if non-empty; for core.xml flag description/subject/keywords/title if populated
        suspicious_texts: list[str] = []
        for el in root.iter():
            lname = _local(el.tag).lower()
            txt = (el.text or "").strip()
            if not txt:
                continue
            if member == "docProps/custom.xml":
                suspicious_texts.append(txt)
            elif lname in {"description", "subject", "keywords"}:
                suspicious_texts.append(f"{lname}={txt}")
        if suspicious_texts:
            findings.append(
                Finding(
                    rule_id=f"CDR-{format_name.upper()}-META",
                    category=VectorCategory.METADATA_PAYLOAD,
                    severity=Severity.MEDIUM,
                    format_name=format_name,
                    location=member,
                    summary=f"Document metadata properties in {member} ({len(suspicious_texts)} field(s))",
                    payload_preview=preview_text("; ".join(suspicious_texts), policy.max_preview_chars),
                    disarmed=disarm_mode,
                )
            )
            if disarm_mode and member == "docProps/custom.xml":
                drop_members.add(member)
    return drop_members


def _sanitize_core_xml(raw: bytes) -> bytes:
    root = safe_parse_xml(raw)
    for el in list(root):
        if _local(el.tag).lower() in {"description", "subject", "keywords"}:
            root.remove(el)
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def _rewrite_zip(
    zf: zipfile.ZipFile,
    replacements: dict[str, bytes],
    drop_members: set[str],
) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as out_zf:
        for info in zf.infolist():
            if info.filename in drop_members:
                continue
            content = replacements.get(info.filename, zf.read(info.filename))
            out_zf.writestr(info.filename, content)
    return buf.getvalue()


class DocxHandler:
    """Pure-stdlib OOXML CDR handler for Word (.docx) documents."""

    @property
    def format_name(self) -> str:
        return "docx"

    @property
    def extensions(self) -> tuple[str, ...]:
        return (".docx",)

    def sniff(self, data: bytes, filename: str = "") -> bool:
        return _is_zip_with_member(data, "word/document.xml")

    def _process(self, data: bytes, policy: DisarmPolicy, *, disarm_mode: bool) -> tuple[bytes, list[Finding], list[str]]:
        zf = validate_zip_archive(data, policy)
        try:
            findings: list[Finding] = []
            actions: list[str] = []
            replacements: dict[str, bytes] = {}
            drop_members = _scan_and_strip_docprops(
                zf, format_name="docx", policy=policy, disarm_mode=disarm_mode, findings=findings
            )
            if disarm_mode and any(f.location == "docProps/core.xml" for f in findings):
                replacements["docProps/core.xml"] = _sanitize_core_xml(zf.read("docProps/core.xml"))
                actions.append("Stripped description/subject/keywords from docProps/core.xml")
            if disarm_mode and "docProps/custom.xml" in drop_members:
                actions.append("Removed docProps/custom.xml metadata")

            # Comments part
            if policy.strip_comments and "word/comments.xml" in zf.namelist():
                c_root = safe_parse_xml(zf.read("word/comments.xml"))
                comment_texts = ["".join(c.itertext()).strip() for c in c_root if _local(c.tag) == "comment"]
                comment_texts = [t for t in comment_texts if t]
                if comment_texts:
                    findings.append(
                        Finding(
                            rule_id="CDR-DOCX-004",
                            category=VectorCategory.COMMENT_OR_ANNOTATION,
                            severity=Severity.HIGH,
                            format_name="docx",
                            location="word/comments.xml",
                            summary=f"Hidden Word comments ({len(comment_texts)} comment(s))",
                            payload_preview=preview_text(" | ".join(comment_texts), policy.max_preview_chars),
                            disarmed=disarm_mode,
                        )
                    )
                    if disarm_mode:
                        drop_members.add("word/comments.xml")
                        actions.append(f"Removed word/comments.xml ({len(comment_texts)} comment(s))")

            # Hidden customXml/*.xml payload parts (CDR-DOCX-006)
            custom_xml_parts = [
                n for n in zf.namelist() if n.startswith("customXml/") and n.endswith(".xml")
            ]
            for cx_idx, cx_member in enumerate(custom_xml_parts, 1):
                cx_root = safe_parse_xml(zf.read(cx_member))
                cx_text = " ".join(t.strip() for t in cx_root.itertext() if t and t.strip())
                findings.append(
                    Finding(
                        rule_id="CDR-DOCX-006",
                        category=VectorCategory.HIDDEN_STRUCTURE,
                        severity=Severity.HIGH,
                        format_name="docx",
                        location=cx_member,
                        summary=f"Hidden OOXML customXml payload part ({cx_member})",
                        payload_preview=preview_text(cx_text or cx_member, policy.max_preview_chars),
                        disarmed=disarm_mode,
                        details={"member": cx_member, "index": cx_idx},
                    )
                )
                if disarm_mode:
                    drop_members.add(cx_member)
            if disarm_mode and custom_xml_parts:
                for rel_m in zf.namelist():
                    if rel_m.startswith("customXml/_rels/") and rel_m.endswith(".rels"):
                        drop_members.add(rel_m)
                actions.append(f"Removed {len(custom_xml_parts)} OOXML customXml hidden payload part(s)")

            # Inspect document + headers + footers
            xml_members = [
                n
                for n in zf.namelist()
                if n == "word/document.xml"
                or (n.startswith("word/header") and n.endswith(".xml"))
                or (n.startswith("word/footer") and n.endswith(".xml"))
            ]
            removed_runs = 0
            removed_del = 0
            removed_ins = 0
            removed_uni = 0

            for member in xml_members:
                root = safe_parse_xml(zf.read(member))
                modified = False

                # Tracked deletions (w:del) carry invisible deleted text still readable by XML parsers
                if policy.strip_tracked_changes:
                    for parent in root.iter():
                        for child in list(parent):
                            if _local(child.tag) == "del":
                                del_text = "".join(child.itertext()).strip()
                                if del_text:
                                    removed_del += 1
                                    findings.append(
                                        Finding(
                                            rule_id="CDR-DOCX-005",
                                            category=VectorCategory.HIDDEN_STRUCTURE,
                                            severity=Severity.HIGH,
                                            format_name="docx",
                                            location=f"{member}:w:del[{removed_del}]",
                                            summary="Tracked deletion (w:del) containing hidden text",
                                            payload_preview=preview_text(del_text, policy.max_preview_chars),
                                            disarmed=disarm_mode,
                                        )
                                    )
                                    if disarm_mode:
                                        parent.remove(child)
                                        modified = True

                # Tracked insertions (w:ins) stripped when policy.strip_tracked_insertions is enabled
                if policy.strip_tracked_insertions:
                    for parent in root.iter():
                        for child in list(parent):
                            if _local(child.tag) == "ins":
                                ins_text = "".join(child.itertext()).strip()
                                if ins_text:
                                    removed_ins += 1
                                    findings.append(
                                        Finding(
                                            rule_id="CDR-DOCX-007",
                                            category=VectorCategory.HIDDEN_STRUCTURE,
                                            severity=Severity.MEDIUM,
                                            format_name="docx",
                                            location=f"{member}:w:ins[{removed_ins}]",
                                            summary="Tracked insertion (w:ins) unaccepted revision text",
                                            payload_preview=preview_text(ins_text, policy.max_preview_chars),
                                            disarmed=disarm_mode,
                                        )
                                    )
                                    if disarm_mode:
                                        parent.remove(child)
                                        modified = True

                # Inspect every w:r run for w:vanish, w:webHidden, white/low-contrast color, micro-font, Unicode stego
                for parent in root.iter():
                    for child in list(parent):
                        if _local(child.tag) != "r":
                            continue
                        run_text = "".join(t.text or "" for t in child.iter() if _local(t.tag) == "t")
                        if not run_text.strip():
                            continue
                        rpr = next((c for c in child if _local(c.tag) == "rPr"), None)
                        reason: tuple[str, str, VectorCategory, Severity] | None = None
                        if rpr is not None:
                            for prop in rpr:
                                pname = _local(prop.tag)
                                pval = (_attr_val(prop, "val") or "").lower()
                                if pname in {"vanish", "webHidden"} and pval not in {"0", "false"}:
                                    reason = ("CDR-DOCX-001", f"Hidden Word run (w:{pname})", VectorCategory.INVISIBLE_TEXT, Severity.CRITICAL)
                                    break
                                if pname == "color":
                                    rgb = _hex6_rgb(pval)
                                    if rgb and contrast_ratio_rgb(rgb, (255, 255, 255)) < policy.min_contrast_ratio:
                                        reason = ("CDR-DOCX-002", f"Low-contrast Word text (#{pval.upper()})", VectorCategory.LOW_CONTRAST_TEXT, Severity.HIGH)
                                        break
                                if pname == "sz":
                                    try:
                                        pt = int(pval) / 2.0  # OOXML w:sz is in half-points
                                        if pt < policy.min_font_size_pt:
                                            reason = ("CDR-DOCX-003", f"Micro-font Word run ({pt:.1f} pt)", VectorCategory.MICRO_FONT_TEXT, Severity.HIGH)
                                            break
                                    except ValueError:
                                        pass
                        if reason is not None:
                            rid, desc, cat, sev = reason
                            removed_runs += 1
                            findings.append(
                                Finding(
                                    rule_id=rid,
                                    category=cat,
                                    severity=sev,
                                    format_name="docx",
                                    location=f"{member}:run[{removed_runs}]",
                                    summary=desc,
                                    payload_preview=preview_text(run_text, policy.max_preview_chars),
                                    disarmed=disarm_mode,
                                )
                            )
                            if disarm_mode:
                                parent.remove(child)
                                modified = True
                            continue

                        if policy.strip_unicode_stego:
                            for t_el in child.iter():
                                if _local(t_el.tag) == "t" and t_el.text:
                                    uf = scan_unicode_stego(
                                        t_el.text,
                                        format_name="docx",
                                        location=f"{member}:w:t",
                                        max_preview_chars=policy.max_preview_chars,
                                        disarmed=disarm_mode,
                                    )
                                    findings.extend(uf)
                                    if disarm_mode and uf:
                                        cleaned, cnt = strip_unicode_stego(t_el.text)
                                        t_el.text = cleaned
                                        removed_uni += cnt
                                        modified = True

                if disarm_mode and modified:
                    replacements[member] = ET.tostring(root, encoding="utf-8", xml_declaration=True)

            if not disarm_mode:
                return data, findings, actions

            if removed_runs:
                actions.append(f"Removed {removed_runs} hidden/white/micro-font DOCX text run(s)")
            if removed_del:
                actions.append(f"Removed {removed_del} DOCX tracked deletion(s)")
            if removed_ins:
                actions.append(f"Removed {removed_ins} DOCX tracked insertion(s)")
            if removed_uni:
                actions.append(f"Stripped {removed_uni} invisible Unicode codepoints from DOCX")
            out = _rewrite_zip(zf, replacements, drop_members) if (replacements or drop_members) else data
            return out, findings, actions
        finally:
            zf.close()

    def scan(self, data: bytes, policy: DisarmPolicy) -> list[Finding]:
        _, findings, _ = self._process(data, policy, disarm_mode=False)
        return findings

    def disarm(self, data: bytes, policy: DisarmPolicy) -> tuple[bytes, list[Finding], list[str]]:
        return self._process(data, policy, disarm_mode=True)


class XlsxHandler:
    """Pure-stdlib OOXML CDR handler for Excel (.xlsx) workbooks."""

    @property
    def format_name(self) -> str:
        return "xlsx"

    @property
    def extensions(self) -> tuple[str, ...]:
        return (".xlsx",)

    def sniff(self, data: bytes, filename: str = "") -> bool:
        return _is_zip_with_member(data, "xl/workbook.xml")

    def _process(self, data: bytes, policy: DisarmPolicy, *, disarm_mode: bool) -> tuple[bytes, list[Finding], list[str]]:
        zf = validate_zip_archive(data, policy)
        try:
            findings: list[Finding] = []
            actions: list[str] = []
            replacements: dict[str, bytes] = {}
            drop_members = _scan_and_strip_docprops(
                zf, format_name="xlsx", policy=policy, disarm_mode=disarm_mode, findings=findings
            )
            if disarm_mode and any(f.location == "docProps/core.xml" for f in findings):
                replacements["docProps/core.xml"] = _sanitize_core_xml(zf.read("docProps/core.xml"))
                actions.append("Stripped description/subject/keywords from docProps/core.xml")

            # 1. Hidden / veryHidden worksheets in xl/workbook.xml
            wb_root = safe_parse_xml(zf.read("xl/workbook.xml"))
            wb_modified = False
            hidden_sheet_count = 0
            # Map sheet r:id -> target worksheet path if workbook.xml.rels exists
            rid_to_target: dict[str, str] = {}
            if "xl/_rels/workbook.xml.rels" in zf.namelist():
                rels_root = safe_parse_xml(zf.read("xl/_rels/workbook.xml.rels"))
                for rel in rels_root:
                    rid = rel.attrib.get("Id")
                    target = rel.attrib.get("Target")
                    if rid and target:
                        rid_to_target[rid] = "xl/" + target.lstrip("/")

            for parent in wb_root.iter():
                for child in list(parent):
                    if _local(child.tag) == "sheet":
                        state = (child.attrib.get("state") or "").lower()
                        if state in {"hidden", "veryhidden"} and policy.strip_hidden_sheets:
                            hidden_sheet_count += 1
                            sname = child.attrib.get("name", f"sheet{hidden_sheet_count}")
                            rid = _attr_val(child, "id")
                            target_path = rid_to_target.get(rid or "", "")
                            preview = sname
                            if target_path and target_path in zf.namelist():
                                ws_text = " ".join(safe_parse_xml(zf.read(target_path)).itertext())
                                if ws_text.strip():
                                    preview = f"{sname}: {ws_text}"
                            findings.append(
                                Finding(
                                    rule_id="CDR-XLSX-001",
                                    category=VectorCategory.HIDDEN_STRUCTURE,
                                    severity=Severity.CRITICAL if state == "veryhidden" else Severity.HIGH,
                                    format_name="xlsx",
                                    location=f"xl/workbook.xml:sheet[{sname}]",
                                    summary=f"Excel worksheet marked state='{state}' ({sname})",
                                    payload_preview=preview_text(preview, policy.max_preview_chars),
                                    disarmed=disarm_mode,
                                )
                            )
                            if disarm_mode:
                                parent.remove(child)
                                wb_modified = True
                                if target_path and target_path in zf.namelist():
                                    drop_members.add(target_path)

            if disarm_mode and wb_modified:
                replacements["xl/workbook.xml"] = ET.tostring(wb_root, encoding="utf-8", xml_declaration=True)
                actions.append(f"Removed {hidden_sheet_count} hidden/veryHidden Excel worksheet(s)")

            # 2. Worksheet hidden rows & cell comments
            removed_rows = 0
            for member in list(zf.namelist()):
                if member in drop_members:
                    continue
                if policy.strip_comments and member.startswith("xl/comments") and member.endswith(".xml"):
                    c_root = safe_parse_xml(zf.read(member))
                    ctext = " ".join(c_root.itertext()).strip()
                    if ctext:
                        findings.append(
                            Finding(
                                rule_id="CDR-XLSX-002",
                                category=VectorCategory.COMMENT_OR_ANNOTATION,
                                severity=Severity.HIGH,
                                format_name="xlsx",
                                location=member,
                                summary=f"Excel cell comments in {member}",
                                payload_preview=preview_text(ctext, policy.max_preview_chars),
                                disarmed=disarm_mode,
                            )
                        )
                        if disarm_mode:
                            drop_members.add(member)
                            actions.append(f"Removed Excel comments file {member}")
                elif member.startswith("xl/worksheets/sheet") and member.endswith(".xml"):
                    ws_root = safe_parse_xml(zf.read(member))
                    ws_mod = False
                    for parent in ws_root.iter():
                        for child in list(parent):
                            if _local(child.tag) == "row" and child.attrib.get("hidden") in {"1", "true"}:
                                row_text = " ".join(child.itertext()).strip()
                                removed_rows += 1
                                findings.append(
                                    Finding(
                                        rule_id="CDR-XLSX-003",
                                        category=VectorCategory.HIDDEN_STRUCTURE,
                                        severity=Severity.HIGH,
                                        format_name="xlsx",
                                        location=f"{member}:row[{child.attrib.get('r', removed_rows)}]",
                                        summary="Hidden Excel worksheet row",
                                        payload_preview=preview_text(row_text or "<hidden row>", policy.max_preview_chars),
                                        disarmed=disarm_mode,
                                    )
                                )
                                if disarm_mode:
                                    parent.remove(child)
                                    ws_mod = True
                    if disarm_mode and ws_mod:
                        replacements[member] = ET.tostring(ws_root, encoding="utf-8", xml_declaration=True)

            # 3. Unicode stego in sharedStrings.xml
            if policy.strip_unicode_stego and "xl/sharedStrings.xml" in zf.namelist():
                ss_root = safe_parse_xml(zf.read("xl/sharedStrings.xml"))
                ss_mod = False
                for el in ss_root.iter():
                    if _local(el.tag) == "t" and el.text:
                        uf = scan_unicode_stego(
                            el.text,
                            format_name="xlsx",
                            location="xl/sharedStrings.xml",
                            max_preview_chars=policy.max_preview_chars,
                            disarmed=disarm_mode,
                        )
                        findings.extend(uf)
                        if disarm_mode and uf:
                            el.text, _ = strip_unicode_stego(el.text)
                            ss_mod = True
                if disarm_mode and ss_mod:
                    replacements["xl/sharedStrings.xml"] = ET.tostring(ss_root, encoding="utf-8", xml_declaration=True)
                    actions.append("Stripped invisible Unicode codepoints from xl/sharedStrings.xml")

            if not disarm_mode:
                return data, findings, actions
            if removed_rows:
                actions.append(f"Removed {removed_rows} hidden Excel row(s)")
            out = _rewrite_zip(zf, replacements, drop_members) if (replacements or drop_members) else data
            return out, findings, actions
        finally:
            zf.close()

    def scan(self, data: bytes, policy: DisarmPolicy) -> list[Finding]:
        _, findings, _ = self._process(data, policy, disarm_mode=False)
        return findings

    def disarm(self, data: bytes, policy: DisarmPolicy) -> tuple[bytes, list[Finding], list[str]]:
        return self._process(data, policy, disarm_mode=True)


class PptxHandler:
    """Pure-stdlib OOXML CDR handler for PowerPoint (.pptx) decks."""

    @property
    def format_name(self) -> str:
        return "pptx"

    @property
    def extensions(self) -> tuple[str, ...]:
        return (".pptx",)

    def sniff(self, data: bytes, filename: str = "") -> bool:
        return _is_zip_with_member(data, "ppt/presentation.xml")

    def _process(self, data: bytes, policy: DisarmPolicy, *, disarm_mode: bool) -> tuple[bytes, list[Finding], list[str]]:
        zf = validate_zip_archive(data, policy)
        try:
            findings: list[Finding] = []
            actions: list[str] = []
            replacements: dict[str, bytes] = {}
            drop_members = _scan_and_strip_docprops(
                zf, format_name="pptx", policy=policy, disarm_mode=disarm_mode, findings=findings
            )
            if disarm_mode and any(f.location == "docProps/core.xml" for f in findings):
                replacements["docProps/core.xml"] = _sanitize_core_xml(zf.read("docProps/core.xml"))
                actions.append("Stripped description/subject/keywords from docProps/core.xml")

            # Validate presentation.xml against XXE / malformed XML
            if "ppt/presentation.xml" in zf.namelist():
                safe_parse_xml(zf.read("ppt/presentation.xml"))

            notes_removed = 0
            hidden_slides = 0
            hidden_runs = 0

            for member in list(zf.namelist()):
                # 1. Speaker notes (ppt/notesSlides/*.xml)
                if policy.strip_speaker_notes and member.startswith("ppt/notesSlides/notesSlide") and member.endswith(".xml"):
                    n_root = safe_parse_xml(zf.read(member))
                    ntext = " ".join(t.text or "" for t in n_root.iter() if _local(t.tag) == "t").strip()
                    if ntext:
                        notes_removed += 1
                        findings.append(
                            Finding(
                                rule_id="CDR-PPTX-001",
                                category=VectorCategory.COMMENT_OR_ANNOTATION,
                                severity=Severity.HIGH,
                                format_name="pptx",
                                location=member,
                                summary="PowerPoint speaker notes hidden from slide view",
                                payload_preview=preview_text(ntext, policy.max_preview_chars),
                                disarmed=disarm_mode,
                            )
                        )
                        if disarm_mode:
                            drop_members.add(member)

                # 2. Slides: show="0" hidden slide, micro-font, white-on-white runs, Unicode stego
                elif member.startswith("ppt/slides/slide") and member.endswith(".xml"):
                    s_root = safe_parse_xml(zf.read(member))
                    s_mod = False
                    if s_root.attrib.get("show") == "0":
                        hidden_slides += 1
                        stext = " ".join(t.text or "" for t in s_root.iter() if _local(t.tag) == "t").strip()
                        findings.append(
                            Finding(
                                rule_id="CDR-PPTX-002",
                                category=VectorCategory.HIDDEN_STRUCTURE,
                                severity=Severity.HIGH,
                                format_name="pptx",
                                location=member,
                                summary="Hidden PowerPoint slide (show='0')",
                                payload_preview=preview_text(stext, policy.max_preview_chars),
                                disarmed=disarm_mode,
                            )
                        )
                        if disarm_mode:
                            # Remove slide text bodies so hidden slide cannot inject content
                            for p_el in s_root.iter():
                                for ch in list(p_el):
                                    if _local(ch.tag) == "txBody":
                                        p_el.remove(ch)
                                        s_mod = True
                            s_root.attrib.pop("show", None)
                            s_mod = True

                    # Inspect drawingML runs (a:r) for micro-font (<1.5pt -> sz < 150) & white text
                    for parent in s_root.iter():
                        for child in list(parent):
                            if _local(child.tag) != "r":
                                continue
                            rtext = "".join(t.text or "" for t in child.iter() if _local(t.tag) == "t")
                            if not rtext.strip():
                                continue
                            rpr = next((c for c in child if _local(c.tag) == "rPr"), None)
                            flagged: tuple[str, str, VectorCategory, Severity] | None = None
                            if rpr is not None:
                                sz = rpr.attrib.get("sz")
                                if sz:
                                    try:
                                        pt = int(sz) / 100.0  # DrawingML sz is in 1/100 pt
                                        if pt < policy.min_font_size_pt:
                                            flagged = ("CDR-PPTX-003", f"Micro-font PPTX run ({pt:.2f} pt)", VectorCategory.MICRO_FONT_TEXT, Severity.HIGH)
                                    except ValueError:
                                        pass
                                if flagged is None:
                                    for el in rpr.iter():
                                        if _local(el.tag) == "srgbClr":
                                            rgb = _hex6_rgb(el.attrib.get("val"))
                                            if rgb and contrast_ratio_rgb(rgb, (255, 255, 255)) < policy.min_contrast_ratio:
                                                flagged = ("CDR-PPTX-004", f"Low-contrast PPTX text (#{el.attrib.get('val')})", VectorCategory.LOW_CONTRAST_TEXT, Severity.HIGH)
                                                break
                            if flagged is not None:
                                rid, desc, cat, sev = flagged
                                hidden_runs += 1
                                findings.append(
                                    Finding(
                                        rule_id=rid,
                                        category=cat,
                                        severity=sev,
                                        format_name="pptx",
                                        location=f"{member}:a:r[{hidden_runs}]",
                                        summary=desc,
                                        payload_preview=preview_text(rtext, policy.max_preview_chars),
                                        disarmed=disarm_mode,
                                    )
                                )
                                if disarm_mode:
                                    parent.remove(child)
                                    s_mod = True
                            elif policy.strip_unicode_stego:
                                for t_el in child.iter():
                                    if _local(t_el.tag) == "t" and t_el.text:
                                        uf = scan_unicode_stego(
                                            t_el.text,
                                            format_name="pptx",
                                            location=f"{member}:a:t",
                                            max_preview_chars=policy.max_preview_chars,
                                            disarmed=disarm_mode,
                                        )
                                        findings.extend(uf)
                                        if disarm_mode and uf:
                                            t_el.text, _ = strip_unicode_stego(t_el.text)
                                            s_mod = True

                    if disarm_mode and s_mod:
                        replacements[member] = ET.tostring(s_root, encoding="utf-8", xml_declaration=True)

            if not disarm_mode:
                return data, findings, actions
            if notes_removed:
                actions.append(f"Removed {notes_removed} PowerPoint speaker notes slide(s)")
            if hidden_slides:
                actions.append(f"Sanitized {hidden_slides} hidden PowerPoint slide(s)")
            if hidden_runs:
                actions.append(f"Removed {hidden_runs} micro-font/low-contrast PPTX run(s)")
            out = _rewrite_zip(zf, replacements, drop_members) if (replacements or drop_members) else data
            return out, findings, actions
        finally:
            zf.close()

    def scan(self, data: bytes, policy: DisarmPolicy) -> list[Finding]:
        _, findings, _ = self._process(data, policy, disarm_mode=False)
        return findings

    def disarm(self, data: bytes, policy: DisarmPolicy) -> tuple[bytes, list[Finding], list[str]]:
        return self._process(data, policy, disarm_mode=True)
