from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

from docdisarm.domain.models import DisarmPolicy, Finding, Severity, VectorCategory
from docdisarm.domain.unicode_vectors import (
    preview_text,
    scan_unicode_stego,
    strip_unicode_stego,
)
from docdisarm.infrastructure.handlers.image_binary import JpegHandler, PngHandler
from docdisarm.infrastructure.handlers.text_markup import _MD_REF_COMMENT_RE, _HtmlDisarmParser

_STANDARD_NOTEBOOK_META_KEYS = frozenset({
    "kernelspec",
    "language_info",
    "orig_nbformat",
})
_STANDARD_CELL_META_KEYS = frozenset({
    "collapsed",
    "scrolled",
    "trusted",
    "deletable",
    "editable",
    "execution",
    "id",
    "slideshow",
})


def _source_to_str(src: Any) -> tuple[str, bool]:
    if isinstance(src, list):
        return "".join(str(x) for x in src), True
    return str(src or ""), False


def _str_to_source(text: str, was_list: bool) -> str | list[str]:
    if not was_list:
        return text
    if not text:
        return []
    return text.splitlines(keepends=True)


def _collect_strings(obj: Any) -> list[str]:
    found: list[str] = []
    if isinstance(obj, str):
        if obj.strip():
            found.append(obj.strip())
    elif isinstance(obj, list):
        for item in obj:
            found.extend(_collect_strings(item))
    elif isinstance(obj, dict):
        for v in obj.values():
            found.extend(_collect_strings(v))
    return found


def _decode_b64_field(val: Any) -> tuple[bytes | None, bool]:
    if isinstance(val, list):
        raw_str = "".join(str(x) for x in val)
        was_list = True
    elif isinstance(val, str):
        raw_str = val
        was_list = False
    else:
        return None, False
    try:
        return base64.b64decode(raw_str, validate=False), was_list
    except Exception:
        return None, was_list


class IpynbHandler:
    """Pure-stdlib Jupyter Notebook (.ipynb) CDR handler with embedded image sanitization."""

    def __init__(self) -> None:
        self._png = PngHandler()
        self._jpeg = JpegHandler()

    @property
    def format_name(self) -> str:
        return "ipynb"

    @property
    def extensions(self) -> tuple[str, ...]:
        return (".ipynb",)

    def sniff(self, data: bytes, filename: str = "") -> bool:
        if filename:
            ext = Path(filename).suffix.lower()
            if ext == ".ipynb":
                return True
            if ext:
                return False
        head = data.lstrip()
        if not head.startswith(b"{"):
            return False
        return b'"cells"' in data and b'"nbformat"' in data

    def _sanitize_image_map(
        self,
        data_map: dict[str, Any],
        *,
        location_prefix: str,
        policy: DisarmPolicy,
        disarm_mode: bool,
        findings: list[Finding],
    ) -> int:
        disarmed_images = 0
        for mime, handler in (("image/png", self._png), ("image/jpeg", self._jpeg)):
            if mime not in data_map:
                continue
            raw_bytes, was_list = _decode_b64_field(data_map[mime])
            if not raw_bytes or not handler.sniff(raw_bytes):
                continue
            if disarm_mode:
                clean_bytes, img_findings, _ = handler.disarm(raw_bytes, policy)
            else:
                clean_bytes = raw_bytes
                img_findings = handler.scan(raw_bytes, policy)
            if img_findings:
                disarmed_images += 1
                for f in img_findings:
                    findings.append(
                        Finding(
                            rule_id="CDR-IPYNB-003",
                            category=f.category,
                            severity=f.severity,
                            format_name="ipynb",
                            location=f"{location_prefix}:{mime}:{f.location}",
                            summary=f"Embedded notebook {mime}: {f.summary}",
                            payload_preview=f.payload_preview,
                            disarmed=disarm_mode,
                            details={"image_rule": f.rule_id, "mime": mime, **f.details},
                        )
                    )
                if disarm_mode:
                    b64_clean = base64.b64encode(clean_bytes).decode("ascii")
                    data_map[mime] = [b64_clean] if was_list else b64_clean
        return disarmed_images

    def _process(
        self,
        data: bytes,
        policy: DisarmPolicy,
        *,
        disarm_mode: bool,
    ) -> tuple[bytes, list[Finding], list[str]]:
        nb = json.loads(data.decode("utf-8"))
        if not isinstance(nb, dict) or not isinstance(nb.get("cells"), list):
            raise ValueError("Invalid Jupyter Notebook JSON structure")

        findings: list[Finding] = []
        actions: list[str] = []
        modified = False
        cleaned_cells = 0
        stripped_meta_keys = 0
        cleaned_images = 0

        # 1. Suspicious non-standard notebook-level metadata strings
        nb_meta = nb.get("metadata")
        if policy.strip_metadata and isinstance(nb_meta, dict):
            for key in list(nb_meta.keys()):
                if key in _STANDARD_NOTEBOOK_META_KEYS:
                    continue
                strs = _collect_strings(nb_meta[key])
                if strs:
                    stripped_meta_keys += 1
                    findings.append(
                        Finding(
                            rule_id="CDR-IPYNB-002",
                            category=VectorCategory.METADATA_PAYLOAD,
                            severity=Severity.HIGH,
                            format_name="ipynb",
                            location=f"notebook:metadata.{key}",
                            summary=f"Non-standard notebook metadata key '{key}' containing string payload",
                            payload_preview=preview_text("; ".join(strs), policy.max_preview_chars),
                            disarmed=disarm_mode,
                            details={"key": key},
                        )
                    )
                    if disarm_mode:
                        del nb_meta[key]
                        modified = True

        # 2. Inspect every cell
        for idx, cell in enumerate(nb["cells"]):
            if not isinstance(cell, dict):
                continue
            cell_type = str(cell.get("cell_type", "")).lower()
            cell_loc = f"cell[{idx}]"

            # 2a. Non-standard cell metadata strings
            c_meta = cell.get("metadata")
            if policy.strip_metadata and isinstance(c_meta, dict):
                for key in list(c_meta.keys()):
                    if key in _STANDARD_CELL_META_KEYS:
                        continue
                    strs = _collect_strings(c_meta[key])
                    if strs:
                        stripped_meta_keys += 1
                        findings.append(
                            Finding(
                                rule_id="CDR-IPYNB-002",
                                category=VectorCategory.METADATA_PAYLOAD,
                                severity=Severity.HIGH,
                                format_name="ipynb",
                                location=f"{cell_loc}:metadata.{key}",
                                summary=f"Non-standard cell metadata key '{key}' containing string payload",
                                payload_preview=preview_text("; ".join(strs), policy.max_preview_chars),
                                disarmed=disarm_mode,
                                details={"cell_index": idx, "key": key},
                            )
                        )
                        if disarm_mode:
                            del c_meta[key]
                            modified = True

            # 2b. Cell source: Unicode stego (all cells) + Markdown ref comments & HTML hiding (markdown/raw)
            if "source" in cell:
                src_text, was_list = _source_to_str(cell["source"])
                cell_changed = False

                if policy.strip_unicode_stego:
                    uf = scan_unicode_stego(
                        src_text,
                        format_name="ipynb",
                        location=f"{cell_loc}:source",
                        max_preview_chars=policy.max_preview_chars,
                        disarmed=disarm_mode,
                    )
                    if uf:
                        for f in uf:
                            findings.append(
                                Finding(
                                    rule_id="CDR-IPYNB-001",
                                    category=VectorCategory.UNICODE_STEGO,
                                    severity=f.severity,
                                    format_name="ipynb",
                                    location=f"{cell_loc}:source",
                                    summary=f"Notebook {cell_type} cell: {f.summary}",
                                    payload_preview=f.payload_preview,
                                    disarmed=disarm_mode,
                                    details={"unicode_rule": f.rule_id, "cell_index": idx, **f.details},
                                )
                            )
                        if disarm_mode:
                            src_text, _ = strip_unicode_stego(src_text)
                            cell_changed = True

                if cell_type in {"markdown", "raw"}:
                    if policy.strip_comments:
                        md_matches = list(_MD_REF_COMMENT_RE.finditer(src_text))
                        for m_idx, m in enumerate(md_matches, 1):
                            payload = next((g for g in m.groups() if g is not None), "")
                            findings.append(
                                Finding(
                                    rule_id="CDR-IPYNB-001",
                                    category=VectorCategory.COMMENT_OR_ANNOTATION,
                                    severity=Severity.HIGH,
                                    format_name="ipynb",
                                    location=f"{cell_loc}:markdown-comment[{m_idx}]",
                                    summary="Hidden Markdown reference comment in notebook cell",
                                    payload_preview=preview_text(payload, policy.max_preview_chars),
                                    disarmed=disarm_mode,
                                    details={"cell_index": idx},
                                )
                            )
                        if disarm_mode and md_matches:
                            src_text = _MD_REF_COMMENT_RE.sub("", src_text)
                            cell_changed = True

                    if "<" in src_text and ">" in src_text:
                        parser = _HtmlDisarmParser("ipynb", policy, disarm_mode)
                        parser.feed(src_text)
                        parser.close()
                        if parser.findings:
                            for hf in parser.findings:
                                findings.append(
                                    Finding(
                                        rule_id="CDR-IPYNB-001",
                                        category=hf.category,
                                        severity=hf.severity,
                                        format_name="ipynb",
                                        location=f"{cell_loc}:{hf.location}",
                                        summary=hf.summary,
                                        payload_preview=hf.payload_preview,
                                        disarmed=disarm_mode,
                                        details={"html_rule": hf.rule_id, "cell_index": idx, **hf.details},
                                    )
                                )
                            if disarm_mode:
                                src_text = "".join(parser.out)
                                cell_changed = True

                if disarm_mode and cell_changed:
                    cell["source"] = _str_to_source(src_text, was_list)
                    cleaned_cells += 1
                    modified = True

            # 2c. Cell attachments (embedded base64 images)
            attachments = cell.get("attachments")
            if isinstance(attachments, dict):
                for att_name, att_map in attachments.items():
                    if isinstance(att_map, dict):
                        cnt = self._sanitize_image_map(
                            att_map,
                            location_prefix=f"{cell_loc}:attachment[{att_name}]",
                            policy=policy,
                            disarm_mode=disarm_mode,
                            findings=findings,
                        )
                        if cnt:
                            cleaned_images += cnt
                            if disarm_mode:
                                modified = True

            # 2d. Cell outputs: embedded base64 PNG/JPEG images & text/html outputs
            outputs = cell.get("outputs")
            if isinstance(outputs, list):
                for out_idx, out_obj in enumerate(outputs):
                    if not isinstance(out_obj, dict):
                        continue
                    out_data = out_obj.get("data")
                    if not isinstance(out_data, dict):
                        continue
                    cnt = self._sanitize_image_map(
                        out_data,
                        location_prefix=f"{cell_loc}:output[{out_idx}]",
                        policy=policy,
                        disarm_mode=disarm_mode,
                        findings=findings,
                    )
                    if cnt:
                        cleaned_images += cnt
                        if disarm_mode:
                            modified = True

                    if "text/html" in out_data:
                        html_text, html_was_list = _source_to_str(out_data["text/html"])
                        html_changed = False
                        if policy.strip_unicode_stego:
                            uf = scan_unicode_stego(
                                html_text,
                                format_name="ipynb",
                                location=f"{cell_loc}:output[{out_idx}]:text/html",
                                max_preview_chars=policy.max_preview_chars,
                                disarmed=disarm_mode,
                            )
                            if uf:
                                for f in uf:
                                    findings.append(
                                        Finding(
                                            rule_id="CDR-IPYNB-001",
                                            category=VectorCategory.UNICODE_STEGO,
                                            severity=f.severity,
                                            format_name="ipynb",
                                            location=f"{cell_loc}:output[{out_idx}]:text/html",
                                            summary=f.summary,
                                            payload_preview=f.payload_preview,
                                            disarmed=disarm_mode,
                                            details={"unicode_rule": f.rule_id},
                                        )
                                    )
                                if disarm_mode:
                                    html_text, _ = strip_unicode_stego(html_text)
                                    html_changed = True
                        if "<" in html_text and ">" in html_text:
                            parser = _HtmlDisarmParser("ipynb", policy, disarm_mode)
                            parser.feed(html_text)
                            parser.close()
                            if parser.findings:
                                for hf in parser.findings:
                                    findings.append(
                                        Finding(
                                            rule_id="CDR-IPYNB-001",
                                            category=hf.category,
                                            severity=hf.severity,
                                            format_name="ipynb",
                                            location=f"{cell_loc}:output[{out_idx}]:text/html:{hf.location}",
                                            summary=hf.summary,
                                            payload_preview=hf.payload_preview,
                                            disarmed=disarm_mode,
                                            details={"html_rule": hf.rule_id},
                                        )
                                    )
                                if disarm_mode:
                                    html_text = "".join(parser.out)
                                    html_changed = True
                        if disarm_mode and html_changed:
                            out_data["text/html"] = _str_to_source(html_text, html_was_list)
                            cleaned_cells += 1
                            modified = True

        if not disarm_mode:
            return data, findings, actions

        if cleaned_cells:
            actions.append(f"Sanitized hidden markup/comments/Unicode in {cleaned_cells} notebook cell/output(s)")
        if stripped_meta_keys:
            actions.append(f"Removed {stripped_meta_keys} suspicious non-standard notebook/cell metadata key(s)")
        if cleaned_images:
            actions.append(f"Disarmed {cleaned_images} embedded base64 PNG/JPEG image(s) in notebook")

        out_bytes = json.dumps(nb, indent=1, ensure_ascii=False).encode("utf-8") if modified else data
        return out_bytes, findings, actions

    def scan(self, data: bytes, policy: DisarmPolicy) -> list[Finding]:
        _, findings, _ = self._process(data, policy, disarm_mode=False)
        return findings

    def disarm(self, data: bytes, policy: DisarmPolicy) -> tuple[bytes, list[Finding], list[str]]:
        return self._process(data, policy, disarm_mode=True)
