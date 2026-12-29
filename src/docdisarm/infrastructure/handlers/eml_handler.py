from __future__ import annotations

import email.policy
import re
from email.message import EmailMessage, Message
from email.parser import BytesParser
from pathlib import Path

from docdisarm.domain.models import DisarmPolicy, Finding, Severity, VectorCategory
from docdisarm.domain.unicode_vectors import (
    preview_text,
    scan_unicode_stego,
    strip_unicode_stego,
)
from docdisarm.infrastructure.handlers.text_markup import _HtmlDisarmParser

_RFC5322_HEADER_RE = re.compile(rb"^[A-Za-z0-9-]+:[ \t]*.*$")
_CORE_EMAIL_HEADERS = frozenset({
    b"from",
    b"to",
    b"subject",
    b"date",
    b"mime-version",
    b"message-id",
    b"return-path",
    b"received",
    b"delivered-to",
    b"content-type",
})
_SUSPICIOUS_HEADER_NAMES = frozenset({"comments", "keywords"})
_DANGEROUS_ATTACHMENT_EXTS = frozenset({
    ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".wsf", ".scr",
    ".hta", ".msi", ".dll", ".com", ".pif", ".sh", ".jar", ".lnk", ".iso",
    ".html", ".htm", ".svg", ".xml", ".zip", ".rar", ".7z", ".docm", ".xlsm", ".pptm",
})


def _looks_like_rfc5322(data: bytes) -> bool:
    head = data[:2048]
    if not head:
        return False
    lines = head.splitlines()
    matched_core = 0
    saw_header = False
    for ln in lines[:24]:
        if not ln.strip():
            break
        if ln[:1] in (b" ", b"\t"):
            if not saw_header:
                return False
            continue
        if not _RFC5322_HEADER_RE.match(ln):
            return False
        saw_header = True
        name = ln.split(b":", 1)[0].strip().lower()
        if name in _CORE_EMAIL_HEADERS:
            matched_core += 1
    return matched_core >= 2


def _decode_part_text(part: Message) -> str:
    payload = part.get_payload(decode=True)
    if payload is None:
        raw = part.get_payload()
        return raw if isinstance(raw, str) else ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except LookupError:
        return payload.decode("utf-8", errors="replace")


def _is_suspicious_header(name: str) -> bool:
    low = name.strip().lower()
    return low.startswith("x-") or low in _SUSPICIOUS_HEADER_NAMES


def _is_hidden_or_dangerous_attachment(part: Message) -> tuple[bool, str]:
    if part.is_multipart():
        return False, ""
    disp = (part.get_content_disposition() or "").strip().lower()
    filename = part.get_filename() or ""
    ctype = (part.get_content_type() or "").lower()
    ext = Path(filename).suffix.lower() if filename else ""

    if disp == "attachment":
        return True, f"Non-inline attachment ({filename or ctype})"
    if filename and disp != "inline":
        return True, f"Hidden non-inline file part ({filename})"
    if ext in _DANGEROUS_ATTACHMENT_EXTS:
        return True, f"Dangerous attachment extension ({filename})"
    if ctype not in {"text/plain", "text/html"} and disp != "inline":
        return True, f"Non-inline binary/embedded MIME part ({ctype})"
    return False, ""


class EmlHandler:
    """Pure-stdlib RFC 5322 (.eml) email CDR handler."""

    @property
    def format_name(self) -> str:
        return "eml"

    @property
    def extensions(self) -> tuple[str, ...]:
        return (".eml",)

    def sniff(self, data: bytes, filename: str = "") -> bool:
        if filename:
            ext = Path(filename).suffix.lower()
            if ext == ".eml":
                return True
            if ext:
                return False
        return _looks_like_rfc5322(data)

    def _process(
        self,
        data: bytes,
        policy: DisarmPolicy,
        *,
        disarm_mode: bool,
    ) -> tuple[bytes, list[Finding], list[str]]:
        msg = BytesParser(policy=email.policy.default).parsebytes(data)
        findings: list[Finding] = []
        actions: list[str] = []

        stripped_headers = 0
        stripped_uni = 0
        cleaned_html_parts = 0
        stripped_attachments = 0
        modified = False

        # 1. Suspicious custom headers (X-*, Comments, Keywords) on top-level message
        if policy.strip_metadata:
            header_names_to_delete: list[str] = []
            for hname, hval in msg.items():
                val_str = str(hval or "").strip()
                if _is_suspicious_header(hname) and val_str:
                    stripped_headers += 1
                    findings.append(
                        Finding(
                            rule_id="CDR-EML-001",
                            category=VectorCategory.METADATA_PAYLOAD,
                            severity=Severity.HIGH if hname.lower().startswith("x-") else Severity.MEDIUM,
                            format_name="eml",
                            location=f"header:{hname}",
                            summary=f"Suspicious custom email header '{hname}' carrying text payload",
                            payload_preview=preview_text(val_str, policy.max_preview_chars),
                            disarmed=disarm_mode,
                            details={"header": hname},
                        )
                    )
                    header_names_to_delete.append(hname)
            if disarm_mode and header_names_to_delete:
                for hname in dict.fromkeys(h.lower() for h in header_names_to_delete):
                    del msg[hname]
                modified = True

        # 2. Unicode steganography in Subject header
        if policy.strip_unicode_stego and "Subject" in msg:
            subj = str(msg["Subject"] or "")
            uf = scan_unicode_stego(
                subj,
                format_name="eml",
                location="header:Subject",
                max_preview_chars=policy.max_preview_chars,
                disarmed=disarm_mode,
            )
            if uf:
                for f in uf:
                    findings.append(
                        Finding(
                            rule_id="CDR-EML-002",
                            category=VectorCategory.UNICODE_STEGO,
                            severity=f.severity,
                            format_name="eml",
                            location="header:Subject",
                            summary=f"Email Subject: {f.summary}",
                            payload_preview=f.payload_preview,
                            disarmed=disarm_mode,
                            details={"unicode_rule": f.rule_id, **f.details},
                        )
                    )
                if disarm_mode:
                    cleaned_subj, cnt = strip_unicode_stego(subj)
                    cleaned_subj = cleaned_subj.replace("\r", " ").replace("\n", " ")
                    del msg["Subject"]
                    msg["Subject"] = cleaned_subj
                    stripped_uni += cnt
                    modified = True

        # 3. Walk MIME tree recursively to sanitize parts and prune dangerous/hidden attachments
        part_counter = 0

        def _walk_part(part: Message, parent: Message | None) -> bool:
            """Return True if this part should be removed from parent."""
            nonlocal part_counter, stripped_headers, stripped_uni, cleaned_html_parts, stripped_attachments, modified
            part_counter += 1
            loc_prefix = f"mime-part[{part_counter}]"

            # Strip suspicious custom headers on child MIME parts too
            if parent is not None and policy.strip_metadata:
                sub_del: list[str] = []
                for hname, hval in part.items():
                    val_str = str(hval or "").strip()
                    if _is_suspicious_header(hname) and val_str:
                        stripped_headers += 1
                        findings.append(
                            Finding(
                                rule_id="CDR-EML-001",
                                category=VectorCategory.METADATA_PAYLOAD,
                                severity=Severity.HIGH,
                                format_name="eml",
                                location=f"{loc_prefix}:header:{hname}",
                                summary=f"Suspicious MIME part header '{hname}'",
                                payload_preview=preview_text(val_str, policy.max_preview_chars),
                                disarmed=disarm_mode,
                                details={"header": hname},
                            )
                        )
                        sub_del.append(hname)
                if disarm_mode and sub_del:
                    for hname in dict.fromkeys(h.lower() for h in sub_del):
                        del part[hname]
                    modified = True

            if part.is_multipart():
                subparts = list(part.get_payload() or [])
                kept: list[Message] = []
                removed_any = False
                for sub in subparts:
                    if _walk_part(sub, part):
                        removed_any = True
                    else:
                        kept.append(sub)
                if disarm_mode and removed_any:
                    part.set_payload(kept)
                    modified = True
                return False

            # Check non-inline / dangerous attachment
            is_bad_att, att_reason = _is_hidden_or_dangerous_attachment(part)
            if is_bad_att:
                stripped_attachments += 1
                fname = part.get_filename() or part.get_content_type()
                raw_bytes = part.get_payload(decode=True) or b""
                findings.append(
                    Finding(
                        rule_id="CDR-EML-004",
                        category=VectorCategory.EMBEDDED_OBJECT,
                        severity=Severity.HIGH,
                        format_name="eml",
                        location=f"{loc_prefix}:attachment[{fname}]",
                        summary=att_reason,
                        payload_preview=preview_text(
                            f"{fname} ({len(raw_bytes)} bytes)", policy.max_preview_chars
                        ),
                        disarmed=disarm_mode,
                        details={"filename": fname, "content_type": part.get_content_type(), "bytes": len(raw_bytes)},
                    )
                )
                if disarm_mode:
                    modified = True
                    if parent is None and isinstance(part, EmailMessage):
                        # Single-part dangerous message: neutralize payload to empty plain text
                        part.set_content("", subtype="plain", charset="utf-8")
                        return False
                    return True
                return False

            ctype = (part.get_content_type() or "text/plain").lower()
            if ctype in {"text/plain", "text/html"}:
                text = _decode_part_text(part)
                part_changed = False

                if policy.strip_unicode_stego:
                    uf = scan_unicode_stego(
                        text,
                        format_name="eml",
                        location=f"{loc_prefix}:{ctype}",
                        max_preview_chars=policy.max_preview_chars,
                        disarmed=disarm_mode,
                    )
                    if uf:
                        for f in uf:
                            findings.append(
                                Finding(
                                    rule_id="CDR-EML-002",
                                    category=VectorCategory.UNICODE_STEGO,
                                    severity=f.severity,
                                    format_name="eml",
                                    location=f"{loc_prefix}:{ctype}",
                                    summary=f"Email {ctype}: {f.summary}",
                                    payload_preview=f.payload_preview,
                                    disarmed=disarm_mode,
                                    details={"unicode_rule": f.rule_id, **f.details},
                                )
                            )
                        if disarm_mode:
                            text, cnt = strip_unicode_stego(text)
                            stripped_uni += cnt
                            part_changed = True

                if ctype == "text/html" and "<" in text and ">" in text:
                    parser = _HtmlDisarmParser("eml", policy, disarm_mode)
                    parser.feed(text)
                    parser.close()
                    if parser.findings:
                        cleaned_html_parts += 1
                        for hf in parser.findings:
                            findings.append(
                                Finding(
                                    rule_id="CDR-EML-003",
                                    category=hf.category,
                                    severity=hf.severity,
                                    format_name="eml",
                                    location=f"{loc_prefix}:text/html:{hf.location}",
                                    summary=hf.summary,
                                    payload_preview=hf.payload_preview,
                                    disarmed=disarm_mode,
                                    details={"html_rule": hf.rule_id, **hf.details},
                                )
                            )
                        if disarm_mode:
                            text = "".join(parser.out)
                            part_changed = True

                if disarm_mode and part_changed:
                    subtype = "html" if ctype == "text/html" else "plain"
                    if isinstance(part, EmailMessage):
                        part.set_content(text, subtype=subtype, charset="utf-8")
                    else:
                        part.set_payload(text, charset="utf-8")
                    modified = True

            return False

        _walk_part(msg, None)

        if not disarm_mode:
            return data, findings, actions

        if stripped_headers:
            actions.append(f"Stripped {stripped_headers} suspicious custom email header(s)")
        if stripped_uni:
            actions.append(f"Stripped {stripped_uni} invisible Unicode codepoints from email")
        if cleaned_html_parts:
            actions.append(f"Sanitized hidden HTML/CSS/scripts in {cleaned_html_parts} email HTML part(s)")
        if stripped_attachments:
            actions.append(f"Removed {stripped_attachments} dangerous/non-inline email attachment(s)")

        out_bytes = msg.as_bytes(policy=email.policy.default) if modified else data
        return out_bytes, findings, actions

    def scan(self, data: bytes, policy: DisarmPolicy) -> list[Finding]:
        _, findings, _ = self._process(data, policy, disarm_mode=False)
        return findings

    def disarm(self, data: bytes, policy: DisarmPolicy) -> tuple[bytes, list[Finding], list[str]]:
        return self._process(data, policy, disarm_mode=True)
