from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Awaitable, Callable

from docdisarm.application.registry import UnsupportedFormatError
from docdisarm.application.service import DisarmService
from docdisarm.domain.models import DisarmPolicy, DisarmReceipt, DisarmResult
from docdisarm.infrastructure.handlers import build_default_registry

ASGIApp = Callable[[dict[str, Any], Callable[[], Awaitable[dict[str, Any]]], Callable[[dict[str, Any]], Awaitable[None]]], Awaitable[None]]

_DEFAULT_GUARD_SERVICE: DisarmService | None = None
_BOUNDARY_RE = re.compile(r'boundary=(?:"([^"]+)"|([^\s;]+))', re.IGNORECASE)
_FILENAME_RE = re.compile(r'filename="([^"]+)"|filename=([^\s;]+)', re.IGNORECASE)

_CONTENT_TYPE_TO_EXT = {
    "application/pdf": ".pdf",
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "image/webp": ".webp",
    "image/svg+xml": ".svg",
    "text/html": ".html",
    "text/markdown": ".md",
    "text/plain": ".txt",
    "message/rfc822": ".eml",
    "application/x-ipynb+json": ".ipynb",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": ".xlsx",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": ".pptx",
}


def _get_default_service() -> DisarmService:
    global _DEFAULT_GUARD_SERVICE
    if _DEFAULT_GUARD_SERVICE is None:
        _DEFAULT_GUARD_SERVICE = DisarmService(build_default_registry())
    return _DEFAULT_GUARD_SERVICE


def disarm_upload(
    filename: str,
    data: bytes,
    *,
    policy: DisarmPolicy | None = None,
    service: DisarmService | None = None,
    strict_unsupported: bool = False,
) -> DisarmResult:
    """Framework-agnostic helper to disarm an uploaded file buffer before RAG/VLM ingestion."""
    svc = service or _get_default_service()
    try:
        return svc.disarm_bytes(data, source_name=filename or "<upload>", policy=policy)
    except UnsupportedFormatError:
        if strict_unsupported:
            raise
        digest = hashlib.sha256(data).hexdigest()
        return DisarmResult(
            output_bytes=data,
            receipt=DisarmReceipt(
                source_name=filename or "<upload>",
                format_name="unknown",
                input_sha256=digest,
                output_sha256=digest,
                input_bytes=len(data),
                output_bytes=len(data),
                findings=(),
                actions_taken=(),
                duration_ms=0.0,
            ),
        )


def _extract_boundary(content_type: str) -> bytes | None:
    m = _BOUNDARY_RE.search(content_type)
    if not m:
        return None
    token = (m.group(1) or m.group(2) or "").strip()
    return token.encode("latin1") if token else None


def _extract_filename(header_block: bytes) -> str | None:
    text = header_block.decode("latin1", errors="replace")
    m = _FILENAME_RE.search(text)
    if not m:
        return None
    return (m.group(1) or m.group(2) or "").strip() or None


def _disarm_multipart_body(
    body: bytes,
    boundary: bytes,
    *,
    policy: DisarmPolicy | None,
    service: DisarmService,
    strict_unsupported: bool,
) -> tuple[bytes, list[DisarmReceipt]]:
    """Parse RFC 2046 multipart/form-data cleanly in pure Python, disarming every uploaded file part."""
    delimiter = b"--" + boundary
    if delimiter not in body:
        return body, []

    chunks = body.split(delimiter)
    preamble = chunks[0]
    rebuilt = bytearray(preamble)
    receipts: list[DisarmReceipt] = []

    for part in chunks[1:]:
        rebuilt.extend(delimiter)
        if part.startswith(b"--"):
            # Closing boundary (`--boundary--\r\n`)
            rebuilt.extend(part)
            continue

        # Detect line-ending style after boundary
        if part.startswith(b"\r\n"):
            lead_crlf = b"\r\n"
            rest = part[2:]
        elif part.startswith(b"\n"):
            lead_crlf = b"\n"
            rest = part[1:]
        else:
            rebuilt.extend(part)
            continue

        sep = b"\r\n\r\n"
        sep_idx = rest.find(sep)
        if sep_idx == -1:
            sep = b"\n\n"
            sep_idx = rest.find(sep)
        if sep_idx == -1:
            rebuilt.extend(part)
            continue

        raw_headers = rest[:sep_idx]
        part_body = rest[sep_idx + len(sep) :]

        # Strip trailing CRLF/LF belonging to the next boundary delimiter
        if part_body.endswith(b"\r\n"):
            trail_crlf = b"\r\n"
            payload = part_body[:-2]
        elif part_body.endswith(b"\n"):
            trail_crlf = b"\n"
            payload = part_body[:-1]
        else:
            trail_crlf = b""
            payload = part_body

        filename = _extract_filename(raw_headers)
        if filename:
            res = disarm_upload(
                filename,
                payload,
                policy=policy,
                service=service,
                strict_unsupported=strict_unsupported,
            )
            receipts.append(res.receipt)
            payload = res.output_bytes

        rebuilt.extend(lead_crlf)
        rebuilt.extend(raw_headers)
        rebuilt.extend(sep)
        rebuilt.extend(payload)
        rebuilt.extend(trail_crlf)

    return bytes(rebuilt), receipts


class DocDisarmUploadGuard:
    """Zero-dependency ASGI 3.0 middleware (FastAPI/Starlette/Quart-ready) for AI-CDR upload sanitization.

    Intercepts `POST`/`PUT`/`PATCH` multipart and direct binary uploads, disarms every supported
    document or image before it reaches your route handler, attaches `scope["docdisarm_receipts"]`,
    and adds `x-docdisarm-findings` / `x-docdisarm-disarmed` headers to the HTTP response.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        policy: DisarmPolicy | None = None,
        service: DisarmService | None = None,
        block_on_findings: bool = False,
        strict_unsupported: bool = False,
        max_body_bytes: int = 25 * 1024 * 1024,
        header_prefix: str = "x-docdisarm-",
    ) -> None:
        self.app = app
        self.policy = policy or DisarmPolicy()
        self.service = service or _get_default_service()
        self.block_on_findings = block_on_findings
        self.strict_unsupported = strict_unsupported
        self.max_body_bytes = max_body_bytes
        self.header_prefix = header_prefix.lower()

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http" or scope.get("method", "").upper() not in {"POST", "PUT", "PATCH"}:
            await self.app(scope, receive, send)
            return

        headers_list: list[tuple[bytes, bytes]] = list(scope.get("headers") or [])
        headers_map = {k.lower(): v for k, v in headers_list}
        content_type = headers_map.get(b"content-type", b"").decode("latin1", errors="replace")
        mime = content_type.split(";", 1)[0].strip().lower()

        # Skip JSON / form-urlencoded API calls that aren't document uploads
        if mime in {"application/json", "application/x-www-form-urlencoded"}:
            await self.app(scope, receive, send)
            return

        # Buffer full request body safely within max_body_bytes
        buf = bytearray()
        while True:
            message = await receive()
            msg_type = message.get("type")
            if msg_type == "http.disconnect":
                return
            chunk = message.get("body", b"")
            if chunk:
                if len(buf) + len(chunk) > self.max_body_bytes:
                    payload = json.dumps({"error": "upload_too_large", "max_body_bytes": self.max_body_bytes}).encode("utf-8")
                    await self._send_json(send, 413, payload)
                    return
                buf.extend(chunk)
            if not message.get("more_body", False):
                break

        raw_body = bytes(buf)
        receipts: list[DisarmReceipt] = []
        new_body = raw_body

        if mime == "multipart/form-data":
            boundary = _extract_boundary(content_type)
            if boundary is not None:
                new_body, receipts = _disarm_multipart_body(
                    raw_body,
                    boundary,
                    policy=self.policy,
                    service=self.service,
                    strict_unsupported=self.strict_unsupported,
                )
        elif raw_body:
            filename = headers_map.get(b"x-filename", b"").decode("utf-8", errors="replace").strip()
            if not filename:
                cd = headers_map.get(b"content-disposition", b"")
                filename = _extract_filename(cd) or ""
            if not filename and mime in _CONTENT_TYPE_TO_EXT:
                filename = f"upload{_CONTENT_TYPE_TO_EXT[mime]}"
            res = disarm_upload(
                filename,
                raw_body,
                policy=self.policy,
                service=self.service,
                strict_unsupported=self.strict_unsupported,
            )
            receipts.append(res.receipt)
            new_body = res.output_bytes

        total_findings = sum(len(r.findings) for r in receipts)
        any_modified = any(r.modified for r in receipts)

        if self.block_on_findings and total_findings > 0:
            err_payload = json.dumps(
                {
                    "error": "hidden_prompt_injection_detected",
                    "finding_count": total_findings,
                    "receipts": [r.to_dict() for r in receipts],
                },
                ensure_ascii=False,
            ).encode("utf-8")
            await self._send_json(send, 422, err_payload)
            return

        # Rebuild headers with accurate Content-Length
        updated_headers = [(k, v) for k, v in headers_list if k.lower() != b"content-length"]
        updated_headers.append((b"content-length", str(len(new_body)).encode("ascii")))

        new_scope = dict(scope)
        new_scope["headers"] = updated_headers
        new_scope["docdisarm_receipts"] = receipts

        sent_body = False

        async def _replay_receive() -> dict[str, Any]:
            nonlocal sent_body
            if not sent_body:
                sent_body = True
                return {"type": "http.request", "body": new_body, "more_body": False}
            return {"type": "http.disconnect"}

        async def _wrapped_send(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                resp_headers = list(message.get("headers") or [])
                resp_headers.append(
                    (f"{self.header_prefix}findings".encode("latin1"), str(total_findings).encode("ascii"))
                )
                resp_headers.append(
                    (
                        f"{self.header_prefix}disarmed".encode("latin1"),
                        b"true" if any_modified else b"false",
                    )
                )
                message = dict(message)
                message["headers"] = resp_headers
            await send(message)

        await self.app(new_scope, _replay_receive, _wrapped_send)

    @staticmethod
    async def _send_json(
        send: Callable[[dict[str, Any]], Awaitable[None]],
        status: int,
        payload: bytes,
    ) -> None:
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(payload)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": payload, "more_body": False})
