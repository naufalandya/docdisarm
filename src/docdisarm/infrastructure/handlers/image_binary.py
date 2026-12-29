from __future__ import annotations

import io
import struct
import zlib
from pathlib import Path

from docdisarm.domain.models import DisarmPolicy, Finding, Severity, VectorCategory
from docdisarm.domain.unicode_vectors import preview_text

_PNG_SIG = b"\x89PNG\r\n\x1a\n"
_PNG_METADATA_CHUNKS = frozenset({b"tEXt", b"zTXt", b"iTXt", b"eXIf"})

_JPEG_SOI = b"\xff\xd8"
_JPEG_METADATA_MARKERS = {
    0xE1: "APP1 (EXIF/XMP)",
    0xED: "APP13 (IPTC)",
    0xFE: "COM (Comment)",
}
# Markers without a 2-byte length field
_JPEG_STANDALONE_MARKERS = frozenset({0x01, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9})


def _decode_png_text_chunk(ctype: bytes, payload: bytes) -> str:
    try:
        if ctype == b"tEXt":
            parts = payload.split(b"\x00", 1)
            if len(parts) == 2:
                return f"{parts[0].decode('latin1')}: {parts[1].decode('latin1', errors='replace')}"
            return payload.decode("latin1", errors="replace")
        if ctype == b"zTXt":
            parts = payload.split(b"\x00", 1)
            if len(parts) == 2 and len(parts[1]) >= 2:
                key = parts[0].decode("latin1", errors="replace")
                raw = zlib.decompress(parts[1][1:])
                return f"{key}: {raw.decode('utf-8', errors='replace')}"
        if ctype == b"iTXt":
            parts = payload.split(b"\x00", 5)
            key = parts[0].decode("latin1", errors="replace")
            if len(parts) >= 6:
                comp_flag = parts[1][:1]
                text_bytes = zlib.decompress(parts[5]) if comp_flag == b"\x01" else parts[5]
                return f"{key}: {text_bytes.decode('utf-8', errors='replace')}"
        return payload.decode("utf-8", errors="replace")
    except Exception:
        return f"<{len(payload)} bytes binary metadata>"


def _reencode_with_pillow(data: bytes, fmt: str, quality: int) -> bytes:
    from PIL import Image

    with Image.open(io.BytesIO(data)) as img:
        buf = io.BytesIO()
        if fmt == "jpeg":
            rgb = img.convert("RGB")
            rgb.save(buf, format="JPEG", quality=quality, optimize=True)
        elif fmt == "webp":
            img.save(buf, format="WEBP", quality=quality)
        else:
            img.save(buf, format="PNG", optimize=True)
        return buf.getvalue()


class PngHandler:
    """Raw binary PNG chunk auditor and CDR reconstructor (zero third-party deps by default)."""

    @property
    def format_name(self) -> str:
        return "png"

    @property
    def extensions(self) -> tuple[str, ...]:
        return (".png",)

    def sniff(self, data: bytes, filename: str = "") -> bool:
        return data.startswith(_PNG_SIG)

    def _process(
        self,
        data: bytes,
        policy: DisarmPolicy,
        *,
        disarm_mode: bool,
    ) -> tuple[bytes, list[Finding], list[str]]:
        if not data.startswith(_PNG_SIG):
            raise ValueError("Invalid PNG signature")

        findings: list[Finding] = []
        actions: list[str] = []
        kept_chunks = bytearray(_PNG_SIG)
        pos = len(_PNG_SIG)
        saw_iend = False
        stripped_meta = 0

        while pos + 8 <= len(data):
            length = struct.unpack(">I", data[pos : pos + 4])[0]
            ctype = data[pos + 4 : pos + 8]
            chunk_end = pos + 12 + length
            if chunk_end > len(data):
                break
            payload = data[pos + 8 : pos + 8 + length]
            raw_chunk = data[pos:chunk_end]
            pos = chunk_end

            if ctype in _PNG_METADATA_CHUNKS and policy.strip_metadata:
                stripped_meta += 1
                decoded = _decode_png_text_chunk(ctype, payload)
                findings.append(
                    Finding(
                        rule_id="CDR-PNG-001",
                        category=VectorCategory.METADATA_PAYLOAD,
                        severity=Severity.HIGH,
                        format_name="png",
                        location=f"chunk:{ctype.decode('ascii')}[{stripped_meta}]",
                        summary=f"PNG metadata chunk {ctype.decode('ascii')} ({length} bytes)",
                        payload_preview=preview_text(decoded, policy.max_preview_chars),
                        disarmed=disarm_mode,
                        details={"chunk_type": ctype.decode("ascii"), "bytes": length},
                    )
                )
                continue

            kept_chunks.extend(raw_chunk)
            if ctype == b"IEND":
                saw_iend = True
                break

        # Trailing polyglot / hidden payload bytes appended after IEND
        if saw_iend and pos < len(data):
            trailing = data[pos:]
            findings.append(
                Finding(
                    rule_id="CDR-PNG-002",
                    category=VectorCategory.TRAILING_POLYGLOT,
                    severity=Severity.CRITICAL,
                    format_name="png",
                    location=f"post-IEND@{pos}",
                    summary=f"Hidden trailing data after PNG IEND ({len(trailing)} bytes)",
                    payload_preview=preview_text(trailing.decode("utf-8", errors="replace"), policy.max_preview_chars),
                    disarmed=disarm_mode,
                    details={"trailing_bytes": len(trailing)},
                )
            )
            if disarm_mode:
                actions.append(f"Truncated {len(trailing)} trailing polyglot byte(s) after PNG IEND")

        if not disarm_mode:
            return data, findings, actions

        if stripped_meta:
            actions.append(f"Stripped {stripped_meta} PNG text/EXIF metadata chunk(s)")

        out_bytes = bytes(kept_chunks)
        if policy.reencode_images:
            out_bytes = _reencode_with_pillow(out_bytes, "png", policy.image_reencode_quality)
            actions.append("Re-encoded PNG pixels via Pillow (anti-perturbation pass)")
        return out_bytes, findings, actions

    def scan(self, data: bytes, policy: DisarmPolicy) -> list[Finding]:
        _, findings, _ = self._process(data, policy, disarm_mode=False)
        return findings

    def disarm(self, data: bytes, policy: DisarmPolicy) -> tuple[bytes, list[Finding], list[str]]:
        return self._process(data, policy, disarm_mode=True)


class JpegHandler:
    """Raw binary JPEG segment auditor and CDR reconstructor (EXIF/XMP/IPTC/COM + post-EOI)."""

    @property
    def format_name(self) -> str:
        return "jpeg"

    @property
    def extensions(self) -> tuple[str, ...]:
        return (".jpg", ".jpeg")

    def sniff(self, data: bytes, filename: str = "") -> bool:
        return data.startswith(_JPEG_SOI)

    def _process(
        self,
        data: bytes,
        policy: DisarmPolicy,
        *,
        disarm_mode: bool,
    ) -> tuple[bytes, list[Finding], list[str]]:
        if not data.startswith(_JPEG_SOI):
            raise ValueError("Invalid JPEG signature")

        findings: list[Finding] = []
        actions: list[str] = []
        out = bytearray(_JPEG_SOI)
        pos = 2
        n = len(data)
        stripped_segments = 0
        eoi_pos: int | None = None

        while pos < n:
            if data[pos] != 0xFF:
                out.extend(data[pos:])
                break
            while pos < n and data[pos] == 0xFF:
                pos += 1
            if pos >= n:
                break
            marker = data[pos]
            pos += 1

            if marker == 0xD9:  # EOI
                out.extend(b"\xff\xd9")
                eoi_pos = pos
                break
            if marker in _JPEG_STANDALONE_MARKERS:
                out.extend(bytes([0xFF, marker]))
                continue
            if pos + 2 > n:
                break

            seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
            seg_end = pos + seg_len
            if seg_len < 2 or seg_end > n:
                out.extend(bytes([0xFF, marker]))
                out.extend(data[pos:])
                break
            payload = data[pos + 2 : seg_end]

            if marker == 0xDA:  # Start of Scan (entropy-coded image data follows until EOI)
                out.extend(bytes([0xFF, marker]))
                out.extend(data[pos:seg_end])
                # Scan forward for actual EOI marker (0xFF 0xD9 not byte-stuffed 0xFF 0x00)
                scan_p = seg_end
                while scan_p < n - 1:
                    if data[scan_p] == 0xFF:
                        nxt = data[scan_p + 1]
                        if nxt == 0xD9:
                            out.extend(data[seg_end : scan_p + 2])
                            eoi_pos = scan_p + 2
                            pos = eoi_pos
                            break
                        if nxt == 0x00 or (0xD0 <= nxt <= 0xD7):
                            scan_p += 2
                            continue
                    scan_p += 1
                else:
                    out.extend(data[seg_end:])
                    pos = n
                break

            if marker in _JPEG_METADATA_MARKERS and policy.strip_metadata:
                stripped_segments += 1
                label = _JPEG_METADATA_MARKERS[marker]
                findings.append(
                    Finding(
                        rule_id="CDR-JPG-001",
                        category=VectorCategory.METADATA_PAYLOAD,
                        severity=Severity.HIGH,
                        format_name="jpeg",
                        location=f"marker:0xFF{marker:02X}[{stripped_segments}]",
                        summary=f"JPEG {label} metadata segment ({len(payload)} bytes)",
                        payload_preview=preview_text(
                            payload.decode("utf-8", errors="replace"), policy.max_preview_chars
                        ),
                        disarmed=disarm_mode,
                        details={"marker": f"0xFF{marker:02X}", "bytes": len(payload)},
                    )
                )
            else:
                out.extend(bytes([0xFF, marker]))
                out.extend(data[pos:seg_end])

            pos = seg_end

        if eoi_pos is not None and eoi_pos < n:
            trailing = data[eoi_pos:]
            findings.append(
                Finding(
                    rule_id="CDR-JPG-002",
                    category=VectorCategory.TRAILING_POLYGLOT,
                    severity=Severity.CRITICAL,
                    format_name="jpeg",
                    location=f"post-EOI@{eoi_pos}",
                    summary=f"Hidden trailing payload after JPEG EOI ({len(trailing)} bytes)",
                    payload_preview=preview_text(
                        trailing.decode("utf-8", errors="replace"), policy.max_preview_chars
                    ),
                    disarmed=disarm_mode,
                    details={"trailing_bytes": len(trailing)},
                )
            )
            if disarm_mode:
                actions.append(f"Truncated {len(trailing)} trailing byte(s) after JPEG EOI")

        if not disarm_mode:
            return data, findings, actions

        if stripped_segments:
            actions.append(f"Stripped {stripped_segments} JPEG EXIF/XMP/IPTC/COM segment(s)")

        out_bytes = bytes(out)
        if policy.reencode_images:
            out_bytes = _reencode_with_pillow(out_bytes, "jpeg", policy.image_reencode_quality)
            actions.append(f"Re-encoded JPEG pixels via Pillow (q={policy.image_reencode_quality})")
        return out_bytes, findings, actions

    def scan(self, data: bytes, policy: DisarmPolicy) -> list[Finding]:
        _, findings, _ = self._process(data, policy, disarm_mode=False)
        return findings

    def disarm(self, data: bytes, policy: DisarmPolicy) -> tuple[bytes, list[Finding], list[str]]:
        return self._process(data, policy, disarm_mode=True)


_WEBP_METADATA_CHUNKS = frozenset({b"EXIF", b"XMP "})
_VP8X_EXIF_FLAG = 0x08
_VP8X_XMP_FLAG = 0x04


class WebpHandler:
    """Raw binary WebP RIFF chunk auditor and CDR reconstructor (zero third-party deps by default)."""

    @property
    def format_name(self) -> str:
        return "webp"

    @property
    def extensions(self) -> tuple[str, ...]:
        return (".webp",)

    def sniff(self, data: bytes, filename: str = "") -> bool:
        return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"

    def _process(
        self,
        data: bytes,
        policy: DisarmPolicy,
        *,
        disarm_mode: bool,
    ) -> tuple[bytes, list[Finding], list[str]]:
        if not self.sniff(data):
            raise ValueError("Invalid WebP RIFF signature")

        riff_size = struct.unpack("<I", data[4:8])[0]
        riff_end = min(len(data), 8 + riff_size)
        findings: list[Finding] = []
        actions: list[str] = []

        kept_chunks: list[tuple[bytes, bytes]] = []
        stripped_types: set[bytes] = set()
        stripped_meta = 0
        pos = 12

        while pos + 8 <= riff_end:
            fourcc = data[pos : pos + 4]
            chunk_size = struct.unpack("<I", data[pos + 4 : pos + 8])[0]
            payload_start = pos + 8
            payload_end = payload_start + chunk_size
            if payload_end > riff_end:
                break
            payload = data[payload_start:payload_end]
            pad = chunk_size & 1
            pos = payload_end + pad

            if fourcc in _WEBP_METADATA_CHUNKS and policy.strip_metadata:
                stripped_meta += 1
                stripped_types.add(fourcc)
                chunk_label = fourcc.decode("ascii").strip()
                findings.append(
                    Finding(
                        rule_id="CDR-WEBP-001",
                        category=VectorCategory.METADATA_PAYLOAD,
                        severity=Severity.HIGH,
                        format_name="webp",
                        location=f"chunk:{chunk_label}[{stripped_meta}]",
                        summary=f"WebP {chunk_label} metadata chunk ({chunk_size} bytes)",
                        payload_preview=preview_text(
                            payload.decode("utf-8", errors="replace"), policy.max_preview_chars
                        ),
                        disarmed=disarm_mode,
                        details={"chunk_type": chunk_label, "bytes": chunk_size},
                    )
                )
                continue

            kept_chunks.append((fourcc, payload))

        # Trailing polyglot bytes appended past declared RIFF container size
        declared_end = 8 + riff_size
        if declared_end < len(data):
            trailing = data[declared_end:]
            findings.append(
                Finding(
                    rule_id="CDR-WEBP-002",
                    category=VectorCategory.TRAILING_POLYGLOT,
                    severity=Severity.CRITICAL,
                    format_name="webp",
                    location=f"post-RIFF@{declared_end}",
                    summary=f"Hidden trailing payload after WebP RIFF container ({len(trailing)} bytes)",
                    payload_preview=preview_text(
                        trailing.decode("utf-8", errors="replace"), policy.max_preview_chars
                    ),
                    disarmed=disarm_mode,
                    details={"trailing_bytes": len(trailing)},
                )
            )
            if disarm_mode:
                actions.append(f"Truncated {len(trailing)} trailing polyglot byte(s) after WebP RIFF end")

        if not disarm_mode:
            return data, findings, actions

        if stripped_meta:
            actions.append(f"Stripped {stripped_meta} WebP EXIF/XMP metadata chunk(s)")

        # Reconstruct RIFF chunks, updating VP8X feature flags cleanly if metadata chunks were stripped
        rebuilt_body = bytearray(b"WEBP")
        for fourcc, payload in kept_chunks:
            if fourcc == b"VP8X" and len(payload) >= 1 and stripped_types:
                flags = payload[0]
                if b"EXIF" in stripped_types:
                    flags &= ~_VP8X_EXIF_FLAG
                if b"XMP " in stripped_types:
                    flags &= ~_VP8X_XMP_FLAG
                payload = bytes([flags]) + payload[1:]
            rebuilt_body.extend(fourcc)
            rebuilt_body.extend(struct.pack("<I", len(payload)))
            rebuilt_body.extend(payload)
            if len(payload) & 1:
                rebuilt_body.append(0)

        out_bytes = b"RIFF" + struct.pack("<I", len(rebuilt_body)) + bytes(rebuilt_body)
        if policy.reencode_images:
            out_bytes = _reencode_with_pillow(out_bytes, "webp", policy.image_reencode_quality)
            actions.append(f"Re-encoded WebP pixels via Pillow (q={policy.image_reencode_quality})")
        return out_bytes, findings, actions

    def scan(self, data: bytes, policy: DisarmPolicy) -> list[Finding]:
        _, findings, _ = self._process(data, policy, disarm_mode=False)
        return findings

    def disarm(self, data: bytes, policy: DisarmPolicy) -> tuple[bytes, list[Finding], list[str]]:
        return self._process(data, policy, disarm_mode=True)
