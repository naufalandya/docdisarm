from __future__ import annotations

import io
import re
import zipfile
from xml.etree import ElementTree as ET

from docdisarm.domain.models import DisarmPolicy

_DOCTYPE_RE = re.compile(rb"<!\s*(DOCTYPE|ENTITY)\b", re.IGNORECASE)


class UnsafeArchiveError(ValueError):
    """Raised when a ZIP/OOXML container fails zip-bomb or path-traversal safety checks."""


class UnsafeXmlError(ValueError):
    """Raised when XML contains DOCTYPE/ENTITY declarations (XXE / Billion Laughs)."""


def validate_zip_archive(data: bytes, policy: DisarmPolicy) -> zipfile.ZipFile:
    """Open a ZIP buffer safely, enforcing entry count, total size, ratio, and path checks."""
    zf = zipfile.ZipFile(io.BytesIO(data), "r")
    infos = zf.infolist()
    if len(infos) > policy.max_archive_entries:
        zf.close()
        raise UnsafeArchiveError(
            f"Archive exceeds max entry limit ({len(infos)} > {policy.max_archive_entries})"
        )

    total_uncompressed = 0
    for info in infos:
        name = info.filename
        if name.startswith("/") or name.startswith("\\") or ".." in name.replace("\\", "/").split("/"):
            zf.close()
            raise UnsafeArchiveError(f"Unsafe archive member path: {name!r}")

        total_uncompressed += info.file_size
        if total_uncompressed > policy.max_archive_uncompressed_bytes:
            zf.close()
            raise UnsafeArchiveError(
                f"Archive uncompressed size exceeds limit ({total_uncompressed} bytes)"
            )
        if info.compress_size > 0:
            ratio = info.file_size / info.compress_size
            if ratio > policy.max_compression_ratio and info.file_size > 1_048_576:
                zf.close()
                raise UnsafeArchiveError(
                    f"Suspicious zip compression ratio ({ratio:.1f}x) on member {name!r}"
                )
    return zf


def safe_parse_xml(raw: bytes) -> ET.Element:
    """Parse XML rejecting DOCTYPE/ENTITY declarations to block XXE & entity expansion."""
    if _DOCTYPE_RE.search(raw[:4096]):
        raise UnsafeXmlError("Rejected XML containing DOCTYPE or ENTITY declaration")
    return ET.fromstring(raw)
