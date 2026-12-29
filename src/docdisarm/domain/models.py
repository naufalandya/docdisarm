from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class VectorCategory(str, Enum):
    INVISIBLE_TEXT = "invisible_text"
    LOW_CONTRAST_TEXT = "low_contrast_text"
    MICRO_FONT_TEXT = "micro_font_text"
    OFF_CANVAS_CONTENT = "off_canvas_content"
    HIDDEN_STRUCTURE = "hidden_structure"
    METADATA_PAYLOAD = "metadata_payload"
    TRAILING_POLYGLOT = "trailing_polyglot"
    UNICODE_STEGO = "unicode_stego"
    ACTIVE_SCRIPT = "active_script"
    EMBEDDED_OBJECT = "embedded_object"
    COMMENT_OR_ANNOTATION = "comment_or_annotation"


@dataclass(frozen=True)
class Finding:
    """Single deterministic hidden-content or steganography finding."""

    rule_id: str
    category: VectorCategory
    severity: Severity
    format_name: str
    location: str
    summary: str
    payload_preview: str = ""
    disarmed: bool = False
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "category": self.category.value,
            "severity": self.severity.value,
            "format": self.format_name,
            "location": self.location,
            "summary": self.summary,
            "payload_preview": self.payload_preview,
            "disarmed": self.disarmed,
            "details": dict(self.details),
        }


@dataclass(frozen=True)
class DisarmPolicy:
    """Configurable thresholds and strictness switches for scanning & disarming."""

    min_font_size_pt: float = 1.5
    min_contrast_ratio: float = 1.35
    strip_metadata: bool = True
    strip_comments: bool = True
    strip_speaker_notes: bool = True
    strip_hidden_sheets: bool = True
    strip_tracked_changes: bool = True
    strip_tracked_insertions: bool = False
    strip_unicode_stego: bool = True
    reencode_images: bool = False
    image_reencode_quality: int = 92
    max_preview_chars: int = 140
    max_archive_uncompressed_bytes: int = 100 * 1024 * 1024  # 100 MiB zip-bomb guard
    max_archive_entries: int = 4096
    max_compression_ratio: float = 100.0


@dataclass(frozen=True)
class ScanResult:
    """Result of non-destructive hidden-channel inspection."""

    source_name: str
    format_name: str
    sha256: str
    size_bytes: int
    findings: tuple[Finding, ...]
    duration_ms: float

    @property
    def is_clean(self) -> bool:
        return len(self.findings) == 0

    @property
    def highest_severity(self) -> Severity | None:
        if not self.findings:
            return None
        order = {
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }
        return max((f.severity for f in self.findings), key=lambda s: order[s])

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_name": self.source_name,
            "format": self.format_name,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "clean": self.is_clean,
            "finding_count": len(self.findings),
            "highest_severity": self.highest_severity.value if self.highest_severity else None,
            "duration_ms": round(self.duration_ms, 3),
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(frozen=True)
class DisarmReceipt:
    """Cryptographic provenance record of a Content Disarm & Reconstruction pass."""

    source_name: str
    format_name: str
    input_sha256: str
    output_sha256: str
    input_bytes: int
    output_bytes: int
    findings: tuple[Finding, ...]
    actions_taken: tuple[str, ...]
    duration_ms: float

    @property
    def modified(self) -> bool:
        return self.input_sha256 != self.output_sha256

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_name": self.source_name,
            "format": self.format_name,
            "input_sha256": self.input_sha256,
            "output_sha256": self.output_sha256,
            "input_bytes": self.input_bytes,
            "output_bytes": self.output_bytes,
            "modified": self.modified,
            "finding_count": len(self.findings),
            "actions_taken": list(self.actions_taken),
            "duration_ms": round(self.duration_ms, 3),
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(frozen=True)
class DisarmResult:
    """Reconstructed safe payload paired with its auditable receipt."""

    output_bytes: bytes
    receipt: DisarmReceipt


@dataclass(frozen=True)
class DiffSummary:
    """Comparison between original input and reconstructed output."""

    original_name: str
    disarmed_name: str
    format_name: str
    original_findings: tuple[Finding, ...]
    remaining_findings: tuple[Finding, ...]
    original_sha256: str
    disarmed_sha256: str

    @property
    def fully_disarmed(self) -> bool:
        return len(self.remaining_findings) == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "original_name": self.original_name,
            "disarmed_name": self.disarmed_name,
            "format": self.format_name,
            "fully_disarmed": self.fully_disarmed,
            "original_finding_count": len(self.original_findings),
            "remaining_finding_count": len(self.remaining_findings),
            "original_sha256": self.original_sha256,
            "disarmed_sha256": self.disarmed_sha256,
            "removed_findings": [f.to_dict() for f in self.original_findings],
            "remaining_findings": [f.to_dict() for f in self.remaining_findings],
        }
