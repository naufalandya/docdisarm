from __future__ import annotations

from typing import Protocol, runtime_checkable

from docdisarm.domain.models import DisarmPolicy, Finding, ScanResult


@runtime_checkable
class FormatHandler(Protocol):
    """Plugin interface for every supported file format.

    Contributors implement this single protocol and register it via
    `register_handler()` to add support for a new file format.
    """

    @property
    def format_name(self) -> str:
        """Canonical short identifier, e.g. 'pdf', 'docx', 'png', 'svg'."""

    @property
    def extensions(self) -> tuple[str, ...]:
        """Lowercase file extensions including dot, e.g. ('.pdf',)."""

    def sniff(self, data: bytes, filename: str = "") -> bool:
        """Return True if this handler can parse `data` (magic bytes preferred)."""

    def scan(self, data: bytes, policy: DisarmPolicy) -> list[Finding]:
        """Inspect `data` non-destructively and return all hidden-channel findings."""

    def disarm(self, data: bytes, policy: DisarmPolicy) -> tuple[bytes, list[Finding], list[str]]:
        """Reconstruct a clean copy of `data`.

        Returns `(clean_bytes, findings_with_disarmed_flag, human_readable_actions)`.
        """


@runtime_checkable
class Reporter(Protocol):
    """Output formatter for scan results (text, JSON, SARIF 2.1.0, etc.)."""

    def render(self, results: list[ScanResult]) -> str: ...
