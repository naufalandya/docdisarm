from __future__ import annotations

from docdisarm.domain.models import ScanResult


class TextReporter:
    """Human-readable terminal output for `docdisarm scan`."""

    def render(self, results: list[ScanResult]) -> str:
        lines: list[str] = []
        total_findings = 0
        flagged_files = 0

        for res in results:
            status = "CLEAN" if res.is_clean else f"FLAGGED ({len(res.findings)})"
            lines.append(
                f"[{status}] {res.source_name} ({res.format_name}, {res.size_bytes} B, {res.duration_ms:.2f} ms)"
            )
            if not res.is_clean:
                flagged_files += 1
                total_findings += len(res.findings)
                for f in res.findings:
                    preview = f" | payload: {f.payload_preview!r}" if f.payload_preview else ""
                    lines.append(
                        f"  - [{f.severity.value.upper()}] {f.rule_id} ({f.location}): {f.summary}{preview}"
                    )

        lines.append("")
        lines.append(
            f"Summary: {len(results)} file(s) scanned, {flagged_files} flagged, {total_findings} finding(s)."
        )
        return "\n".join(lines)
