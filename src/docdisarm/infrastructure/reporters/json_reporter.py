from __future__ import annotations

import json

from docdisarm.domain.models import ScanResult


class JsonReporter:
    """Structured JSON reporter for pipelines and programmatic consumers."""

    def __init__(self, *, indent: int = 2) -> None:
        self._indent = indent

    def render(self, results: list[ScanResult]) -> str:
        payload = {
            "tool": "docdisarm",
            "version": "0.1.0",
            "files_scanned": len(results),
            "files_flagged": sum(1 for r in results if not r.is_clean),
            "total_findings": sum(len(r.findings) for r in results),
            "results": [r.to_dict() for r in results],
        }
        return json.dumps(payload, indent=self._indent, ensure_ascii=False)
