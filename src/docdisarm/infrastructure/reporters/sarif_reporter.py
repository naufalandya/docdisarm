from __future__ import annotations

import json
from typing import Any

from docdisarm.domain.models import ScanResult, Severity

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}


class SarifReporter:
    """SARIF 2.1.0 reporter compatible with GitHub Code Scanning and CI gates."""

    def render(self, results: list[ScanResult]) -> str:
        rules_by_id: dict[str, dict[str, Any]] = {}
        sarif_results: list[dict[str, Any]] = []

        for scan in results:
            for f in scan.findings:
                if f.rule_id not in rules_by_id:
                    rules_by_id[f.rule_id] = {
                        "id": f.rule_id,
                        "name": f.category.value,
                        "shortDescription": {"text": f.summary},
                        "properties": {"category": f.category.value, "severity": f.severity.value},
                    }
                msg = f"{f.summary} (at {f.location})"
                if f.payload_preview:
                    msg += f" — preview: {f.payload_preview}"
                sarif_results.append(
                    {
                        "ruleId": f.rule_id,
                        "level": _SARIF_LEVEL[f.severity],
                        "message": {"text": msg},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": scan.source_name.replace("\\", "/")},
                                }
                            }
                        ],
                        "properties": {
                            "format": f.format_name,
                            "category": f.category.value,
                            "location": f.location,
                            "sha256": scan.sha256,
                        },
                    }
                )

        sarif_doc = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "docdisarm",
                            "version": "0.1.0",
                            "informationUri": "https://github.com/naufalandya/docdisarm",
                            "rules": list(rules_by_id.values()),
                        }
                    },
                    "results": sarif_results,
                }
            ],
        }
        return json.dumps(sarif_doc, indent=2, ensure_ascii=False)
