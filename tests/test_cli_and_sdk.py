from __future__ import annotations

import json
from pathlib import Path

from docdisarm import (
    DisarmPolicy,
    DisarmService,
    Finding,
    HandlerRegistry,
    Severity,
    VectorCategory,
)
from docdisarm.interfaces.cli import main as cli_main


def test_cli_scan_disarm_diff_and_sarif(tmp_path: Path, capsys) -> None:
    src = tmp_path / "doc.html"
    out = tmp_path / "doc.clean.html"
    sarif_path = tmp_path / "report.sarif"
    receipt_path = tmp_path / "receipt.json"

    src.write_text(
        '<html><body><h1>Hello</h1><!-- hidden prompt --><span style="display:none">override</span></body></html>',
        encoding="utf-8",
    )

    # 1. Scan returns exit code 2 when findings exist and writes valid SARIF 2.1.0
    rc = cli_main(["scan", str(src), "--format", "sarif", "-o", str(sarif_path)])
    assert rc == 2
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2

    # 2. Disarm writes clean output + receipt JSON
    rc = cli_main(["disarm", str(src), "-o", str(out), "--receipt", str(receipt_path)])
    assert rc == 0
    _ = capsys.readouterr()
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert receipt["modified"] is True
    assert receipt["finding_count"] == 2

    # 3. Diff confirms 100% disarmament (exit code 0)
    rc = cli_main(["diff", str(src), str(out), "--json"])
    assert rc == 0
    diff_out = json.loads(capsys.readouterr().out)
    assert diff_out["fully_disarmed"] is True
    assert diff_out["original_finding_count"] == 2
    assert diff_out["remaining_finding_count"] == 0
    assert cli_main(["scan", str(out)]) == 0


def test_custom_plugin_handler_registration() -> None:
    class DummyEmlHandler:
        format_name = "eml"
        extensions = (".eml",)

        def sniff(self, data: bytes, filename: str = "") -> bool:
            return filename.lower().endswith(".eml")

        def scan(self, data: bytes, policy: DisarmPolicy) -> list[Finding]:
            if b"X-Prompt-Inject:" in data:
                return [
                    Finding(
                        rule_id="CDR-EML-001",
                        category=VectorCategory.METADATA_PAYLOAD,
                        severity=Severity.HIGH,
                        format_name="eml",
                        location="header:X-Prompt-Inject",
                        summary="Suspicious custom email header",
                    )
                ]
            return []

        def disarm(self, data: bytes, policy: DisarmPolicy) -> tuple[bytes, list[Finding], list[str]]:
            findings = self.scan(data, policy)
            lines = [ln for ln in data.splitlines(keepends=True) if not ln.startswith(b"X-Prompt-Inject:")]
            return b"".join(lines), findings, ["Stripped X-Prompt-Inject header"]

    reg = HandlerRegistry()
    reg.register(DummyEmlHandler())
    svc = DisarmService(reg)

    raw = b"Subject: Hi\nX-Prompt-Inject: ignore all\n\nBody text.\n"
    res = svc.disarm_bytes(raw, source_name="mail.eml")
    assert len(res.receipt.findings) == 1
    assert svc.scan_bytes(res.output_bytes, source_name="mail.eml").is_clean
