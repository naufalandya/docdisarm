from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from docdisarm.application.service import DisarmService
from docdisarm.domain.models import DisarmPolicy
from docdisarm.infrastructure.handlers import build_default_registry
from docdisarm.infrastructure.reporters import JsonReporter, SarifReporter, TextReporter


def _build_policy(args: argparse.Namespace) -> DisarmPolicy:
    return DisarmPolicy(
        min_font_size_pt=getattr(args, "min_font_pt", 1.5),
        min_contrast_ratio=getattr(args, "min_contrast", 1.35),
        strip_metadata=not getattr(args, "keep_metadata", False),
        strip_comments=not getattr(args, "keep_comments", False),
        strip_speaker_notes=not getattr(args, "keep_notes", False),
        strip_hidden_sheets=not getattr(args, "keep_hidden_sheets", False),
        reencode_images=getattr(args, "reencode_images", False),
    )


def _add_policy_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--min-font-pt", type=float, default=1.5, help="Flag text smaller than N pt (default: 1.5)")
    parser.add_argument("--min-contrast", type=float, default=1.35, help="Flag WCAG contrast below ratio (default: 1.35)")
    parser.add_argument("--keep-metadata", action="store_true", help="Do not flag/strip document/image metadata")
    parser.add_argument("--keep-comments", action="store_true", help="Do not flag/strip comments and annotations")
    parser.add_argument("--keep-notes", action="store_true", help="Do not flag/strip PPTX speaker notes")
    parser.add_argument("--keep-hidden-sheets", action="store_true", help="Do not flag/strip hidden XLSX sheets")
    parser.add_argument("--reencode-images", action="store_true", help="Re-encode PNG/JPEG pixels via Pillow (anti-perturbation)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="docdisarm",
        description="Deterministic Content Disarm & Reconstruction (AI-CDR) for RAG and VLM pipelines.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Inspect a file or directory for hidden prompt-injection channels")
    p_scan.add_argument("target", help="File or directory path to scan")
    p_scan.add_argument("--format", choices=["text", "json", "sarif"], default="text", dest="out_format")
    p_scan.add_argument("--output", "-o", help="Write report to file instead of stdout")
    p_scan.add_argument("--no-recursive", action="store_true", help="Do not recurse subdirectories")
    _add_policy_flags(p_scan)

    p_disarm = sub.add_parser("disarm", help="Reconstruct a clean, safe copy of an input file or directory")
    p_disarm.add_argument("input", help="Input file or directory path")
    p_disarm.add_argument("-o", "--output", required=True, help="Output file or directory path")
    p_disarm.add_argument("--receipt", help="Optional path to write JSON provenance receipt(s)")
    p_disarm.add_argument("--no-recursive", action="store_true", help="Do not recurse subdirectories (directory mode)")
    _add_policy_flags(p_disarm)

    p_diff = sub.add_parser("diff", help="Verify hidden channels removed between original and disarmed file")
    p_diff.add_argument("original", help="Original input file")
    p_diff.add_argument("disarmed", help="Reconstructed output file")
    p_diff.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON diff summary")
    _add_policy_flags(p_diff)

    sub.add_parser("formats", help="List supported formats and file extensions")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    service = DisarmService(build_default_registry())

    if args.command == "formats":
        for h in service.registry.list_handlers():
            print(f"{h.format_name:10s}  {', '.join(h.extensions)}")
        return 0

    policy = _build_policy(args)

    if args.command == "scan":
        results = service.scan_path(args.target, policy=policy, recursive=not args.no_recursive)
        reporter = {
            "text": TextReporter(),
            "json": JsonReporter(),
            "sarif": SarifReporter(),
        }[args.out_format]
        rendered = reporter.render(results)
        if args.output:
            Path(args.output).write_text(rendered, encoding="utf-8")
        else:
            print(rendered)
        any_findings = any(not r.is_clean for r in results)
        return 2 if any_findings else 0

    if args.command == "disarm":
        in_path = Path(args.input)
        if in_path.is_dir():
            receipts = service.disarm_directory(
                in_path,
                args.output,
                policy=policy,
                recursive=not args.no_recursive,
            )
            if args.receipt:
                receipt_json = json.dumps([r.to_dict() for r in receipts], indent=2, ensure_ascii=False)
                Path(args.receipt).write_text(receipt_json, encoding="utf-8")
            total_findings = sum(len(r.findings) for r in receipts)
            modified_count = sum(1 for r in receipts if r.modified)
            print(
                f"Disarmed directory {in_path} -> {args.output} "
                f"({len(receipts)} file(s), {modified_count} modified, {total_findings} finding(s))"
            )
            return 0

        receipt = service.disarm_file(args.input, args.output, policy=policy)
        receipt_json = json.dumps(receipt.to_dict(), indent=2, ensure_ascii=False)
        if args.receipt:
            Path(args.receipt).write_text(receipt_json, encoding="utf-8")
        print(
            f"Disarmed {receipt.source_name} -> {args.output} "
            f"({len(receipt.findings)} finding(s), {receipt.input_bytes} -> {receipt.output_bytes} B, "
            f"{receipt.duration_ms:.2f} ms)"
        )
        for act in receipt.actions_taken:
            print(f"  * {act}")
        return 0

    if args.command == "diff":
        diff = service.diff_files(args.original, args.disarmed, policy=policy)
        if args.as_json:
            print(json.dumps(diff.to_dict(), indent=2, ensure_ascii=False))
        else:
            verdict = "FULLY DISARMED" if diff.fully_disarmed else f"REMAINING ({len(diff.remaining_findings)})"
            print(
                f"[{verdict}] {diff.original_name} ({len(diff.original_findings)} findings) -> "
                f"{diff.disarmed_name} ({len(diff.remaining_findings)} remaining)"
            )
        return 0 if diff.fully_disarmed else 2

    return 1


if __name__ == "__main__":
    sys.exit(main())
