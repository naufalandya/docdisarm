from __future__ import annotations

import hashlib
import time
from pathlib import Path

from docdisarm.application.registry import HandlerRegistry
from docdisarm.domain.models import (
    DiffSummary,
    DisarmPolicy,
    DisarmReceipt,
    DisarmResult,
    ScanResult,
)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class DisarmService:
    """Application use cases: scan, disarm, diff, and batch directory inspection."""

    def __init__(self, registry: HandlerRegistry) -> None:
        self._registry = registry

    @property
    def registry(self) -> HandlerRegistry:
        return self._registry

    def scan_bytes(
        self,
        data: bytes,
        *,
        source_name: str = "<memory>",
        policy: DisarmPolicy | None = None,
        explicit_format: str | None = None,
    ) -> ScanResult:
        pol = policy or DisarmPolicy()
        handler = self._registry.resolve(data, source_name, explicit_format=explicit_format)
        t0 = time.perf_counter()
        findings = handler.scan(data, pol)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return ScanResult(
            source_name=source_name,
            format_name=handler.format_name,
            sha256=_sha256_hex(data),
            size_bytes=len(data),
            findings=tuple(findings),
            duration_ms=elapsed_ms,
        )

    def scan_file(
        self,
        path: str | Path,
        *,
        policy: DisarmPolicy | None = None,
        explicit_format: str | None = None,
    ) -> ScanResult:
        p = Path(path)
        data = p.read_bytes()
        return self.scan_bytes(
            data,
            source_name=str(p),
            policy=policy,
            explicit_format=explicit_format,
        )

    def scan_path(
        self,
        path: str | Path,
        *,
        policy: DisarmPolicy | None = None,
        recursive: bool = True,
    ) -> list[ScanResult]:
        p = Path(path)
        if p.is_file():
            return [self.scan_file(p, policy=policy)]

        results: list[ScanResult] = []
        supported_exts = {ext for h in self._registry.list_handlers() for ext in h.extensions}
        iterator = p.rglob("*") if recursive else p.glob("*")
        for item in sorted(iterator):
            if item.is_file() and item.suffix.lower() in supported_exts:
                results.append(self.scan_file(item, policy=policy))
        return results

    def disarm_bytes(
        self,
        data: bytes,
        *,
        source_name: str = "<memory>",
        policy: DisarmPolicy | None = None,
        explicit_format: str | None = None,
    ) -> DisarmResult:
        pol = policy or DisarmPolicy()
        handler = self._registry.resolve(data, source_name, explicit_format=explicit_format)
        t0 = time.perf_counter()
        clean_bytes, findings, actions = handler.disarm(data, pol)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        receipt = DisarmReceipt(
            source_name=source_name,
            format_name=handler.format_name,
            input_sha256=_sha256_hex(data),
            output_sha256=_sha256_hex(clean_bytes),
            input_bytes=len(data),
            output_bytes=len(clean_bytes),
            findings=tuple(findings),
            actions_taken=tuple(actions),
            duration_ms=elapsed_ms,
        )
        return DisarmResult(output_bytes=clean_bytes, receipt=receipt)

    def disarm_file(
        self,
        input_path: str | Path,
        output_path: str | Path,
        *,
        policy: DisarmPolicy | None = None,
        explicit_format: str | None = None,
    ) -> DisarmReceipt:
        in_p = Path(input_path)
        out_p = Path(output_path)
        data = in_p.read_bytes()
        result = self.disarm_bytes(
            data,
            source_name=str(in_p),
            policy=policy,
            explicit_format=explicit_format,
        )
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(result.output_bytes)
        return result.receipt

    def disarm_directory(
        self,
        input_dir: str | Path,
        output_dir: str | Path,
        *,
        policy: DisarmPolicy | None = None,
        recursive: bool = True,
    ) -> list[DisarmReceipt]:
        """Batch-disarm all supported files in `input_dir`, preserving directory layout under `output_dir`."""
        in_root = Path(input_dir)
        out_root = Path(output_dir)
        if not in_root.is_dir():
            raise NotADirectoryError(f"Input path is not a directory: {in_root}")

        supported_exts = {ext for h in self._registry.list_handlers() for ext in h.extensions}
        iterator = in_root.rglob("*") if recursive else in_root.glob("*")
        receipts: list[DisarmReceipt] = []
        for item in sorted(iterator):
            if item.is_file() and item.suffix.lower() in supported_exts:
                rel = item.relative_to(in_root)
                receipts.append(self.disarm_file(item, out_root / rel, policy=policy))
        return receipts

    def diff_files(
        self,
        original_path: str | Path,
        disarmed_path: str | Path,
        *,
        policy: DisarmPolicy | None = None,
    ) -> DiffSummary:
        orig_res = self.scan_file(original_path, policy=policy)
        clean_res = self.scan_file(disarmed_path, policy=policy)
        return DiffSummary(
            original_name=orig_res.source_name,
            disarmed_name=clean_res.source_name,
            format_name=orig_res.format_name,
            original_findings=orig_res.findings,
            remaining_findings=clean_res.findings,
            original_sha256=orig_res.sha256,
            disarmed_sha256=clean_res.sha256,
        )
