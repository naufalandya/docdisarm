from __future__ import annotations

from pathlib import Path

from docdisarm.application.registry import HandlerRegistry, UnsupportedFormatError
from docdisarm.application.service import DisarmService
from docdisarm.domain.models import (
    DiffSummary,
    DisarmPolicy,
    DisarmReceipt,
    DisarmResult,
    Finding,
    ScanResult,
    Severity,
    VectorCategory,
)
from docdisarm.domain.ports import FormatHandler, Reporter
from docdisarm.infrastructure.handlers import (
    DocxHandler,
    EmlHandler,
    IpynbHandler,
    JpegHandler,
    PdfHandler,
    PngHandler,
    PptxHandler,
    SvgHandler,
    TextMarkupHandler,
    WebpHandler,
    XlsxHandler,
    build_default_registry,
)
from docdisarm.infrastructure.reporters import JsonReporter, SarifReporter, TextReporter
from docdisarm.interfaces.middleware import DocDisarmUploadGuard, disarm_upload

_DEFAULT_REGISTRY: HandlerRegistry = build_default_registry()
_DEFAULT_SERVICE: DisarmService = DisarmService(_DEFAULT_REGISTRY)


def register_handler(handler: FormatHandler, *, prepend: bool = False) -> None:
    """Register a custom FormatHandler plugin on the default docdisarm registry."""
    _DEFAULT_REGISTRY.register(handler, prepend=prepend)


def scan_bytes(
    data: bytes,
    *,
    source_name: str = "<memory>",
    policy: DisarmPolicy | None = None,
    explicit_format: str | None = None,
) -> ScanResult:
    return _DEFAULT_SERVICE.scan_bytes(
        data, source_name=source_name, policy=policy, explicit_format=explicit_format
    )


def scan_file(
    path: str | Path,
    *,
    policy: DisarmPolicy | None = None,
    explicit_format: str | None = None,
) -> ScanResult:
    return _DEFAULT_SERVICE.scan_file(path, policy=policy, explicit_format=explicit_format)


def disarm_bytes(
    data: bytes,
    *,
    source_name: str = "<memory>",
    policy: DisarmPolicy | None = None,
    explicit_format: str | None = None,
) -> DisarmResult:
    return _DEFAULT_SERVICE.disarm_bytes(
        data, source_name=source_name, policy=policy, explicit_format=explicit_format
    )


def disarm_file(
    input_path: str | Path,
    output_path: str | Path,
    *,
    policy: DisarmPolicy | None = None,
    explicit_format: str | None = None,
) -> DisarmReceipt:
    return _DEFAULT_SERVICE.disarm_file(
        input_path, output_path, policy=policy, explicit_format=explicit_format
    )


def disarm_directory(
    input_dir: str | Path,
    output_dir: str | Path,
    *,
    policy: DisarmPolicy | None = None,
    recursive: bool = True,
) -> list[DisarmReceipt]:
    return _DEFAULT_SERVICE.disarm_directory(
        input_dir, output_dir, policy=policy, recursive=recursive
    )


def diff_files(
    original_path: str | Path,
    disarmed_path: str | Path,
    *,
    policy: DisarmPolicy | None = None,
) -> DiffSummary:
    return _DEFAULT_SERVICE.diff_files(original_path, disarmed_path, policy=policy)


__all__ = [
    "DiffSummary",
    "DisarmPolicy",
    "DisarmReceipt",
    "DisarmResult",
    "DisarmService",
    "DocDisarmUploadGuard",
    "DocxHandler",
    "EmlHandler",
    "Finding",
    "FormatHandler",
    "HandlerRegistry",
    "IpynbHandler",
    "JpegHandler",
    "JsonReporter",
    "PdfHandler",
    "PngHandler",
    "PptxHandler",
    "Reporter",
    "SarifReporter",
    "ScanResult",
    "Severity",
    "SvgHandler",
    "TextMarkupHandler",
    "TextReporter",
    "UnsupportedFormatError",
    "VectorCategory",
    "WebpHandler",
    "XlsxHandler",
    "build_default_registry",
    "diff_files",
    "disarm_bytes",
    "disarm_directory",
    "disarm_file",
    "disarm_upload",
    "register_handler",
    "scan_bytes",
    "scan_file",
]
