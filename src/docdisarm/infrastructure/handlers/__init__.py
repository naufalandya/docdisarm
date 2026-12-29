from __future__ import annotations

from docdisarm.application.registry import HandlerRegistry
from docdisarm.infrastructure.handlers.image_binary import JpegHandler, PngHandler
from docdisarm.infrastructure.handlers.ooxml_handler import DocxHandler, PptxHandler, XlsxHandler
from docdisarm.infrastructure.handlers.pdf_handler import PdfHandler
from docdisarm.infrastructure.handlers.svg_handler import SvgHandler
from docdisarm.infrastructure.handlers.text_markup import TextMarkupHandler


def build_default_registry() -> HandlerRegistry:
    """Create a HandlerRegistry populated with all built-in CDR format handlers."""
    reg = HandlerRegistry()
    # Binary magic-byte formats first (highest specificity)
    reg.register(PdfHandler())
    reg.register(PngHandler())
    reg.register(JpegHandler())
    reg.register(DocxHandler())
    reg.register(XlsxHandler())
    reg.register(PptxHandler())
    # Structured text & markup formats
    reg.register(SvgHandler())
    reg.register(TextMarkupHandler("html", (".html", ".htm")))
    reg.register(TextMarkupHandler("markdown", (".md", ".markdown")))
    reg.register(TextMarkupHandler("text", (".txt",)))
    return reg


__all__ = [
    "DocxHandler",
    "JpegHandler",
    "PdfHandler",
    "PngHandler",
    "PptxHandler",
    "SvgHandler",
    "TextMarkupHandler",
    "XlsxHandler",
    "build_default_registry",
]
