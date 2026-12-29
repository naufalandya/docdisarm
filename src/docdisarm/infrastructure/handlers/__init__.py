from __future__ import annotations

from docdisarm.application.registry import HandlerRegistry
from docdisarm.infrastructure.handlers.eml_handler import EmlHandler
from docdisarm.infrastructure.handlers.image_binary import JpegHandler, PngHandler, WebpHandler
from docdisarm.infrastructure.handlers.ipynb_handler import IpynbHandler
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
    reg.register(WebpHandler())
    reg.register(DocxHandler())
    reg.register(XlsxHandler())
    reg.register(PptxHandler())
    # Structured document, email, notebook & markup formats
    reg.register(SvgHandler())
    reg.register(IpynbHandler())
    reg.register(EmlHandler())
    reg.register(TextMarkupHandler("html", (".html", ".htm")))
    reg.register(TextMarkupHandler("markdown", (".md", ".markdown")))
    reg.register(TextMarkupHandler("text", (".txt",)))
    return reg


__all__ = [
    "DocxHandler",
    "EmlHandler",
    "IpynbHandler",
    "JpegHandler",
    "PdfHandler",
    "PngHandler",
    "PptxHandler",
    "SvgHandler",
    "TextMarkupHandler",
    "WebpHandler",
    "XlsxHandler",
    "build_default_registry",
]
