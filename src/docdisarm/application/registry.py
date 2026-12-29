from __future__ import annotations

from pathlib import Path

from docdisarm.domain.ports import FormatHandler


class UnsupportedFormatError(ValueError):
    """Raised when no registered FormatHandler matches the input bytes or extension."""


class HandlerRegistry:
    """Plugin registry resolving bytes/filenames to a FormatHandler."""

    def __init__(self) -> None:
        self._handlers: list[FormatHandler] = []
        self._by_name: dict[str, FormatHandler] = {}

    def register(self, handler: FormatHandler, *, prepend: bool = False) -> None:
        """Register a FormatHandler (set prepend=True to override built-in handlers)."""
        name = handler.format_name.lower().strip()
        if name in self._by_name:
            self._handlers = [h for h in self._handlers if h.format_name.lower() != name]
        if prepend:
            self._handlers.insert(0, handler)
        else:
            self._handlers.append(handler)
        self._by_name[name] = handler

    def list_handlers(self) -> tuple[FormatHandler, ...]:
        return tuple(self._handlers)

    def get(self, format_name: str) -> FormatHandler | None:
        return self._by_name.get(format_name.lower().strip())

    def resolve(
        self,
        data: bytes,
        filename: str = "",
        explicit_format: str | None = None,
    ) -> FormatHandler:
        if explicit_format:
            handler = self.get(explicit_format)
            if handler is None:
                raise UnsupportedFormatError(f"Unknown explicit format: {explicit_format!r}")
            return handler

        # Pass 1: magic-byte / structural sniff (most reliable)
        for handler in self._handlers:
            if handler.sniff(data, filename):
                return handler

        # Pass 2: fallback by file extension
        if filename:
            ext = Path(filename).suffix.lower()
            for handler in self._handlers:
                if ext in handler.extensions:
                    return handler

        raise UnsupportedFormatError(
            f"No handler matched input ({len(data)} bytes, filename={filename!r}). "
            f"Supported formats: {', '.join(self._by_name)}"
        )
