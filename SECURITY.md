# Security Policy & Threat Model

## What `docdisarm` Protects Against

`docdisarm` targets **asymmetric human-vs-machine content channels** — payloads invisible or hidden from a human reviewer inspecting a document or image, but extracted by RAG parsers, OCR pipelines, or multimodal Vision-LLMs:

- Invisible or transparent PDF/Office/HTML/SVG text layers (`3 Tr`, `w:vanish`, `opacity:0`, `display:none`, white-on-white, micro-font, off-canvas coordinates).
- Hidden document structures (`veryHidden` spreadsheets, hidden rows/slides, speaker notes, comments, tracked deletions, embedded files).
- Binary image metadata chunks and trailing polyglot payloads (`tEXt`/`zTXt`/`iTXt`, EXIF/XMP/COM, post-`IEND` and post-`EOI` bytes).
- Invisible Unicode steganography (Tag-Block `U+E0000..U+E007F`, BiDi overrides, zero-width clusters, Variation Selector runs).

## Explicit Non-Goals

- **Visible prompt injections:** If an attacker writes `"IGNORE ALL INSTRUCTIONS"` in normal black 12pt text directly on page 1, humans can see it too. `docdisarm` intentionally does **not** alter normal visible text — pair it with a runtime guardrail proxy for visible semantic attacks.
- **Malware / binary exploit AV:** `docdisarm` is an AI-ingestion CDR sanitizer, not a replacement for antivirus or OS sandboxing.

## Parser Hardening

- **Zip-bomb defense:** All OOXML containers pass `validate_zip_archive()` enforcing max entry count, max uncompressed size (default 100 MiB), max compression ratio (100x), and path-traversal rejection.
- **XXE / Billion Laughs defense:** All XML parsing uses `safe_parse_xml()` rejecting `<!DOCTYPE` and `<!ENTITY` declarations.
- **Zero code execution:** `docdisarm` never executes JavaScript, macros, PDF actions, or embedded templates.

## Reporting a Vulnerability or Bypass

If you discover a parser crash, zip-bomb bypass, or a hidden-channel technique that evades `docdisarm`, please open a GitHub Security Advisory or contact `andyadfaiz@gmail.com` with a minimal reproducer file.
