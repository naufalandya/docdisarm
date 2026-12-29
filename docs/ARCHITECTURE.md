# Architecture & Rule Taxonomy

## Layer Boundaries (AST-Enforced)

`tests/test_architecture.py` parses every module under `src/docdisarm/` using Python's `ast` module and fails CI if any inward dependency rule is violated:

| Layer | Path | Allowed Imports | Responsibility |
|---|---|---|---|
| **Domain** | `src/docdisarm/domain/` | Python stdlib only | Immutable models (`Finding`, `DisarmPolicy`, `ScanResult`, `DisarmReceipt`), `FormatHandler`/`Reporter` protocols, pure Unicode stego & WCAG luminance math |
| **Application** | `src/docdisarm/application/` | stdlib + `domain/` | `HandlerRegistry` (sniff + extension resolution) and `DisarmService` (`scan`, `disarm`, `diff`) |
| **Infrastructure** | `src/docdisarm/infrastructure/` | stdlib + `domain/` + `application/` + optional format libs (`fitz`, `PIL`) | Concrete `FormatHandler` plugins, `zip_safety`, and `Text`/`JSON`/`SARIF` reporters |
| **Interfaces** | `src/docdisarm/interfaces/` | All layers | CLI entrypoint (`docdisarm`) |

## Rule ID Taxonomy

| Prefix | Scope | Examples |
|---|---|---|
| `CDR-UNI-001..004` | Cross-format Unicode steganography | Tag-Block ASCII smuggling (`001`), BiDi overrides (`002`), zero-width clusters (`003`), Variation Selector runs (`004`) |
| `CDR-PDF-001..007` | PDF content streams & structure | `3 Tr` / transparent text (`001`), low WCAG contrast (`002`), micro-font (`003`), off-page MediaBox (`004`), metadata (`005`), embedded files (`006`), annotations (`007`) |
| `CDR-DOCX-001..005` | Word OOXML | `w:vanish`/`w:webHidden` (`001`), low contrast (`002`), micro-font (`003`), comments (`004`), tracked `w:del` (`005`), metadata (`META`) |
| `CDR-XLSX-001..003` | Excel OOXML | `hidden`/`veryHidden` sheets (`001`), comments (`002`), hidden rows (`003`), metadata (`META`) |
| `CDR-PPTX-001..004` | PowerPoint OOXML | Speaker notes (`001`), hidden slides (`002`), micro-font (`003`), low contrast (`004`), metadata (`META`) |
| `CDR-PNG-001..002` | PNG binary container | `tEXt`/`zTXt`/`iTXt`/`eXIf` chunks (`001`), post-`IEND` trailing polyglot (`002`) |
| `CDR-JPG-001..002` | JPEG binary container | `APP1`/`APP13`/`COM` segments (`001`), post-`EOI` trailing polyglot (`002`) |
| `CDR-SVG-001..003` | SVG DOM | XML comments (`001`), hidden/script/metadata/off-canvas elements (`002`), `on*` event attributes (`003`) |
| `CDR-HTML-001..003` | HTML & inline HTML in Markdown | `<script>`/`<style>`/`<template>` (`001`), HTML comments (`002`), CSS/attribute hidden elements (`003`) |
| `CDR-MD-001` | Markdown | Hidden reference-link comments (`[//]: # (...)`) |
