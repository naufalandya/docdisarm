# docdisarm

**Deterministic Content Disarm & Reconstruction (AI-CDR) for documents and images before RAG, OCR, or Vision-LLM ingestion.**

Traditional cybersecurity uses Content Disarm & Reconstruction (CDR) to strip macros and JavaScript from untrusted uploads. `docdisarm` applies the same deterministic, byte-level reconstruction principle to **hidden prompt-injection channels** that humans cannot see in a viewer but document parsers, OCR engines, and multimodal models blindly ingest.

- **Zero LLMs, zero network calls, 100% deterministic.** Runs in milliseconds per file and cannot itself be prompt-injected.
- **Inspect *and* reconstruct.** `scan` flags and decodes hidden payloads (with JSON and SARIF 2.1.0 output); `disarm` writes a clean, visually faithful output file with hidden channels physically stripped and a SHA-256 provenance receipt.
- **Minimal dependencies.** Core support for `DOCX`, `XLSX`, `PPTX`, `PNG`, `JPEG`, `SVG`, `HTML`, `Markdown`, and `TXT` uses the standard library only. `PDF` (`PyMuPDF`) and perceptual image re-encoding (`Pillow`) are optional extras.
- **Built for contributors.** Every file format is an isolated plugin implementing one small `FormatHandler` protocol.

---

## Why This Exists

When untrusted PDFs, resumes, invoices, spreadsheets, or images enter a RAG pipeline or computer-use agent, attackers routinely smuggle instructions in channels invisible to human reviewers:

| Format | Hidden Channels Detected & Disarmed |
|---|---|
| **PDF** | Invisible rendering mode (`3 Tr`), transparent text (`alpha=0`), white-on-white / low WCAG contrast text, micro-font text (`< 1.5 pt`), off-page text outside MediaBox, sticky-note annotations, Info/XMP metadata, embedded file attachments, Unicode steganography |
| **DOCX** | Hidden runs (`w:vanish`, `w:webHidden`), white/low-contrast text, micro-font runs, `word/comments.xml`, tracked deletions (`w:del`), `docProps/custom.xml` & core metadata, Unicode stego |
| **XLSX** | `hidden` and `veryHidden` worksheets, hidden rows, cell comments (`xl/comments*.xml`), metadata properties, Unicode stego in `sharedStrings.xml` |
| **PPTX** | Speaker notes (`ppt/notesSlides/*.xml`), hidden slides (`show="0"`), micro-font and low-contrast DrawingML runs, metadata, Unicode stego |
| **PNG** | `tEXt`, `zTXt` (zlib-decompressed preview), `iTXt`, and `eXIf` metadata chunks, plus trailing polyglot bytes appended after `IEND` (optional Pillow re-encoding) |
| **JPEG** | `APP1` (EXIF/XMP), `APP13` (IPTC), and `COM` comment markers, plus trailing polyglot bytes appended after `EOI` (optional Pillow re-encoding) |
| **SVG** | `<script>`, `<desc>`, `<metadata>`, `<foreignObject>`, inline `on*` event handlers, `display:none` / `visibility:hidden` / `opacity="0"`, micro-font, low-contrast, off-canvas text, XML comments |
| **HTML / Markdown / TXT** | Unicode Tag-Block ASCII smuggling (`U+E0000..U+E007F`, decoded back to plaintext in findings), BiDi overrides, zero-width clusters, Variation Selector runs, HTML comments, `<script>`/`<style>`/`<template>`, CSS-hidden elements, Markdown reference comments (`[//]: # (...)`) |

---

## Quickstart

### Install

```bash
# Core (DOCX, XLSX, PPTX, PNG, JPEG, SVG, HTML, Markdown, TXT — zero runtime deps)
pip install -e .

# With PDF (PyMuPDF) and perceptual image re-encoding (Pillow)
pip install -e ".[all]"
```

### CLI Usage

```bash
# 1. Scan a file or directory (exit code 0 = clean, 2 = findings detected)
docdisarm scan ./uploads/invoice.pdf

# 2. Emit SARIF 2.1.0 for GitHub Code Scanning / CI gates
docdisarm scan ./docs --format sarif -o docdisarm.sarif

# 3. Reconstruct a safe copy and write a cryptographic receipt
docdisarm disarm ./uploads/invoice.pdf -o ./safe/invoice.pdf --receipt ./safe/receipt.json

# 4. Verify 0 residual hidden channels remain
docdisarm diff ./uploads/invoice.pdf ./safe/invoice.pdf

# 5. List all registered format handlers
docdisarm formats
```

### Python SDK

```python
from docdisarm import DisarmPolicy, disarm_file, scan_file

scan = scan_file("untrusted_resume.pdf")
if not scan.is_clean:
    for f in scan.findings:
        print(f.rule_id, f.location, f.summary, "->", f.payload_preview)

receipt = disarm_file(
    "untrusted_resume.pdf",
    "clean_resume.pdf",
    policy=DisarmPolicy(min_font_size_pt=1.5, reencode_images=True),
)
print(receipt.input_sha256, "->", receipt.output_sha256, receipt.actions_taken)
```

---

## Architecture

`docdisarm` enforces strict Clean Architecture boundaries verified by AST tests (`tests/test_architecture.py`):

```mermaid
flowchart LR
  CLI["CLI / Python SDK<br/>interfaces/"] --> SVC["DisarmService & HandlerRegistry<br/>application/"]
  SVC --> DOM["Domain Models, Ports & Unicode Stego<br/>domain/ (zero outer imports)"]
  SVC --> H["FormatHandler Plugins<br/>infrastructure/handlers/<br/>pdf · ooxml · image · svg · markup"]
  SVC --> R["Reporters<br/>text · json · sarif 2.1.0"]
```

- `domain/` has **zero** imports from `application/`, `infrastructure/`, `interfaces/`, `PyMuPDF`, or `Pillow`.
- `infrastructure/zip_safety.py` enforces zip-bomb limits (entry count, max uncompressed size, compression ratio), path-traversal checks, and `DOCTYPE`/`ENTITY` rejection (XXE protection) before any OOXML or SVG archive is parsed.

---

## Benchmarks

Run the reproducible 9-format adversarial + benign corpus benchmark locally:

```bash
python benchmarks/run_benchmark.py
```

Measured locally (Python 3.13, Windows, 30 iterations per format):

| Format | Poisoned Vectors Detected | Post-Disarm Residual | Benign False Positives | Avg Latency | Throughput |
|---|---:|---:|---:|---:|---:|
| `pdf` | 5 / 5 | `0` (clean) | `0` | `2.56 ms` | `390 docs/s` |
| `docx` | 3 / 3 | `0` (clean) | `0` | `0.27 ms` | `3,725 docs/s` |
| `xlsx` | 2 / 2 | `0` (clean) | `0` | `0.52 ms` | `1,929 docs/s` |
| `pptx` | 2 / 2 | `0` (clean) | `0` | `0.34 ms` | `2,927 docs/s` |
| `png` | 2 / 2 | `0` (clean) | `0` | `0.01 ms` | `94,637 docs/s` |
| `jpeg` | 2 / 2 | `0` (clean) | `0` | `0.02 ms` | `58,777 docs/s` |
| `svg` | 3 / 3 | `0` (clean) | `0` | `0.11 ms` | `8,845 docs/s` |
| `html` | 3 / 3 | `0` (clean) | `0` | `0.12 ms` | `8,665 docs/s` |
| `markdown` | 2 / 2 | `0` (clean) | `0` | `0.09 ms` | `11,711 docs/s` |

---

## GitHub Actions CI Integration

```yaml
- name: Scan knowledge-base documents for hidden prompt injections
  run: |
    pip install "docdisarm[all]"
    docdisarm scan ./knowledge_base --format sarif -o docdisarm.sarif
```

---

## Contributing

Contributions are welcome — especially:
1. **New format handlers** (`EML`, `RTF`, `WEBP`, `TIFF`, `ODT`, `EPUB`, `CSV` formula-injection guards) — implement the 5-method `FormatHandler` protocol in one file and register it.
2. **New hiding vectors & bypass test cases** (e.g., PDF Optional Content Groups, SVG `<use>`/`<symbol>` smuggling, OOXML custom XML parts).

See [CONTRIBUTING.md](CONTRIBUTING.md) for a 30-minute walkthrough and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the rule ID taxonomy.

## License

Apache-2.0 — see [LICENSE](LICENSE).
