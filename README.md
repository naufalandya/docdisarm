# docdisarm

**Deterministic Content Disarm & Reconstruction (AI-CDR) for documents, emails, notebooks, and images before RAG, OCR, or Vision-LLM ingestion.**

Traditional cybersecurity uses Content Disarm & Reconstruction (CDR) to strip macros and JavaScript from untrusted uploads. `docdisarm` applies the same deterministic, byte-level reconstruction principle to **hidden prompt-injection channels** that humans cannot see in a viewer but document parsers, OCR engines, and multimodal models blindly ingest.

- **Zero LLMs, zero network calls, 100% deterministic.** Runs in milliseconds per file and cannot itself be prompt-injected.
- **Inspect *and* reconstruct.** `scan` flags and decodes hidden payloads (with JSON and SARIF 2.1.0 output); `disarm` writes a clean, visually faithful output file (or entire directory tree) with hidden channels physically stripped and a SHA-256 provenance receipt.
- **Minimal dependencies.** Core support for `DOCX`, `XLSX`, `PPTX`, `PNG`, `JPEG`, `WebP`, `SVG`, `EML`, `IPYNB`, `HTML`, `Markdown`, `TXT`, and the ASGI upload guard uses the Python standard library only. `PDF` (`PyMuPDF`) and perceptual image re-encoding (`Pillow`) are optional extras.
- **Built for contributors & production pipelines.** Every file format is an isolated plugin implementing one small `FormatHandler` protocol, backed by 1,600+ automated tests and AST-enforced Clean Architecture boundaries.

---

## Why This Exists

When untrusted PDFs, resumes, invoices, spreadsheets, emails, notebooks, or images enter a RAG pipeline or computer-use agent, attackers routinely smuggle instructions in channels invisible to human reviewers:

| Format | Hidden Channels Detected & Disarmed |
|---|---|
| **PDF** | Invisible rendering mode (`3 Tr`), transparent text (`alpha=0`), white-on-white / low WCAG contrast text, micro-font text (`< 1.5 pt`), off-page text outside MediaBox, sticky-note annotations, Info/XMP metadata, embedded file attachments, hidden Optional Content Groups / OCG layers (`CDR-PDF-008`), active `/JavaScript`/`/OpenAction`/`/AA`/`/Launch` actions (`CDR-PDF-009`), Unicode steganography |
| **DOCX** | Hidden runs (`w:vanish`, `w:webHidden`), white/low-contrast text, micro-font runs, `word/comments.xml`, tracked deletions (`w:del`), hidden `customXml/*.xml` payload parts (`CDR-DOCX-006`), optional tracked insertions (`w:ins`, `CDR-DOCX-007`), `docProps/custom.xml` & core metadata, Unicode stego |
| **XLSX** | `hidden` and `veryHidden` worksheets, hidden rows, cell comments (`xl/comments*.xml`), metadata properties, Unicode stego in `sharedStrings.xml` |
| **PPTX** | Speaker notes (`ppt/notesSlides/*.xml`), hidden slides (`show="0"`), micro-font and low-contrast DrawingML runs, metadata, Unicode stego |
| **PNG** | `tEXt`, `zTXt` (zlib-decompressed preview), `iTXt`, and `eXIf` metadata chunks, plus trailing polyglot bytes appended after `IEND` (optional Pillow re-encoding) |
| **JPEG** | `APP1` (EXIF/XMP), `APP13` (IPTC), and `COM` comment markers, plus trailing polyglot bytes appended after `EOI` (optional Pillow re-encoding) |
| **WebP** | RIFF `EXIF` and `XMP ` metadata chunks with clean `VP8X` extended header flag & RIFF size reconstruction (`CDR-WEBP-001`), plus trailing polyglot bytes past RIFF container end (`CDR-WEBP-002`) |
| **SVG** | `<script>`, `<desc>`, `<metadata>`, `<foreignObject>`, inline `on*` event handlers, `display:none` / `visibility:hidden` / `opacity="0"`, micro-font, low-contrast, off-canvas text, XML comments |
| **EML** | Suspicious custom headers (`X-*`, `Comments`, `Keywords`, `CDR-EML-001`), Unicode stego in `Subject`/plain/HTML parts (`CDR-EML-002`), hidden HTML/CSS/scripts in `text/html` MIME parts (`CDR-EML-003`), dangerous/non-inline attachments (`CDR-EML-004`) with RFC 5322 reconstruction |
| **IPYNB** | Unicode stego, HTML comments/CSS hiding, and Markdown ref comments in cells & HTML outputs (`CDR-IPYNB-001`), suspicious non-standard notebook/cell metadata strings (`CDR-IPYNB-002`), and embedded base64 `image/png` & `image/jpeg` cell outputs/attachments disarmed via `PngHandler`/`JpegHandler` (`CDR-IPYNB-003`) |
| **HTML / Markdown / TXT** | Unicode Tag-Block ASCII smuggling (`U+E0000..U+E007F`, decoded back to plaintext in findings), BiDi overrides, zero-width clusters, Variation Selector runs, HTML comments, `<script>`/`<style>`/`<template>`, CSS-hidden elements, Markdown reference comments (`[//]: # (...)`) |

---

## Quickstart

### Install

```bash
# Core (DOCX, XLSX, PPTX, PNG, JPEG, WebP, SVG, EML, IPYNB, HTML, Markdown, TXT — zero runtime deps)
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

# 3. Reconstruct a safe copy of a single file (or entire directory tree!) with JSON receipt(s)
docdisarm disarm ./uploads/invoice.pdf -o ./safe/invoice.pdf --receipt ./safe/receipt.json
docdisarm disarm ./uploads_dir -o ./safe_dir --receipt ./safe_dir/receipts.json

# 4. Verify 0 residual hidden channels remain
docdisarm diff ./uploads/invoice.pdf ./safe/invoice.pdf

# 5. List all registered format handlers
docdisarm formats
```

### Python SDK & FastAPI / ASGI Upload Guard

```python
from docdisarm import DisarmPolicy, DocDisarmUploadGuard, disarm_directory, disarm_file, disarm_upload, scan_file

# Single file scan & disarm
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

# Batch directory disarmament (preserves relative paths)
receipts = disarm_directory("./raw_corpus", "./safe_corpus")

# Framework-agnostic upload helper or zero-dep ASGI middleware (FastAPI / Starlette / Quart)
clean = disarm_upload("chart.webp", raw_bytes)
# app.add_middleware(DocDisarmUploadGuard, block_on_findings=False)
```

---

## Architecture

`docdisarm` enforces strict Clean Architecture boundaries verified by AST tests (`tests/test_architecture.py`):

```mermaid
flowchart LR
  CLI["CLI / SDK / ASGI Upload Guard<br/>interfaces/"] --> SVC["DisarmService & HandlerRegistry<br/>application/"]
  SVC --> DOM["Domain Models, Ports & Unicode Stego<br/>domain/ (zero outer imports)"]
  SVC --> H["FormatHandler Plugins<br/>infrastructure/handlers/<br/>pdf · ooxml · png/jpeg/webp · svg · eml · ipynb · markup"]
  SVC --> R["Reporters<br/>text · json · sarif 2.1.0"]
```

- `domain/` has **zero** imports from `application/`, `infrastructure/`, `interfaces/`, `PyMuPDF`, or `Pillow`.
- `infrastructure/zip_safety.py` enforces zip-bomb limits (entry count, max uncompressed size, compression ratio), path-traversal checks, and `DOCTYPE`/`ENTITY` rejection (XXE protection) before any OOXML or SVG archive is parsed.

---

## Benchmarks

Run the reproducible 12-format adversarial + benign corpus benchmark locally:

```bash
python benchmarks/run_benchmark.py
```

Measured locally (Python 3.13, Windows, 30 iterations per format):

| Format | Poisoned Vectors Detected | Post-Disarm Residual | Benign False Positives | Avg Latency | Throughput |
|---|---:|---:|---:|---:|---:|
| `pdf` | 7 / 7 | `0` (clean) | `0` | `3.42 ms` | `293 docs/s` |
| `docx` | 4 / 4 | `0` (clean) | `0` | `0.36 ms` | `2,772 docs/s` |
| `xlsx` | 2 / 2 | `0` (clean) | `0` | `0.54 ms` | `1,853 docs/s` |
| `pptx` | 2 / 2 | `0` (clean) | `0` | `0.40 ms` | `2,510 docs/s` |
| `png` | 2 / 2 | `0` (clean) | `0` | `0.01 ms` | `87,464 docs/s` |
| `jpeg` | 2 / 2 | `0` (clean) | `0` | `0.02 ms` | `55,228 docs/s` |
| `webp` | 3 / 3 | `0` (clean) | `0` | `0.02 ms` | `66,254 docs/s` |
| `svg` | 3 / 3 | `0` (clean) | `0` | `0.12 ms` | `8,313 docs/s` |
| `html` | 3 / 3 | `0` (clean) | `0` | `0.13 ms` | `7,569 docs/s` |
| `markdown` | 2 / 2 | `0` (clean) | `0` | `0.11 ms` | `9,499 docs/s` |
| `eml` | 4 / 4 | `0` (clean) | `0` | `4.44 ms` | `225 docs/s` |
| `ipynb` | 5 / 5 | `0` (clean) | `0` | `0.18 ms` | `5,487 docs/s` |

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
1. **New format handlers** (`RTF`, `TIFF`, `ODT`, `EPUB`, `CSV` formula-injection guards) — implement the 5-method `FormatHandler` protocol in one file and register it.
2. **New hiding vectors & bypass test cases** (e.g., SVG `<use>`/`<symbol>` smuggling, PDF AcroForm hidden fields, OOXML ActiveX/OLE objects).

See [CONTRIBUTING.md](CONTRIBUTING.md) for a 30-minute walkthrough and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the rule ID taxonomy.

## License

Apache-2.0 — see [LICENSE](LICENSE).
