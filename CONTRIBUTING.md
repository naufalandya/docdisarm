# Contributing to docdisarm

`docdisarm` is designed so contributors can add a **new file format handler** or a **new hidden-channel bypass detector** in a single focused pull request without touching unrelated code.

## High-Impact Contributions Wanted

- **Format handlers:** `.eml` (RFC 5322 email MIME parts/headers), `.rtf`, `.webp`, `.odt`/`.ods`/`.odp`, `.epub`, `.ipynb`.
- **Hiding vectors:** PDF Optional Content Groups (OCG layers), PDF form `/AcroForm` hidden fields, OOXML `customXml/` parts, CSS class-based hiding inside `<style>` blocks, SVG `<use>` / `<defs>` text hiding.
- **Benign regression fixtures:** Real-world clean business documents that trigger false positives so we can tighten heuristics to 0% FPR.

## Adding a New Format Handler (30-Minute Guide)

1. **Create your handler file** under `src/docdisarm/infrastructure/handlers/<format>_handler.py` implementing the `FormatHandler` protocol from `docdisarm.domain.ports`:
   - `format_name: str` — lowercase canonical name (e.g. `"eml"`)
   - `extensions: tuple[str, ...]` — lowercase extensions with dot (e.g. `(".eml",)`)
   - `sniff(self, data: bytes, filename: str = "") -> bool` — prefer magic bytes or structural markers over extension alone
   - `scan(self, data: bytes, policy: DisarmPolicy) -> list[Finding]` — non-destructive inspection
   - `disarm(self, data: bytes, policy: DisarmPolicy) -> tuple[bytes, list[Finding], list[str]]` — reconstruct clean bytes and return findings with `disarmed=True`
2. **Respect security invariants:**
   - Never execute embedded scripts or evaluate untrusted templates.
   - Use `validate_zip_archive()` and `safe_parse_xml()` from `docdisarm.infrastructure.zip_safety` for any ZIP or XML format.
   - Assign deterministic rule IDs following `CDR-<FORMAT>-<NNN>` (see `docs/ARCHITECTURE.md`).
3. **Register it** in `src/docdisarm/infrastructure/handlers/__init__.py` (`build_default_registry`).
4. **Write tests** in `tests/test_<format>.py` verifying:
   - Poisoned fixture triggers the expected `VectorCategory` and `rule_id`.
   - `disarm_bytes()` preserves visible human content AND re-scanning the output returns `is_clean == True`.
   - A clean benign fixture produces `0` findings.
5. **Run verification:**

```bash
pip install -e ".[dev]"
python -m pytest -W error -v
python benchmarks/run_benchmark.py
```

All tests (including `tests/test_architecture.py` AST boundary checks) must pass with `-W error`.
