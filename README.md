# PDF Redaction Verifier (`pdf-redaction-verifier`)

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/gwaydust/pdf-redaction-verifier/badge)](https://scorecard.dev/viewer/?uri=github.com/gwaydust/pdf-redaction-verifier)

An independent, zero-dependency, MIT-licensed verification harness for testing whether redacted PDFs truly removed sensitive text layers, decompressed PDF streams, incremental revisions, embedded attachments, optional content layers, annotations, and metadata — using third-party tools we do not control (**`pdftotext`**, **`pdfdetach`**, and **`qpdf`**) plus a transparent pure-JS structural fallback.

Built so legal-tech reviewers, attorneys, paralegals, security engineers, and AI assistants can independently verify zero-leak redaction claims on any PDF exported from **BatesLocal** or any other PDF redaction tool.

---

## Quick Start

Requires **Node.js >= 20** and has **zero runtime dependencies**.

### 1. Verify a PDF with `npx` (no install)

```bash
npx -y pdf-redaction-verifier /path/to/redacted.pdf \
  --tokens "Jane Example,000-00-0001,CONFIDENTIAL-TOKEN-99"
```

The package exposes two identical binary names, both pointing at `verify-redaction.mjs`:

- **`pdf-redaction-verifier`** — matches the npm package name, so `npx -y pdf-redaction-verifier <file.pdf>` resolves directly.
- **`verify-redaction`** — shorter alias for installed or `npm exec` usage.

If your npm version does not resolve the package-name command through `npx`, invoke the binary explicitly:

```bash
npm exec --yes --package=pdf-redaction-verifier -- pdf-redaction-verifier /path/to/redacted.pdf \
  --tokens "Jane Example,000-00-0001"
# equivalent shorter alias
npm exec --yes --package=pdf-redaction-verifier -- verify-redaction /path/to/redacted.pdf \
  --tokens "Jane Example,000-00-0001"
```

### 2. Install globally

```bash
npm install -g pdf-redaction-verifier
pdf-redaction-verifier /path/to/redacted.pdf --tokens "Jane Example,000-00-0001"
# shorter alias
verify-redaction /path/to/redacted.pdf --tokens "Jane Example,000-00-0001"
```

### 3. Run from a source clone (fallback)

```bash
git clone https://github.com/gwaydust/pdf-redaction-verifier.git
cd pdf-redaction-verifier
node verify-redaction.mjs /path/to/redacted.pdf \
  --tokens "Jane Example,000-00-0001,CONFIDENTIAL-TOKEN-99"
# built-in self-test (proves fake black-box overlays FAIL and flattened redactions PASS)
npm test
```

Pass tokens via a repeatable flag (safe for tokens containing commas), a CSV list, or a file:

```bash
node verify-redaction.mjs /path/to/redacted.pdf \
  --token "Doe, Jane" \
  --token "000-00-0001" \
  --fail-on-metadata \
  --fail-on-text \
  --md-out ./verification-report.md \
  --json-out ./verification-report.json

# tokens file: JSON array, { "tokens": [...] }, or newline-delimited .txt with # comments
node verify-redaction.mjs fixtures/fixture-fake-blackbox-overlay.pdf --tokens-file fixtures/tokens.txt
node verify-redaction.mjs fixtures/fixture-flattened-redacted.pdf --tokens-file fixtures/tokens.json --fail-on-metadata --fail-on-text
```

### Optional external engines (recommended)

The pure-JS fallback always runs, but for independent third-party verification install Poppler's **`pdftotext`** and **`pdfdetach`** plus **`qpdf`** on your `PATH`:

```bash
# Debian / Ubuntu
sudo apt update && sudo apt install -y poppler-utils qpdf
# macOS (Homebrew)
brew install poppler qpdf
# Windows (winget or Chocolatey)
winget install oschwartz10612.Poppler qpdf.qpdf
choco install poppler qpdf
```

See [Installing Independent External Binaries](#installing-independent-external-binaries-recommended) for how each engine is reported and how to require them with `--require-external`.

### Multilingual support (v1.2.0 + v1.2.1)

- **v1.2.0:** CJK (Chinese/Japanese/Korean), Arabic/RTL, Cyrillic/Latin, and accented Latin fixtures and matching support, including `/ToUnicode` CMap decoding (`beginbfchar`/`beginbfrange`), adjacent same-line text-run joining (`Tj`/`TJ`/`'`/`"`/same-line `Td`/`Tm`), conservative Cyrillic/Greek homoglyph folding for tokens of 6+ characters, and `--no-external` for pure-JS-only runs.
- **v1.2.1:** Poppler `pdftotext -bbox -raw` fallback for logical-order Arabic/Hebrew RTL text when `-layout` applies visual BiDi reordering; `<head>` metadata is ignored and XML entities are decoded in the fallback parser.

### Accessibility / WCAG note

Flattening or rasterizing a PDF is the reliable way to remove recoverable hidden-text layers. However, flattening **strips PDF/UA accessibility tags** (document structure, reading order, alt text, table headers, language metadata) and produces an untagged image-only page. A flattened PDF is therefore **not WCAG 2.1 AA compliant on its own**; if accessibility is required, remediate and tag the output separately and validate it with accessibility tooling.

---

## Installing Independent External Binaries (Recommended)

For independent third-party verification outside of Node.js, install **`pdftotext`** & **`pdfdetach`** (Poppler `poppler-utils`) and **`qpdf`** on your `PATH`:

- **Debian / Ubuntu:**
  ```bash
  sudo apt update && sudo apt install -y poppler-utils qpdf
  ```
- **macOS (Homebrew):**
  ```bash
  brew install poppler qpdf
  ```
- **Windows (winget / Chocolatey):**
  ```powershell
  winget install oschwartz10612.Poppler qpdf.qpdf
  # or
  choco install poppler qpdf
  ```

### External Binary Mode vs. Pure-JS Fallback

This tool is strictly transparent about which engines actually executed:

| Engine Key | What It Runs | Honest Status Reporting |
| --- | --- | --- |
| `external_pdftotext` | `pdftotext -enc UTF-8 -layout -nopgbrk <pdf> -` via `spawnSync` (no shell) | Reports exact version + `VERIFIED`, `NOT_INSTALLED`, or `ERROR`. Never pretends it ran if missing. |
| `external_qpdf` | `qpdf --qdf --object-streams=disable <pdf> <tmp>` in an isolated temp dir cleaned up in `finally` | Reports exact version + `VERIFIED`, `NOT_INSTALLED`, or `ERROR`. Inspects decompressed QDF streams, `/Info`, XMP, `/Annots`, attachments, and OCG layers. |
| `external_pdfdetach` | `pdfdetach -list <pdf>` via `spawnSync` (no shell; part of `poppler-utils`) | Reports exact version + `VERIFIED`, `NOT_INSTALLED`, or `ERROR`. Enumerates embedded attachment filenames when installed. |
| `fallback_pure_js` | Built-in zero-dep structural PDF parser (`FlateDecode`, `ASCIIHexDecode`, `ASCII85Decode`, filter pipelines, incremental revision detection, `/EmbeddedFiles`/`/Filespec` & `/OCProperties`/`/OCGs` checks, O(n) delimiter scanner, zip-bomb caps: 8 MiB/stream, 32 MiB total) | Always runs as supplementary / fallback inspection across all PDF revisions. Reports `VERIFIED` or `INCOMPLETE` (never disguised as external verification) and fails closed if unsupported non-image filters cannot be decoded without `qpdf`. |

To require BOTH `pdftotext` and `qpdf` in CI (failing with exit code `2` if either binary is missing), pass `--require-external`.

---

## CLI Reference

```text
Usage:
  pdf-redaction-verifier <file.pdf> [options]
  verify-redaction <file.pdf> [options]
  node verify-redaction.mjs <file.pdf> [options]

Options:
  -f, --file <path>          PDF file to verify (or pass as positional argument)
  -t, --token <text>         Repeatable literal sensitive token to search for
      --tokens <csv>         Comma-separated list of literal sensitive tokens
      --tokens-file <path>   JSON array / { "tokens": [...] } or newline-delimited file
      --builtin-patterns     Also scan for built-in US SSN, email, and US phone patterns
      --fail-on-metadata     Exit 1 if sensitive /Info keys or XMP metadata survive
      --fail-on-text         Exit 1 if any extractable text (> 0 bytes) survives
      --fail-on-incremental  Exit 1 if multiple revisions (%%EOF > 1 or startxref > 1) are detected
      --fail-on-attachments  Exit 1 if embedded file attachments are detected
      --fail-on-ocg          Exit 1 if Optional Content Groups (hidden layers) are detected
      --strict               Alias enabling --fail-on-metadata, --fail-on-incremental,
                             --fail-on-attachments, and --fail-on-ocg (does NOT enable --fail-on-text)
      --require-external     Exit 2 unless both pdftotext and qpdf run successfully
      --no-external          Disable all external binaries; run pure-JS fallback exclusively
      --inspect-only         Run structural/metadata inspection without supplying tokens
      --format <type>        Stdout format: text (default), md, or json
      --json-out <path>      Write full JSON report to path
      --md-out <path>        Write full Markdown report to path
  -v, --version              Print tool version
  -h, --help                 Show this help text
```

### Structural Security Checks & Unicode Normalization (v1.1.0)

- **Incremental Saves / Multiple Revisions (`incrementalUpdates`, `--fail-on-incremental`):** Scans raw PDF structure (outside stream payloads) for multiple `%%EOF` and `startxref` markers indicating appended revisions where earlier-revision objects survive even if `pdftotext` only renders the latest revision. The pure-JS scanner inspects all revisions/streams so leaked tokens from prior revisions still trip `FAIL` (exit `1`), and `--fail-on-incremental` exits `1` whenever `eofCount > 1` or `startxrefCount > 1`.
- **Embedded Attachments (`attachments`, `--fail-on-attachments`):** Detects `/EmbeddedFiles`, `/FileAttachment` annotations, and `/Filespec` entries in pure-JS + QDF structural inspection (with bounded O(n) name extraction from `/UF`, `/F`, `/T`, and `/Names`) and invokes `pdfdetach -list <pdf>` via `spawnSync` (`shell: false`) when installed, reporting honest `VERIFIED` / `NOT_INSTALLED` / `ERROR` status.
- **Optional Content Groups / Hidden Layers (`optionalContentLayers`, `--fail-on-ocg`):** Detects `/OCProperties`, `/OCGs`, `/Type /OCG`, and `/Type /OCMD` in pure-JS and QDF structural inspection so hidden or toggleable PDF layers cannot conceal unredacted content.
- **Strict Policy Convenience Alias (`--strict`):** Enables `--fail-on-metadata`, `--fail-on-incremental`, `--fail-on-attachments`, and `--fail-on-ocg`. Intentionally does **not** enable `--fail-on-text` so redaction workflows that remove sensitive text objects while keeping non-sensitive searchable text can still use `--strict` (combine `--strict --fail-on-text` for flattened/rasterized PDFs).
- **Unicode NFKC + BiDi Control-Character Normalization (`comparisonConfig`):** Before matching tokens and built-in patterns, both extracted text and query tokens are normalized with `.normalize('NFKC')` and stripped of invisible BiDi and zero-width formatting characters (`U+061C`, `U+200B-U+200F`, `U+202A-U+202E`, `U+2066-U+2069`, `U+FEFF`), while keeping exact raw-match detection intact. Arabic presentation forms (`U+FE70-U+FEFF`), compatibility glyphs, and BiDi-wrapped tokens cannot evade leak detection, and every JSON, Markdown, and terminal report explicitly records `comparisonConfig`.

### Multilingual & Split-Text-Run Verification (v1.2.0 + v1.2.1)

- **CJK, Arabic/RTL, Cyrillic, and accented Latin fixtures (v1.2.0):** Deterministic synthetic fixtures cover Chinese, Japanese, and Korean tokens, Arabic logical-order and presentation-form text, Cyrillic tokens, accented NFC/NFD Latin, and split text runs (`fixtures/fixture-multilingual-*.pdf`, `fixtures/fixture-split-text-runs.pdf`).
- **`/ToUnicode` CMap decoding (v1.2.0):** The pure-JS inspector parses `beginbfchar` and `beginbfrange` CMaps so CID/Type0 fonts with custom glyph IDs can be mapped back to Unicode for token matching.
- **Split / adjacent text-run joining (v1.2.0):** Adjacent same-line text runs split across `Tj`, `TJ`, `'`, `"`, `Td`, `Tm`, or font switches are joined (including kerning-split arrays) so tokens split across PDF operators still match, including kerning-split arrays, wrapped phrases, and dash-guarded tokens, without joining separate unrelated lines.
- **Confusable homoglyph folding (v1.2.0):** Conservative Cyrillic/Greek-to-Latin single-code-point folding is applied only to tokens of 6+ characters and only when a homoglyph is actually present, avoiding false positives on short words in benign Cyrillic/Greek documents.
- **Logical-order RTL text (v1.2.1):** When `pdftotext -layout` applies visual BiDi reordering to Arabic/Hebrew text, the verifier also runs `-raw` and Poppler's `-bbox -raw` XML word output, extracting words strictly from `<word>` elements while ignoring `<head>` metadata, to recover logical content-stream order without blind string reversal.
- **Pure-JS-only mode (v1.2.0):** `--no-external` disables `pdftotext`/`qpdf`/`pdfdetach` and runs only the built-in fallback, reporting `DISABLED` for the external engines.

### Exit Codes & Policy Rules

- **`0` (`PASS` or `INSPECTED`)**:
  - `PASS`: Zero supplied tokens leaked across text layers, decompressed PDF streams, `/Info` metadata, XMP packets, or annotations — and no enabled policy flags tripped.
  - `INSPECTED`: Returned when `--inspect-only` runs (or no literal tokens / `--builtin-patterns` were checked while text or metadata still exists), so the tool **never** prints `VERDICT: PASS` without verifying tokens.
  - *Note on metadata without `--fail-on-metadata`:* Surviving sensitive `/Info` keys (`Author`, `Creator`, `Producer`, `Title`, `Subject`, `Keywords`) or XMP packets are **always reported clearly** in console, Markdown, and JSON outputs. If a metadata field contains a checked token, the run **always fails with exit `1`**. Passing `--fail-on-metadata` additionally exits `1` whenever any sensitive `/Info` key or XMP packet is present at all, even if none of your tokens matched inside it.
- **`1` (`FAIL`)**: Any checked token leaked in any engine/location (including earlier incremental revisions), OR `--builtin-patterns` matched, OR any enabled policy flag tripped (`--fail-on-metadata`, `--fail-on-text`, `--fail-on-incremental`, `--fail-on-attachments`, `--fail-on-ocg`, or `--strict`).
- **`2` (`ERROR`, fail-closed)**: Invalid CLI flags, missing/unreadable/corrupt PDF, encrypted/password-protected PDF (`/Encrypt`), external engine (`pdftotext`/`qpdf`/`pdfdetach`) error, undecoded non-image stream filter (e.g. `/LZWDecode`, `/RunLengthDecode`, `/Crypt`) when `qpdf` is not installed, invalid `--tokens-file`, or unmet `--require-external`.

> **Report Sensitivity Notice:** JSON (`--json-out` / `--format json`) and Markdown (`--md-out` / `--format md`) reports echo the checked token strings and target file paths so reviewers can see exactly which tokens leaked and where. Treat saved verification reports — especially failure reports containing real PII tokens — as sensitive artifacts and do not publish them without sanitizing them first.

---

## Synthetic Test Fixtures

All fixtures in `fixtures/` are deterministic and contain **only synthetic dummy PII** (`Jane Example`, `000-00-0001`, `jane.example@example.invalid`, `(555) 010-0199`, `CONFIDENTIAL-TOKEN-99`):

1. `fixtures/fixture-unredacted.pdf` — Live text (including kerning-split `TJ` array), sensitive `/Info` metadata, XMP packet, and `/Annots` note. **Expected: FAIL (exit `1`).**
2. `fixtures/fixture-fake-blackbox-overlay.pdf` — Opaque black rectangles painted directly on top of live text + sensitive `/Info` metadata (the classic fake-redaction failure mode). **Expected: FAIL (exit `1`).**
3. `fixtures/fixture-flattened-redacted.pdf` — Genuine rasterized RGB image page with burned-in black bars, zero `/Font`, zero text stream, zero `/Annots`, zero XMP, scrubbed `/Info`, single revision, zero attachments, zero OCG layers. **Expected: PASS (exit `0`), 0 extractable text bytes (passes `--strict --fail-on-text`).**
4. `fixtures/fixture-incremental-save.pdf` — Two-revision incremental save (`%%EOF=2`, `startxref=2`) where Revision 1 contains a dummy token and Revision 2 supersedes the page stream cleanly. **Expected: FAIL (exit `1`) on token leak and on `--fail-on-incremental` / `--strict`.**
5. `fixtures/fixture-embedded-attachment.pdf` — Clean page with `/EmbeddedFiles` + `/Filespec` dummy attachment (`dummy-attachment.txt`). **Expected: `attachments.detected === true`, FAIL (exit `1`) with `--fail-on-attachments` / `--strict`.**
6. `fixtures/fixture-ocg-layer.pdf` — Clean page with `/OCProperties` + `/OCGs` optional content layer. **Expected: `optionalContentLayers.detected === true`, FAIL (exit `1`) with `--fail-on-ocg` / `--strict`.**
7. `fixtures/fixture-unicode-bidi-arabic.pdf` — Synthetic Arabic presentation-form dummy word (`U+FE70–U+FEFF`) and BiDi control-character-obfuscated dummy token (`U+200E` / `U+202E`). **Expected: FAIL (exit `1`) via NFKC + BiDi normalization.**
8. `fixtures/fixture-multilingual-cjk.pdf` — Synthetic Chinese, Japanese (remapped via `/ToUnicode` CMap), and Korean dummy tokens plus metadata. **Expected: FAIL (exit `1`).**
9. `fixtures/fixture-multilingual-arabic-rtl.pdf` — Synthetic logical-order Arabic and shaped presentation-form Arabic tokens, plus RTL/BiDi metadata. **Expected: FAIL (exit `1`).**
10. `fixtures/fixture-multilingual-cyrillic-latin.pdf` — Synthetic Cyrillic, homoglyph-spoofed Latin, NFC/NFD accented Latin, and WinAnsi 0x80–0x9F dummy tokens. **Expected: FAIL (exit `1`); benign Cyrillic and short Latin words stay CLEAN.**
11. `fixtures/fixture-split-text-runs.pdf` — Synthetic tokens split across `Tj`/`TJ`/`'`/`"`/same-line `Td`/`Tm`/font switches, kerning-split arrays, dash guards, and wrapped phrases. **Expected: FAIL (exit `1`) on the split-run tokens; non-matching tokens and cross-line concatenations (e.g. `NORTHSOUTH`) stay CLEAN.**

Regenerate all fixtures deterministically with:

```bash
npm run generate-fixtures
```

---

## Honest Limitations

- **No OCR or visual pixel verification:** This harness proves whether **text layers, decompressed PDF streams, annotations, and metadata** are gone. It does **not** run OCR on rasterized page images and cannot visually confirm that a black redaction rectangle fully covers rendered pixels.
- **Human eye check required:** Always visually inspect every redacted page to verify that redaction bars completely cover sensitive text, logos, signatures, handwritten notes, and stamps without misalignment or bleed-through.
- **Encrypted / password-protected & corrupt PDFs:** Password-locked (`/Encrypt`) or structurally corrupt PDFs fail closed with verdict `ERROR` (exit `2`) rather than emitting a false `PASS`.
- **Visual-order RTL text & CID fonts:** NFKC normalization and BiDi/zero-width control-character stripping handle Arabic presentation forms (`U+FE70–U+FEFF`) and BiDi-wrapped logical text. With Poppler `pdftotext` installed, v1.2.1 also inspects `-bbox -raw` word output to recover logical-order Arabic/Hebrew content; in pure-JS mode, PDFs encoded in reversed visual glyph order may still not match logical query tokens, and we intentionally avoid automatic string-reversal heuristics to prevent noisy false positives on short tokens. CID/Type0 fonts with custom glyph IDs require a `/ToUnicode` CMap (or Identity-Unicode CIDs); subsetted CID fonts that omit `/ToUnicode` cannot be decoded reliably by either `pdftotext` or pure-JS inspection. Always combine structural checks with visual review for RTL documents.
- **Accessibility / WCAG:** Flattening or rasterizing removes recoverable hidden-text leaks, but it strips PDF/UA accessibility tags and produces untagged image-only pages. This tool verifies redaction, not accessibility: flattened output is **not WCAG 2.1 AA compliant on its own** and must be remediated/tagged and tested separately if accessibility is required.
- **Stream filter coverage & decompression safety limits:** The pure-JS fallback decodes `/FlateDecode`, `/ASCIIHexDecode`, and `/ASCII85Decode` (including chained filter pipelines) with caps of 8 MiB per stream / 32 MiB total to guard against zip-bomb PDFs. If a non-image stream uses an unsupported filter (such as `/LZWDecode` or `/RunLengthDecode`) and `qpdf` is not installed, the verifier fails closed with verdict `ERROR` (exit `2`) rather than emitting a false `PASS`.

---

## License

[MIT](./LICENSE)
