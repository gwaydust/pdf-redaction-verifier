# PDF Redaction Verifier (`pdf-redaction-verifier`)

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/gwaydust/pdf-redaction-verifier/badge)](https://scorecard.dev/viewer/?uri=github.com/gwaydust/pdf-redaction-verifier)

An independent, zero-dependency, MIT-licensed verification harness for testing whether redacted PDFs truly removed sensitive text layers, decompressed PDF streams, incremental revisions, embedded attachments, optional content layers, annotations, and metadata — using third-party tools we do not control (**`pdftotext`**, **`pdfdetach`**, and **`qpdf`**) plus a transparent pure-JS structural fallback.

Built so legal-tech reviewers, attorneys, paralegals, security engineers, and AI assistants can independently verify zero-leak redaction claims on any PDF exported from **BatesLocal** or any other PDF redaction tool.

---

## 30-Second Quickstart

Requires **Node.js >= 20** (zero `npm install` needed — zero runtime dependencies).

### 1. Run the built-in self-test (proves fake black-box overlays FAIL and flattened redactions PASS)

```bash
cd pdf-redaction-verifier
npm test
```

### 2. Verify any redacted PDF of your own

```bash
node verify-redaction.mjs /path/to/redacted.pdf \
  --tokens "Jane Example,000-00-0001,CONFIDENTIAL-TOKEN-99"
```

Or pass tokens via a repeatable flag (safe for tokens containing commas) or a file:

```bash
node verify-redaction.mjs /path/to/redacted.pdf \
  --token "Doe, Jane" \
  --token "000-00-0001" \
  --fail-on-metadata \
  --fail-on-text \
  --md-out ./verification-report.md \
  --json-out ./verification-report.json
```

Or using a tokens file (JSON array, `{ "tokens": [...] }`, or newline-delimited `.txt` with `#` comments):

```bash
node verify-redaction.mjs fixtures/fixture-fake-blackbox-overlay.pdf --tokens-file fixtures/tokens.txt
node verify-redaction.mjs fixtures/fixture-flattened-redacted.pdf --tokens-file fixtures/tokens.json --fail-on-metadata --fail-on-text
```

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

Regenerate all fixtures deterministically with:

```bash
npm run generate-fixtures
```

---

## Honest Limitations

- **No OCR or visual pixel verification:** This harness proves whether **text layers, decompressed PDF streams, annotations, and metadata** are gone. It does **not** run OCR on rasterized page images and cannot visually confirm that a black redaction rectangle fully covers rendered pixels.
- **Human eye check required:** Always visually inspect every redacted page to verify that redaction bars completely cover sensitive text, logos, signatures, handwritten notes, and stamps without misalignment or bleed-through.
- **Encrypted / password-protected & corrupt PDFs:** Password-locked (`/Encrypt`) or structurally corrupt PDFs fail closed with verdict `ERROR` (exit `2`) rather than emitting a false `PASS`.
- **Visual-order RTL text:** While NFKC normalization and BiDi/zero-width control-character stripping handle Arabic presentation forms (`U+FE70–U+FEFF`) and BiDi-wrapped logical text, PDFs that encode right-to-left scripts (Arabic, Hebrew) in reversed visual glyph order rather than logical Unicode order may not match logical query tokens. We intentionally avoid automatic string-reversal heuristics to prevent noisy false positives on short tokens; always combine structural checks with visual review for RTL documents.
- **Stream filter coverage & decompression safety limits:** The pure-JS fallback decodes `/FlateDecode`, `/ASCIIHexDecode`, and `/ASCII85Decode` (including chained filter pipelines) with caps of 8 MiB per stream / 32 MiB total to guard against zip-bomb PDFs. If a non-image stream uses an unsupported filter (such as `/LZWDecode` or `/RunLengthDecode`) and `qpdf` is not installed, the verifier fails closed with verdict `ERROR` (exit `2`) rather than emitting a false `PASS`.

---

## License

[MIT](./LICENSE)
