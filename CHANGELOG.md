# Changelog

All notable changes to `pdf-redaction-verifier` are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses semantic versioning tags (`v1.1.0`, `v1.2.0`, `v1.2.1`, `v1.2.2`).

## [1.2.2] - 2027-01-02

### Changed

- Bumped `package.json` version from `1.1.0` to `1.2.2` (tags `v1.2.0` and `v1.2.1` were created while `package.json` still declared `1.1.0`).
- Updated `verify-redaction.mjs` so CLI `--version`, JSON report `tool.version`, and report `schemaVersion` all report `1.2.2` consistently with `package.json`; synchronized test expectations.
- Added a `files` allowlist to `package.json` so `npm pack` ships only `verify-redaction.mjs`, `lib/`, `README.md`, `LICENSE`, and `package.json` — not `fixtures/`, `test/`, `scripts/`, or `.github/`.
- Added a `pdf-redaction-verifier` binary alias alongside `verify-redaction` (both point to `verify-redaction.mjs`) so `npx -y pdf-redaction-verifier <file.pdf>` resolves the package-name command.
- Added a concise `CHANGELOG.md`.

### Documentation

- Rewrote the README Quick Start with `npx -y pdf-redaction-verifier`, `npm install -g pdf-redaction-verifier`, and source-clone fallback instructions, plus the explicit `npm exec --package=pdf-redaction-verifier -- ...` form.
- Documented optional Poppler (`pdftotext`, `pdfdetach`) and `qpdf` installation, multilingual verification (v1.2.0 + v1.2.1), and `--no-external`.
- Added an accessibility/WCAG note: flattening removes recoverable hidden-text layers but strips PDF/UA accessibility tags and is not WCAG 2.1 AA compliant on its own.

## [1.2.1] - 2026-12-30

### Fixed

- `pdftotext` RTL fallback now uses Poppler `-bbox -raw` word output when `-layout` applies visual BiDi reordering, recovering logical-order Arabic/Hebrew tokens without blind string-reversal heuristics (commit `7042df2`, merged in `5f8073f`).
- Extended RTL/BiDi detection to include `U+200F`, `U+202B`, `U+202E`, and `U+2067`.
- `extractPopplerBboxText` strictly ignores `<head>` metadata, decodes the five Poppler XML entities in a single pass, and reconstructs spacing/line/page breaks from word bounding boxes.
- Preserved `-raw` fallback compatibility with Xpdf (which lacks `-bbox`).

### Added

- `runPdftotext` accepts an injectable `_spawnSync` for deterministic Poppler/Xpdf tests.

## [1.2.0] - 2026-12-30

### Added

- Multilingual verification fixtures and tests: CJK (Chinese, Japanese, Korean), Arabic/RTL, Cyrillic/Latin, accented Latin (NFC/NFD), and split text runs (commit `465d326`).
- `/ToUnicode` CMap decoding (`beginbfchar` / `beginbfrange`) for CID/Type0 fonts with custom glyph IDs.
- Adjacent same-line text-run joining across `Tj`, `TJ`, `'`, `"`, same-line `Td`/`Tm`, and font switches.
- Conservative Cyrillic/Greek-to-Latin confusable homoglyph folding for tokens of 6+ characters when a homoglyph is present.
- WinAnsi `0x80`–`0x9F` literal-string decoding.
- `--no-external` CLI flag to disable `pdftotext`/`qpdf`/`pdfdetach` and run the pure-JS fallback exclusively.
- Report output now records `confusableHomoglyphFolding`, `adjacentTextRunsJoined`, and `toUnicodeCMapDecoding` in `comparisonConfig`.
- Honest limitations for visual-order RTL in pure-JS mode and custom-CID fonts lacking `/ToUnicode`.

## [1.1.0] - 2026-12-27

### Added

- Incremental-save / multiple-revision detection (`%%EOF` and `startxref` counts) and `--fail-on-incremental`.
- Embedded attachment detection (`/EmbeddedFiles`, `/FileAttachment`, `/Filespec`) with optional `pdfdetach -list` integration and `--fail-on-attachments`.
- Optional Content Group / hidden layer detection (`/OCProperties`, `/OCGs`, `/OCMD`) and `--fail-on-ocg`.
- `--strict` policy alias enabling metadata, incremental, attachment, and OCG failure checks (not `--fail-on-text`).
- Unicode NFKC normalization plus BiDi and zero-width control-character stripping for token matching, recorded in `comparisonConfig`.
- Synthetic fixtures and tests for incremental saves, embedded attachments, OCG layers, and Unicode/BiDi obfuscation.
- Markdown and terminal reports now include `external_pdfdetach` status, structural security checks, and `comparisonConfig`, with safe Markdown-code escaping for untrusted attachment filenames.

### Fixed

- Anchored stream token regex, O(n) attachment name extraction, and `/EF` detection hardening (`098af95`).

### Security & CI

- Added `SECURITY.md`, OpenSSF Scorecard workflow/badge, read-only CI permissions, and direct `node --test` fallback in stripped-PATH CI (`5f2f74e`, `430d6af`, `042b9e5`).

## [1.0.0] - 2026-12-27

- Initial public release: zero-dependency MIT-licensed PDF redaction verification harness with optional `pdftotext`, `qpdf`, and `pdfdetach` engines, synthetic fixtures, `--format`/`--json-out`/`--md-out` reports, and `--fail-on-metadata`/`--fail-on-text` policy flags.
