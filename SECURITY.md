# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.x` | Supported |
| `< 1.0` | Unsupported |

## Reporting a Vulnerability

Please report security vulnerabilities privately rather than opening a public GitHub issue.

- **Primary (preferred):** [GitHub Security Advisories](https://github.com/gwaydust/pdf-redaction-verifier/security/advisories/new)
- **Alternative email:** `chi.w.chan@waisway.com`

### Expected Response Timeline

- **Acknowledgment:** Within 48 hours (2 business days).
- **Triage & remediation plan:** Within 7 days, with coordinated disclosure once a fix is ready.

### What to Include in a Report

To help us reproduce and resolve the issue quickly, please include:

- The `pdf-redaction-verifier` version (`node verify-redaction.mjs --version`), Node.js version, OS, and external tool versions (`pdftotext`, `qpdf`) if applicable.
- Clear reproduction steps and a minimal **synthetic** PDF fixture demonstrating the issue.
- **Do not send real confidential PDFs, client filings, or real PII.** Always construct or anonymize a synthetic reproducer.
- Expected vs. actual verdict/exit code and the security impact (for example, a false `PASS` missing an embedded leak, parser resource exhaustion/DoS, or command-execution risk).

## Out of Scope

- **Visual / OCR pixel-level verification limitations:** As documented in [README.md](./README.md), this verifier checks extractable text layers, decompressed PDF streams, annotations, and metadata. It does not perform OCR on rasterized page images or visually confirm pixel coverage of redaction bars; human visual inspection remains required.
- **Upstream vulnerabilities in third-party binaries:** Bugs purely within `pdftotext` (Poppler/Xpdf) or `qpdf` should be reported to their respective upstream projects unless they cause `pdf-redaction-verifier` to fail open.
- **Reports containing real confidential documents or unredacted third-party PII.**
