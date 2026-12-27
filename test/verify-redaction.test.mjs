import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  copyFileSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { deflateSync } from 'node:zlib';

import {
  decodeAscii85Stream,
  decodeAsciiHexStream,
  decodePdfHexString,
  decodePdfLiteralString,
  extractTextFromContentStream,
  inspectPdfBuffer,
} from '../lib/pdf-inspector.mjs';
import { DUMMY_TOKENS, generateAllFixtures } from '../scripts/generate-fixtures.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, '..');
const CLI = join(ROOT, 'verify-redaction.mjs');
const FIXTURES = join(ROOT, 'fixtures');

const UNREDACTED_PDF = join(FIXTURES, 'fixture-unredacted.pdf');
const FAKE_BLACKBOX_PDF = join(FIXTURES, 'fixture-fake-blackbox-overlay.pdf');
const FLATTENED_PDF = join(FIXTURES, 'fixture-flattened-redacted.pdf');
const TOKENS_JSON = join(FIXTURES, 'tokens.json');
const TOKENS_TXT = join(FIXTURES, 'tokens.txt');

function runCli(args, envOverride = null) {
  return spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf8',
    shell: false,
    timeout: 30_000,
    env: envOverride ? { ...process.env, ...envOverride } : process.env,
  });
}

/**
 * Environment with PATH stripped to only Node's directory (no pdftotext or qpdf)
 * so pure-JS-only fail-closed behavior is deterministically exercised.
 */
function pureJsOnlyEnv() {
  const nodeDir = dirname(process.execPath);
  return { PATH: nodeDir, Path: nodeDir };
}

/**
 * Minimal deterministic PDF 1.4 builder for targeted security regression fixtures.
 */
function buildTestPdf(objects, trailerExtras = '') {
  const chunks = [];
  let offset = 0;
  const push = (part) => {
    const buf = Buffer.isBuffer(part) ? part : Buffer.from(part, 'latin1');
    chunks.push(buf);
    offset += buf.length;
  };
  push('%PDF-1.4\n');
  const offsets = [0];
  for (let i = 0; i < objects.length; i++) {
    offsets.push(offset);
    push(`${i + 1} 0 obj\n`);
    push(objects[i]);
    push('\nendobj\n');
  }
  const xrefOffset = offset;
  push(`xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`);
  for (let i = 1; i < offsets.length; i++) {
    push(`${String(offsets[i]).padStart(10, '0')} 00000 n \n`);
  }
  push(
    `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R${trailerExtras} >>\nstartxref\n${xrefOffset}\n%%EOF\n`
  );
  return Buffer.concat(chunks);
}

/**
 * Minimal ASCII85 encoder for test fixtures.
 */
function encodeAscii85(inputBuf) {
  const out = [];
  for (let i = 0; i < inputBuf.length; i += 4) {
    const remaining = Math.min(4, inputBuf.length - i);
    const b0 = inputBuf[i] ?? 0;
    const b1 = remaining > 1 ? inputBuf[i + 1] : 0;
    const b2 = remaining > 2 ? inputBuf[i + 2] : 0;
    const b3 = remaining > 3 ? inputBuf[i + 3] : 0;
    const val = ((b0 << 24) | (b1 << 16) | (b2 << 8) | b3) >>> 0;
    if (remaining === 4 && val === 0) {
      out.push('z');
      continue;
    }
    const digits = new Array(5);
    let tmp = val;
    for (let d = 4; d >= 0; d--) {
      digits[d] = String.fromCharCode((tmp % 85) + 33);
      tmp = Math.floor(tmp / 85);
    }
    out.push(digits.slice(0, remaining + 1).join(''));
  }
  out.push('~>');
  return Buffer.from(out.join(''), 'ascii');
}

function withTempDir(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'redaction-verifier-test-'));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe('PDF Redaction Verifier — End-to-End Fixtures', () => {
  it('FAILS (exit 1) on fixture-unredacted.pdf with leaks in text, streams, metadata, XMP, and annotations', () => {
    const res = runCli([UNREDACTED_PDF, '--tokens-file', TOKENS_JSON, '--format', 'json']);
    assert.equal(res.status, 1, `Expected exit 1, got ${res.status}. stderr=${res.stderr}`);

    const report = JSON.parse(res.stdout);
    assert.equal(report.verdict, 'FAIL');
    assert.equal(report.exitCode, 1);
    assert.match(report.file.sha256, /^[0-9a-f]{64}$/);
    assert.equal(report.tokenChecks.length, DUMMY_TOKENS.length);

    for (const check of report.tokenChecks) {
      assert.equal(check.status, 'LEAKED', `Expected token ${check.token} to be LEAKED`);
      assert.ok(check.foundIn.length > 0);
    }

    // Verify metadata, XMP, and annotation detection
    assert.ok(report.metadata.sensitiveInfoKeyNames.includes('Author'));
    assert.ok(report.metadata.sensitiveInfoKeyNames.includes('Creator'));
    assert.ok(report.metadata.sensitiveInfoKeyNames.includes('Title'));
    assert.ok(report.metadata.sensitiveInfoKeyNames.includes('Subject'));
    assert.ok(report.metadata.sensitiveInfoKeyNames.includes('Keywords'));
    assert.equal(report.metadata.xmpPresent, true);
    assert.ok(report.metadata.xmpTokenLeaks.includes('Jane Example'));
    assert.ok(report.metadata.annotationCount >= 1);
    assert.ok(report.metadata.annotationTokenLeaks.includes('CONFIDENTIAL-TOKEN-99'));

    // Pure-JS fallback must always report VERIFIED honestly
    assert.equal(report.engines.fallback_pure_js.status, 'VERIFIED');
    assert.ok(report.engines.fallback_pure_js.extractableBytes > 0);

    // External pdftotext (if installed on this host) must also catch all 5 tokens
    if (report.engines.external_pdftotext.status === 'VERIFIED') {
      assert.equal(report.engines.external_pdftotext.matchedTokens.length, DUMMY_TOKENS.length);
      assert.ok(report.engines.external_pdftotext.extractableBytes > 0);
    }
  });

  it('FAILS (exit 1) on fixture-fake-blackbox-overlay.pdf with 100% token leaks despite black rectangles', () => {
    const res = runCli([FAKE_BLACKBOX_PDF, '--tokens-file', TOKENS_TXT, '--format', 'json']);
    assert.equal(res.status, 1, `Expected exit 1, got ${res.status}. stderr=${res.stderr}`);

    const report = JSON.parse(res.stdout);
    assert.equal(report.verdict, 'FAIL');
    assert.equal(report.tokenChecks.length, DUMMY_TOKENS.length);
    for (const check of report.tokenChecks) {
      assert.equal(
        check.status,
        'LEAKED',
        `Fake black-box overlay must leak token ${check.token}`
      );
    }
    assert.ok(report.metadata.sensitiveInfoKeyNames.includes('Author'));
    if (report.engines.external_pdftotext.status === 'VERIFIED') {
      assert.equal(report.engines.external_pdftotext.matchedTokens.length, DUMMY_TOKENS.length);
    }
  });

  it('PASSES (exit 0) on fixture-flattened-redacted.pdf with 0 leaks and 0 extractable text bytes', () => {
    const res = runCli([
      FLATTENED_PDF,
      '--tokens-file',
      TOKENS_JSON,
      '--fail-on-metadata',
      '--fail-on-text',
      '--builtin-patterns',
      '--format',
      'json',
    ]);
    assert.equal(res.status, 0, `Expected exit 0, got ${res.status}. stderr=${res.stderr}`);

    const report = JSON.parse(res.stdout);
    assert.equal(report.verdict, 'PASS');
    assert.equal(report.exitCode, 0);
    assert.equal(report.tokenChecks.every((c) => c.status === 'CLEAN'), true);
    assert.equal(report.patternChecks.length, 0);
    assert.equal(report.metadata.sensitiveInfoKeyNames.length, 0);
    assert.equal(report.metadata.xmpPresent, false);
    assert.equal(report.metadata.annotationCount, 0);
    assert.equal(report.engines.fallback_pure_js.extractableBytes, 0);
    assert.equal(report.engines.fallback_pure_js.imageStreamsSkipped, 1);

    if (report.engines.external_pdftotext.status === 'VERIFIED') {
      assert.equal(report.engines.external_pdftotext.extractableBytes, 0);
      assert.equal(report.engines.external_pdftotext.matchedTokens.length, 0);
    }
  });
});

describe('PDF Redaction Verifier — CLI Flags, Outputs & Exit Codes', () => {
  it('supports --tokens-file as bare JSON array, --json-out, and --md-out', () => {
    withTempDir((dir) => {
      const bareJson = join(dir, 'bare-tokens.json');
      const jsonOut = join(dir, 'out', 'report.json');
      const mdOut = join(dir, 'out', 'report.md');
      writeFileSync(bareJson, JSON.stringify(['Jane Example', '000-00-0001']), 'utf8');

      const res = runCli([
        FAKE_BLACKBOX_PDF,
        '--tokens-file',
        bareJson,
        '--json-out',
        jsonOut,
        '--md-out',
        mdOut,
      ]);
      assert.equal(res.status, 1);
      assert.ok(existsSync(jsonOut), 'Expected --json-out file to exist');
      assert.ok(existsSync(mdOut), 'Expected --md-out file to exist');

      const parsed = JSON.parse(readFileSync(jsonOut, 'utf8'));
      assert.equal(parsed.verdict, 'FAIL');
      assert.equal(parsed.tokenChecks.length, 2);

      const md = readFileSync(mdOut, 'utf8');
      assert.ok(md.includes('# PDF Redaction Verification Report — FAIL'));
      assert.ok(md.includes('## Limitations'));
      assert.ok(md.includes(parsed.file.sha256));
    });
  });

  it('supports --tokens CSV and repeatable --token flags', () => {
    const res = runCli([
      FAKE_BLACKBOX_PDF,
      '--tokens',
      'Jane Example,000-00-0001',
      '--token',
      'CONFIDENTIAL-TOKEN-99',
      '--format',
      'json',
    ]);
    assert.equal(res.status, 1);
    const report = JSON.parse(res.stdout);
    assert.equal(report.tokenChecks.length, 3);
    assert.equal(report.tokenChecks.every((c) => c.status === 'LEAKED'), true);
  });

  it('enforces --fail-on-metadata when tokens do not match but sensitive /Info keys survive', () => {
    const passRes = runCli([
      FAKE_BLACKBOX_PDF,
      '--token',
      'NON-EXISTENT-SENTINEL-TOKEN',
      '--format',
      'json',
    ]);
    assert.equal(passRes.status, 0);
    const passReport = JSON.parse(passRes.stdout);
    assert.equal(passReport.verdict, 'PASS');
    assert.ok(passReport.metadata.sensitiveInfoKeyNames.length > 0);

    const failRes = runCli([
      FAKE_BLACKBOX_PDF,
      '--token',
      'NON-EXISTENT-SENTINEL-TOKEN',
      '--fail-on-metadata',
      '--format',
      'json',
    ]);
    assert.equal(failRes.status, 1);
    const failReport = JSON.parse(failRes.stdout);
    assert.equal(failReport.verdict, 'FAIL');
    assert.match(failReport.summary, /sensitive metadata present/i);
  });

  it('enforces --fail-on-text when extractable text survives even if token is absent', () => {
    const res = runCli([
      FAKE_BLACKBOX_PDF,
      '--token',
      'NON-EXISTENT-SENTINEL-TOKEN',
      '--fail-on-text',
      '--format',
      'json',
    ]);
    assert.equal(res.status, 1);
    const report = JSON.parse(res.stdout);
    assert.equal(report.verdict, 'FAIL');
    assert.match(report.summary, /extractable text byte/i);
  });

  it('detects built-in PII patterns with --builtin-patterns', () => {
    const res = runCli([UNREDACTED_PDF, '--builtin-patterns', '--format', 'json']);
    assert.equal(res.status, 1);
    const report = JSON.parse(res.stdout);
    const ids = report.patternChecks.map((p) => p.id);
    assert.ok(ids.includes('us_ssn'));
    assert.ok(ids.includes('email'));
    assert.ok(ids.includes('us_phone'));
  });

  it('returns exit code 2 for missing file, non-PDF file, missing tokens, and invalid flags', () => {
    const missing = runCli(['does-not-exist.pdf', '--token', 'abc']);
    assert.equal(missing.status, 2);

    const noTokens = runCli([FLATTENED_PDF]);
    assert.equal(noTokens.status, 2);

    const badFlag = runCli([FLATTENED_PDF, '--not-a-real-flag']);
    assert.equal(badFlag.status, 2);

    withTempDir((dir) => {
      const notPdf = join(dir, 'fake.pdf');
      writeFileSync(notPdf, 'hello plain text not a pdf', 'utf8');
      const res = runCli([notPdf, '--token', 'hello']);
      assert.equal(res.status, 2);

      const badJson = join(dir, 'bad.json');
      writeFileSync(badJson, '{ broken json', 'utf8');
      const res2 = runCli([FLATTENED_PDF, '--tokens-file', badJson]);
      assert.equal(res2.status, 2);
    });
  });

  it('safely handles filenames containing spaces and shell metacharacters without command injection', () => {
    withTempDir((dir) => {
      const trickyName = join(dir, 'client (copy) & $test.pdf');
      copyFileSync(FLATTENED_PDF, trickyName);
      const res = runCli([trickyName, '--token', 'Jane Example', '--format', 'json']);
      assert.equal(res.status, 0);
      const report = JSON.parse(res.stdout);
      assert.equal(report.verdict, 'PASS');
      assert.equal(report.file.basename, 'client (copy) & $test.pdf');
    });
  });
});

describe('Pure-JS Inspector Unit Tests & Determinism', () => {
  it('decodes PDF literal escapes and UTF-16BE / ASCII hex strings', () => {
    assert.equal(decodePdfLiteralString('Phone: \\(555\\) 010-0199'), 'Phone: (555) 010-0199');
    assert.equal(decodePdfLiteralString('Octal \\101\\102'), 'Octal AB');
    // UTF-16BE BOM + "Jane"
    assert.equal(decodePdfHexString('FEFF004A0061006E0065'), 'Jane');
    // ASCII hex "SSN"
    assert.equal(decodePdfHexString('53534E'), 'SSN');
  });

  it('detects UTF-16BE hex-encoded /Info metadata tokens', () => {
    // "Jane Example" in UTF-16BE hex
    const utf16Hex =
      'FEFF' +
      Array.from('Jane Example')
        .map((c) => c.charCodeAt(0).toString(16).padStart(4, '0'))
        .join('');
    const minimalPdf = Buffer.from(
      `%PDF-1.4\n1 0 obj\n<< /Author <${utf16Hex}> >>\nendobj\n%%EOF\n`,
      'latin1'
    );
    const result = inspectPdfBuffer(minimalPdf, { tokens: ['Jane Example'] });
    assert.ok(result.matchedTokens.includes('Jane Example'));
    assert.ok(result.tokenLocations['Jane Example'].includes('metadata_info'));
  });

  it('enforces FlateDecode decompression cap to guard against zip bombs', () => {
    const bigText = 'A'.repeat(200_000);
    const compressed = deflateSync(Buffer.from(bigText, 'latin1'));
    const header = Buffer.from(
      `%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode /Length ${compressed.length} >>\nstream\n`,
      'latin1'
    );
    const footer = Buffer.from('\nendstream\nendobj\n%%EOF\n', 'latin1');
    const bombPdf = Buffer.concat([header, compressed, footer]);

    const result = inspectPdfBuffer(bombPdf, {
      tokens: ['AAA'],
      maxSingleStreamBytes: 4096,
      maxTotalInflatedBytes: 4096,
    });
    assert.equal(result.decompressionCapped, true);
  });

  it('generates byte-identical deterministic synthetic fixtures', () => {
    withTempDir((dir) => {
      const generated = generateAllFixtures(dir);
      assert.deepEqual(readFileSync(generated.unredacted), readFileSync(UNREDACTED_PDF));
      assert.deepEqual(readFileSync(generated.fakeBlackbox), readFileSync(FAKE_BLACKBOX_PDF));
      assert.deepEqual(readFileSync(generated.flattened), readFileSync(FLATTENED_PDF));
    });
  });
});

describe('Security & Fail-Closed Regression Tests', () => {
  it('fails closed (exit 2, ERROR) on encrypted /Encrypt PDF — never false PASS', () => {
    withTempDir((dir) => {
      const encryptedPdf = buildTestPdf(
        [
          '<< /Type /Catalog /Pages 2 0 R >>',
          '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
          '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>',
          '<< /Filter /Standard /V 2 /R 3 /Length 128 /P -4 /O <00112233445566778899AABBCCDDEEFF> /U <00112233445566778899AABBCCDDEEFF> >>',
        ],
        ' /Encrypt 4 0 R'
      );
      const pdfPath = join(dir, 'encrypted.pdf');
      writeFileSync(pdfPath, encryptedPdf);

      // Normal mode (with whatever external binaries are installed)
      const normalRes = runCli([pdfPath, '--token', 'Jane Example', '--format', 'json']);
      assert.equal(normalRes.status, 2, `Expected exit 2, got ${normalRes.status}`);
      const normalReport = JSON.parse(normalRes.stdout);
      assert.equal(normalReport.verdict, 'ERROR');
      assert.equal(normalReport.engines.fallback_pure_js.encrypted, true);

      // Pure-JS-only mode (PATH stripped)
      const pureRes = runCli(
        [pdfPath, '--token', 'Jane Example', '--format', 'json'],
        pureJsOnlyEnv()
      );
      assert.equal(pureRes.status, 2, `Expected exit 2 in pure-JS mode, got ${pureRes.status}`);
      const pureReport = JSON.parse(pureRes.stdout);
      assert.equal(pureReport.verdict, 'ERROR');
      assert.equal(pureReport.engines.fallback_pure_js.encrypted, true);
    });
  });

  it('fails closed (exit 2, ERROR) on corrupt %PDF-1.4 garbage PDF — never false PASS', () => {
    withTempDir((dir) => {
      const corruptPath = join(dir, 'corrupt.pdf');
      writeFileSync(corruptPath, '%PDF-1.4 garbage not a real pdf structure at all', 'latin1');

      const normalRes = runCli([corruptPath, '--token', 'Jane Example', '--format', 'json']);
      assert.equal(normalRes.status, 2, `Expected exit 2, got ${normalRes.status}`);
      const normalReport = JSON.parse(normalRes.stdout);
      assert.equal(normalReport.verdict, 'ERROR');
      assert.equal(normalReport.engines.fallback_pure_js.corrupt, true);
      assert.ok(normalReport.engines.fallback_pure_js.corruptReasons.length > 0);

      const pureRes = runCli(
        [corruptPath, '--token', 'Jane Example', '--format', 'json'],
        pureJsOnlyEnv()
      );
      assert.equal(pureRes.status, 2);
      const pureReport = JSON.parse(pureRes.stdout);
      assert.equal(pureReport.verdict, 'ERROR');
      assert.equal(pureReport.engines.fallback_pure_js.corrupt, true);
    });
  });

  it('scans 64k unmatched "(" and 64k unmatched "[" streams in linear O(n) time (< 200ms)', () => {
    const unmatchedParens = `BT\n${'('.repeat(65_536)} CONFIDENTIAL-TOKEN-99\nET`;
    const t0 = performance.now();
    const resParens = extractTextFromContentStream(unmatchedParens);
    const elapsedParensMs = performance.now() - t0;
    assert.ok(
      elapsedParensMs < 200,
      `64k unmatched '(' took ${elapsedParensMs.toFixed(2)}ms (expected < 200ms)`
    );
    assert.ok(resParens.text.includes('CONFIDENTIAL-TOKEN-99'));

    const unmatchedBrackets = `BT\n${'['.repeat(65_536)} (CONFIDENTIAL-TOKEN-99) Tj\nET`;
    const t1 = performance.now();
    const resBrackets = extractTextFromContentStream(unmatchedBrackets);
    const elapsedBracketsMs = performance.now() - t1;
    assert.ok(
      elapsedBracketsMs < 200,
      `64k unmatched '[' took ${elapsedBracketsMs.toFixed(2)}ms (expected < 200ms)`
    );
    assert.ok(resBrackets.text.includes('CONFIDENTIAL-TOKEN-99'));
  });

  it('decodes /ASCIIHexDecode, /ASCII85Decode, and chained [/ASCII85Decode /FlateDecode] in pure-JS-only mode', () => {
    // Unit checks on decoders
    const hexOut = decodeAsciiHexStream(Buffer.from('4A 61 6E 65>', 'ascii'), 1024);
    assert.equal(hexOut.ok, true);
    assert.equal(hexOut.buffer.toString('utf8'), 'Jane');

    const a85Payload = Buffer.from('Hello\x00\x00\x00\x00World!', 'latin1');
    const a85Encoded = encodeAscii85(a85Payload);
    const a85Out = decodeAscii85Stream(a85Encoded, 1024);
    assert.equal(a85Out.ok, true);
    assert.deepEqual(a85Out.buffer, a85Payload);

    withTempDir((dir) => {
      const content = 'BT /F1 12 Tf 72 720 Td (Secret: CONFIDENTIAL-TOKEN-99) Tj ET\n';

      // 1. /ASCIIHexDecode PDF
      const hexStream = `${Buffer.from(content, 'latin1').toString('hex').toUpperCase()}>`;
      const hexPdf = buildTestPdf([
        '<< /Type /Catalog /Pages 2 0 R >>',
        '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
        '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
        `<< /Filter /ASCIIHexDecode /Length ${hexStream.length} >>\nstream\n${hexStream}\nendstream`,
      ]);
      const hexPath = join(dir, 'asciihex.pdf');
      writeFileSync(hexPath, hexPdf);

      const hexRes = runCli(
        [hexPath, '--token', 'CONFIDENTIAL-TOKEN-99', '--format', 'json'],
        pureJsOnlyEnv()
      );
      assert.equal(hexRes.status, 1, `Expected exit 1 on ASCIIHexDecode leak, got ${hexRes.status}`);
      const hexReport = JSON.parse(hexRes.stdout);
      assert.equal(hexReport.verdict, 'FAIL');
      assert.equal(hexReport.engines.external_pdftotext.status, 'NOT_INSTALLED');
      assert.equal(hexReport.tokenChecks[0].status, 'LEAKED');

      // 2. /ASCII85Decode PDF
      const a85Stream = encodeAscii85(Buffer.from(content, 'latin1'));
      const a85Pdf = buildTestPdf([
        '<< /Type /Catalog /Pages 2 0 R >>',
        '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
        '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
        Buffer.concat([
          Buffer.from(`<< /Filter /ASCII85Decode /Length ${a85Stream.length} >>\nstream\n`, 'latin1'),
          a85Stream,
          Buffer.from('\nendstream', 'latin1'),
        ]),
      ]);
      const a85Path = join(dir, 'ascii85.pdf');
      writeFileSync(a85Path, a85Pdf);

      const a85Res = runCli(
        [a85Path, '--token', 'CONFIDENTIAL-TOKEN-99', '--format', 'json'],
        pureJsOnlyEnv()
      );
      assert.equal(a85Res.status, 1, `Expected exit 1 on ASCII85Decode leak, got ${a85Res.status}`);
      const a85Report = JSON.parse(a85Res.stdout);
      assert.equal(a85Report.verdict, 'FAIL');
      assert.equal(a85Report.tokenChecks[0].status, 'LEAKED');

      // 3. Filter pipeline [/ASCII85Decode /FlateDecode]
      const deflated = deflateSync(Buffer.from(content, 'latin1'));
      const chainedStream = encodeAscii85(deflated);
      const chainedPdf = buildTestPdf([
        '<< /Type /Catalog /Pages 2 0 R >>',
        '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
        '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
        Buffer.concat([
          Buffer.from(
            `<< /Filter [/ASCII85Decode /FlateDecode] /Length ${chainedStream.length} >>\nstream\n`,
            'latin1'
          ),
          chainedStream,
          Buffer.from('\nendstream', 'latin1'),
        ]),
      ]);
      const chainedPath = join(dir, 'chained-a85-flate.pdf');
      writeFileSync(chainedPath, chainedPdf);

      const chainedRes = runCli(
        [chainedPath, '--token', 'CONFIDENTIAL-TOKEN-99', '--format', 'json'],
        pureJsOnlyEnv()
      );
      assert.equal(chainedRes.status, 1);
      const chainedReport = JSON.parse(chainedRes.stdout);
      assert.equal(chainedReport.verdict, 'FAIL');
      assert.equal(chainedReport.tokenChecks[0].status, 'LEAKED');
    });
  });

  it('fails closed (exit 2, ERROR) on unsupported non-image stream filter (/LZWDecode) without external qpdf', () => {
    withTempDir((dir) => {
      const dummyLzw = Buffer.from([0x80, 0x0b, 0x60, 0x50, 0x22, 0x0c, 0x0c, 0x85, 0x01]);
      const lzwPdf = buildTestPdf([
        '<< /Type /Catalog /Pages 2 0 R >>',
        '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>',
        Buffer.concat([
          Buffer.from(`<< /Filter /LZWDecode /Length ${dummyLzw.length} >>\nstream\n`, 'latin1'),
          dummyLzw,
          Buffer.from('\nendstream', 'latin1'),
        ]),
      ]);
      const lzwPath = join(dir, 'lzw-stream.pdf');
      writeFileSync(lzwPath, lzwPdf);

      const res = runCli(
        [lzwPath, '--token', 'Jane Example', '--format', 'json'],
        pureJsOnlyEnv()
      );
      assert.equal(res.status, 2, `Expected exit 2 on unsupported /LZWDecode, got ${res.status}`);
      const report = JSON.parse(res.stdout);
      assert.equal(report.verdict, 'ERROR');
      assert.equal(report.engines.fallback_pure_js.status, 'INCOMPLETE');
      assert.ok(report.engines.fallback_pure_js.unsupportedFilters.includes('LZWDecode'));
    });
  });

  it('renders 3-state ERROR badge in Markdown when --require-external is unmet', () => {
    const res = runCli(
      [FLATTENED_PDF, '--token', 'Jane Example', '--require-external', '--format', 'md'],
      pureJsOnlyEnv()
    );
    assert.equal(res.status, 2);
    assert.ok(res.stdout.includes('# PDF Redaction Verification Report — ERROR'));
    assert.ok(res.stdout.includes('- **Verdict:** **ERROR** (exit code `2`)'));
    assert.equal(res.stdout.includes('# PDF Redaction Verification Report — FAIL'), false);
  });

  it('renders INSPECTED verdict (not PASS) for --inspect-only when text/metadata exists', () => {
    const jsonRes = runCli([UNREDACTED_PDF, '--inspect-only', '--format', 'json']);
    assert.equal(jsonRes.status, 0);
    const report = JSON.parse(jsonRes.stdout);
    assert.equal(report.verdict, 'INSPECTED');
    assert.match(report.summary, /^INSPECTED/);

    const mdRes = runCli([UNREDACTED_PDF, '--inspect-only', '--format', 'md']);
    assert.equal(mdRes.status, 0);
    assert.ok(mdRes.stdout.includes('# PDF Redaction Verification Report — INSPECTED'));
    assert.equal(mdRes.stdout.includes('# PDF Redaction Verification Report — PASS'), false);

    const textRes = runCli([UNREDACTED_PDF, '--inspect-only']);
    assert.equal(textRes.status, 0);
    assert.ok(textRes.stdout.includes('VERDICT: INSPECTED'));
    assert.equal(textRes.stdout.includes('VERDICT: PASS'), false);
  });
});
