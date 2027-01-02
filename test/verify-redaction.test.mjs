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
  decodeBufferWithCMap,
  decodePdfHexString,
  decodePdfLiteralString,
  detectAttachments,
  detectIncrementalUpdates,
  detectOptionalContentLayers,
  extractTextFromContentStream,
  findTokenMatches,
  inspectPdfBuffer,
  MIN_HOMOGLYPH_TOKEN_LENGTH,
  normalizeForMatching,
  parseToUnicodeCMap,
  stripPdfComments,
  STRIPPED_CODE_POINTS,
} from '../lib/pdf-inspector.mjs';
import { formatMarkdown } from '../lib/formatters.mjs';
import {
  extractPopplerBboxText,
  parsePdfdetachListOutput,
  runPdftotext,
} from '../lib/external-engines.mjs';
import {
  DUMMY_ACCENTED_NFC_TOKEN,
  DUMMY_ACCENTED_NFD_TOKEN,
  DUMMY_ARABIC_BASE_TOKEN,
  DUMMY_ARABIC_BENIGN_TOKEN,
  DUMMY_ARABIC_CONTENT_TOKEN,
  DUMMY_ARABIC_ISOLATE_TOKEN,
  DUMMY_ARABIC_PRESENTATION_FORM,
  DUMMY_ARABIC_SHAPED_BASE_TOKEN,
  DUMMY_BIDI_OBFUSCATED_TOKEN,
  DUMMY_CJK_BENIGN_TOKEN,
  DUMMY_CJK_CHINESE_TOKEN,
  DUMMY_CJK_JAPANESE_TOKEN,
  DUMMY_CJK_KOREAN_TOKEN,
  DUMMY_CYRILLIC_BENIGN_TOKEN,
  DUMMY_CYRILLIC_TOKEN,
  DUMMY_HOMOGLYPH_TOKEN,
  DUMMY_SPLIT_ADJACENT_TJ_TOKEN,
  DUMMY_SPLIT_CJK_TJ_TOKEN,
  DUMMY_SPLIT_DASH_GUARD_TOKEN,
  DUMMY_SPLIT_FONT_SWITCH_TOKEN,
  DUMMY_SPLIT_SAME_LINE_TD_TOKEN,
  DUMMY_SPLIT_SAME_LINE_TM_TOKEN,
  DUMMY_SPLIT_TJ_KERNING_TOKEN,
  DUMMY_SPLIT_TJ_SPACED_TOKEN,
  DUMMY_SPLIT_WRAPPED_PHRASE_TOKEN,
  DUMMY_TOKENS,
  DUMMY_WINANSI_EXTRA_TOKEN,
  generateAllFixtures,
} from '../scripts/generate-fixtures.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, '..');
const CLI = join(ROOT, 'verify-redaction.mjs');
const FIXTURES = join(ROOT, 'fixtures');

const UNREDACTED_PDF = join(FIXTURES, 'fixture-unredacted.pdf');
const FAKE_BLACKBOX_PDF = join(FIXTURES, 'fixture-fake-blackbox-overlay.pdf');
const FLATTENED_PDF = join(FIXTURES, 'fixture-flattened-redacted.pdf');
const INCREMENTAL_PDF = join(FIXTURES, 'fixture-incremental-save.pdf');
const ATTACHMENT_PDF = join(FIXTURES, 'fixture-embedded-attachment.pdf');
const OCG_PDF = join(FIXTURES, 'fixture-ocg-layer.pdf');
const UNICODE_BIDI_PDF = join(FIXTURES, 'fixture-unicode-bidi-arabic.pdf');
const MULTILINGUAL_CJK_PDF = join(FIXTURES, 'fixture-multilingual-cjk.pdf');
const MULTILINGUAL_ARABIC_RTL_PDF = join(FIXTURES, 'fixture-multilingual-arabic-rtl.pdf');
const MULTILINGUAL_CYRILLIC_LATIN_PDF = join(FIXTURES, 'fixture-multilingual-cyrillic-latin.pdf');
const SPLIT_TEXT_RUNS_PDF = join(FIXTURES, 'fixture-split-text-runs.pdf');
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
      '--fail-on-incremental',
      '--fail-on-attachments',
      '--fail-on-ocg',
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
    assert.equal(report.incrementalUpdates.detected, false);
    assert.equal(report.incrementalUpdates.eofCount, 1);
    assert.equal(report.incrementalUpdates.startxrefCount, 1);
    assert.equal(report.attachments.detected, false);
    assert.equal(report.attachments.count, 0);
    assert.deepEqual(report.attachments.names, []);
    assert.equal(report.optionalContentLayers.detected, false);
    assert.deepEqual(report.optionalContentLayers.markersFound, []);
    assert.equal(report.comparisonConfig.unicodeNormalization, 'NFKC');
    assert.equal(report.comparisonConfig.strippedBidiAndZeroWidthChars, true);
    assert.equal(report.comparisonConfig.tokensCheckedCount, DUMMY_TOKENS.length);
    assert.equal(report.engines.fallback_pure_js.extractableBytes, 0);
    assert.equal(report.engines.fallback_pure_js.imageStreamsSkipped, 1);

    if (report.engines.external_pdftotext.status === 'VERIFIED') {
      assert.equal(report.engines.external_pdftotext.extractableBytes, 0);
      assert.equal(report.engines.external_pdftotext.matchedTokens.length, 0);
    }

    // Also verify --strict passes on fixture-flattened-redacted.pdf
    const strictRes = runCli([
      FLATTENED_PDF,
      '--tokens-file',
      TOKENS_JSON,
      '--strict',
      '--format',
      'json',
    ]);
    assert.equal(strictRes.status, 0);
    const strictReport = JSON.parse(strictRes.stdout);
    assert.equal(strictReport.verdict, 'PASS');
    assert.equal(strictReport.policy.strict, true);
    assert.equal(strictReport.policy.failOnMetadata, true);
    assert.equal(strictReport.policy.failOnIncremental, true);
    assert.equal(strictReport.policy.failOnAttachments, true);
    assert.equal(strictReport.policy.failOnOcg, true);
    assert.equal(strictReport.policy.failOnText, false);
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
      assert.deepEqual(readFileSync(generated.incrementalSave), readFileSync(INCREMENTAL_PDF));
      assert.deepEqual(readFileSync(generated.embeddedAttachment), readFileSync(ATTACHMENT_PDF));
      assert.deepEqual(readFileSync(generated.ocgLayer), readFileSync(OCG_PDF));
      assert.deepEqual(readFileSync(generated.unicodeBidiArabic), readFileSync(UNICODE_BIDI_PDF));
      assert.deepEqual(readFileSync(generated.multilingualCjk), readFileSync(MULTILINGUAL_CJK_PDF));
      assert.deepEqual(
        readFileSync(generated.multilingualArabicRtl),
        readFileSync(MULTILINGUAL_ARABIC_RTL_PDF)
      );
      assert.deepEqual(
        readFileSync(generated.multilingualCyrillicLatin),
        readFileSync(MULTILINGUAL_CYRILLIC_LATIN_PDF)
      );
      assert.deepEqual(readFileSync(generated.splitTextRuns), readFileSync(SPLIT_TEXT_RUNS_PDF));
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

describe('v1.1.0 Community Hardening — Incremental Saves, Attachments, OCG, NFKC/BiDi & --strict', () => {
  it('detects incremental saves (%%EOF >= 2, startxref >= 2), catches Rev 1 token leaks, and enforces --fail-on-incremental', () => {
    // 1. Dummy token surviving in Revision 1 MUST fail (exit 1) even though Revision 2 is clean
    const leakRes = runCli([
      INCREMENTAL_PDF,
      '--token',
      'CONFIDENTIAL-TOKEN-99',
      '--format',
      'json',
    ]);
    assert.equal(leakRes.status, 1, `Expected exit 1 on Rev 1 leak, got ${leakRes.status}`);
    const leakReport = JSON.parse(leakRes.stdout);
    assert.equal(leakReport.verdict, 'FAIL');
    assert.equal(leakReport.incrementalUpdates.detected, true);
    assert.ok(leakReport.incrementalUpdates.eofCount >= 2);
    assert.ok(leakReport.incrementalUpdates.startxrefCount >= 2);
    assert.equal(leakReport.tokenChecks[0].status, 'LEAKED');

    // 2. With benign non-matching token and NO --fail-on-incremental -> PASS (exit 0) but reports incrementalUpdates
    const benignRes = runCli([
      INCREMENTAL_PDF,
      '--token',
      'NON-EXISTENT-SENTINEL-TOKEN',
      '--format',
      'json',
    ]);
    assert.equal(benignRes.status, 0);
    const benignReport = JSON.parse(benignRes.stdout);
    assert.equal(benignReport.verdict, 'PASS');
    assert.equal(benignReport.incrementalUpdates.detected, true);

    // 3. With benign non-matching token + --fail-on-incremental -> FAIL (exit 1)
    const policyRes = runCli([
      INCREMENTAL_PDF,
      '--token',
      'NON-EXISTENT-SENTINEL-TOKEN',
      '--fail-on-incremental',
      '--format',
      'json',
    ]);
    assert.equal(policyRes.status, 1);
    const policyReport = JSON.parse(policyRes.stdout);
    assert.equal(policyReport.verdict, 'FAIL');
    assert.match(policyReport.summary, /incremental saves/i);

    // 4. Ignores %%EOF / startxref inside binary stream payloads (unit check)
    const singleRev = detectIncrementalUpdates('trailer\n<< /Size 2 >>\nstartxref\n100\n%%EOF\n');
    assert.equal(singleRev.detected, false);
    assert.equal(singleRev.eofCount, 1);
    assert.equal(singleRev.startxrefCount, 1);
  });

  it('detects embedded attachments (/EmbeddedFiles + /Filespec), parses pdfdetach output, and enforces --fail-on-attachments', () => {
    const res = runCli([
      ATTACHMENT_PDF,
      '--token',
      'NON-EXISTENT-SENTINEL-TOKEN',
      '--fail-on-attachments',
      '--format',
      'json',
    ]);
    assert.equal(res.status, 1, `Expected exit 1 on --fail-on-attachments, got ${res.status}`);
    const report = JSON.parse(res.stdout);
    assert.equal(report.verdict, 'FAIL');
    assert.equal(report.attachments.detected, true);
    assert.ok(report.attachments.count >= 1);
    assert.ok(report.attachments.names.includes('dummy-attachment.txt'));
    assert.ok(
      ['VERIFIED', 'NOT_INSTALLED', 'ERROR'].includes(report.attachments.externalPdfdetachStatus)
    );
    assert.match(report.summary, /embedded attachment/i);

    // Pure-JS-only mode must also detect attachment and report pdfdetach NOT_INSTALLED
    const pureRes = runCli(
      [ATTACHMENT_PDF, '--fail-on-attachments', '--format', 'json'],
      pureJsOnlyEnv()
    );
    assert.equal(pureRes.status, 1);
    const pureReport = JSON.parse(pureRes.stdout);
    assert.equal(pureReport.attachments.detected, true);
    assert.ok(pureReport.attachments.names.includes('dummy-attachment.txt'));
    assert.equal(pureReport.attachments.externalPdfdetachStatus, 'NOT_INSTALLED');

    // Unit test pdfdetach -list parser
    const parsedZero = parsePdfdetachListOutput('0 embedded files\n');
    assert.equal(parsedZero.count, 0);
    assert.deepEqual(parsedZero.names, []);

    const parsedTwo = parsePdfdetachListOutput(
      '2 embedded files\n1: dummy-attachment.txt\n2: report final.csv\n'
    );
    assert.equal(parsedTwo.count, 2);
    assert.deepEqual(parsedTwo.names, ['dummy-attachment.txt', 'report final.csv']);

    // Unit test /FileAttachment annotation detection
    const annotAtt = detectAttachments(
      '<< /Type /Annot /Subtype /FileAttachment /T (secret-note.txt) /FS 9 0 R >>'
    );
    assert.equal(annotAtt.detected, true);
    assert.ok(annotAtt.names.includes('secret-note.txt'));
  });

  it('detects Optional Content Groups (/OCProperties + /OCGs) and enforces --fail-on-ocg', () => {
    const res = runCli([
      OCG_PDF,
      '--token',
      'NON-EXISTENT-SENTINEL-TOKEN',
      '--fail-on-ocg',
      '--format',
      'json',
    ]);
    assert.equal(res.status, 1, `Expected exit 1 on --fail-on-ocg, got ${res.status}`);
    const report = JSON.parse(res.stdout);
    assert.equal(report.verdict, 'FAIL');
    assert.equal(report.optionalContentLayers.detected, true);
    assert.ok(report.optionalContentLayers.markersFound.includes('/OCProperties'));
    assert.ok(report.optionalContentLayers.markersFound.includes('/OCGs'));
    assert.match(report.summary, /optional content layers/i);

    const ocgUnit = detectOptionalContentLayers('<< /OCProperties << /OCGs [5 0 R] >> >>');
    assert.equal(ocgUnit.detected, true);
    assert.deepEqual(ocgUnit.markersFound, ['/OCProperties', '/OCGs']);
  });

  it('normalizes Unicode NFKC + strips BiDi/zero-width control characters and records comparisonConfig in JSON and Markdown', () => {
    // Unit checks for NFKC + BiDi stripping
    assert.equal(normalizeForMatching(DUMMY_ARABIC_PRESENTATION_FORM), DUMMY_ARABIC_BASE_TOKEN);
    assert.equal(normalizeForMatching(DUMMY_BIDI_OBFUSCATED_TOKEN), 'CONFIDENTIAL-TOKEN-99');
    assert.equal(
      normalizeForMatching('A\u061CB\u200BC\u200FD\u202AE\u202EF\u2066G\u2069H\uFEFFI'),
      'ABCDEFGHI'
    );
    assert.deepEqual(
      findTokenMatches(`${DUMMY_ARABIC_PRESENTATION_FORM} ${DUMMY_BIDI_OBFUSCATED_TOKEN}`, [
        DUMMY_ARABIC_BASE_TOKEN,
        'CONFIDENTIAL-TOKEN-99',
      ]),
      [DUMMY_ARABIC_BASE_TOKEN, 'CONFIDENTIAL-TOKEN-99']
    );

    // End-to-end JSON test against fixture-unicode-bidi-arabic.pdf
    const jsonRes = runCli([
      UNICODE_BIDI_PDF,
      '--token',
      DUMMY_ARABIC_BASE_TOKEN,
      '--token',
      'CONFIDENTIAL-TOKEN-99',
      '--format',
      'json',
    ]);
    assert.equal(jsonRes.status, 1, `Expected exit 1 on Arabic/BiDi leak, got ${jsonRes.status}`);
    const report = JSON.parse(jsonRes.stdout);
    assert.equal(report.verdict, 'FAIL');
    assert.equal(report.tokenChecks.length, 2);
    assert.equal(report.tokenChecks[0].status, 'LEAKED');
    assert.equal(report.tokenChecks[1].status, 'LEAKED');
    assert.deepEqual(report.comparisonConfig, {
      unicodeNormalization: 'NFKC',
      strippedBidiAndZeroWidthChars: true,
      strippedCodePoints: [...STRIPPED_CODE_POINTS],
      confusableHomoglyphFolding: true,
      minTokenLengthForHomoglyphFolding: MIN_HOMOGLYPH_TOKEN_LENGTH,
      adjacentTextRunsJoined: true,
      toUnicodeCMapDecoding: true,
      tokensCheckedCount: 2,
    });

    // End-to-end Markdown test confirms comparisonConfig + structural checks are rendered
    const mdRes = runCli([
      UNICODE_BIDI_PDF,
      '--token',
      DUMMY_ARABIC_BASE_TOKEN,
      '--token',
      'CONFIDENTIAL-TOKEN-99',
      '--format',
      'md',
    ]);
    assert.equal(mdRes.status, 1);
    assert.ok(mdRes.stdout.includes('## Comparison & Normalization Config'));
    assert.ok(mdRes.stdout.includes('`NFKC`'));
    assert.ok(mdRes.stdout.includes('`U+061C`'));
    assert.ok(mdRes.stdout.includes('`U+FEFF`'));
    assert.ok(mdRes.stdout.includes('Confusable Cyrillic/Greek homoglyph folding'));
    assert.ok(mdRes.stdout.includes('Adjacent same-line text runs joined'));
    assert.ok(mdRes.stdout.includes('`/ToUnicode` CMap decoding'));
    assert.ok(mdRes.stdout.includes('## Structural Security Checks'));
  });

  it('--strict fails on incremental, attachments, OCG, and metadata, and passes fixture-flattened-redacted.pdf', () => {
    const cases = [
      { name: 'incremental', pdf: INCREMENTAL_PDF, pattern: /incremental saves/i },
      { name: 'attachments', pdf: ATTACHMENT_PDF, pattern: /embedded attachment/i },
      { name: 'ocg', pdf: OCG_PDF, pattern: /optional content layers/i },
      { name: 'metadata', pdf: FAKE_BLACKBOX_PDF, pattern: /sensitive metadata present/i },
    ];

    for (const tc of cases) {
      const res = runCli([
        tc.pdf,
        '--token',
        'NON-EXISTENT-SENTINEL-TOKEN',
        '--strict',
        '--format',
        'json',
      ]);
      assert.equal(res.status, 1, `Expected --strict to FAIL on ${tc.name}, got ${res.status}`);
      const report = JSON.parse(res.stdout);
      assert.equal(report.verdict, 'FAIL');
      assert.match(report.summary, tc.pattern);
    }

    const passRes = runCli([
      FLATTENED_PDF,
      '--tokens-file',
      TOKENS_JSON,
      '--strict',
      '--format',
      'json',
    ]);
    assert.equal(passRes.status, 0);
    const passReport = JSON.parse(passRes.stdout);
    assert.equal(passReport.verdict, 'PASS');
  });

  it('reports version 1.2.2 via --version and JSON tool.version/schemaVersion', () => {
    const res = runCli(['--version']);
    assert.equal(res.status, 0);
    assert.equal(res.stdout.trim(), 'pdf-redaction-verifier 1.2.2');

    const jsonRes = runCli([FLATTENED_PDF, '--tokens-file', TOKENS_JSON, '--format', 'json']);
    assert.equal(jsonRes.status, 0);
    const report = JSON.parse(jsonRes.stdout);
    assert.equal(report.tool.version, '1.2.2');
    assert.equal(report.schemaVersion, '1.2.2');
  });

  it('resists stream-token comment & multi-line literal string spoofing in incremental saves and FlateDecode streams (PoC 1 & PoC 2)', () => {
    withTempDir((dir) => {
      // PoC 1: 2-revision PDF with `% note about stream\n` and multi-line `/Producer (Example stream\nGenerator)`
      // placed before Rev 1 startxref/%%EOF, plus a FlateDecode stream in Rev 2 so unanchored `stream\n`
      // would previously swallow Rev 1's `startxref`/`%%EOF` up to Rev 2's `endstream`.
      const rev1Stream = deflateSync(
        Buffer.from('BT /F1 12 Tf 72 720 Td (Rev 1 text) Tj ET\n', 'latin1')
      );
      const rev1Header = Buffer.concat([
        Buffer.from(
          [
            '%PDF-1.4',
            '1 0 obj',
            '<< /Type /Catalog /Pages 2 0 R >>',
            'endobj',
            '2 0 obj',
            '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
            'endobj',
            '3 0 obj',
            '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
            'endobj',
            '4 0 obj',
            '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
            'endobj',
            '5 0 obj',
            `<< /Filter /FlateDecode /Length ${rev1Stream.length} >>`,
            'stream',
            '',
          ].join('\n'),
          'latin1'
        ),
        rev1Stream,
        Buffer.from(
          [
            '',
            'endstream',
            'endobj',
            '6 0 obj',
            '<< /Producer (Example stream\nGenerator) >>',
            'endobj',
            '% note about stream',
            'xref',
            '0 7',
            '0000000000 65535 f ',
            '0000000009 00000 n ',
            '0000000058 00000 n ',
            '0000000115 00000 n ',
            '0000000240 00000 n ',
            '0000000310 00000 n ',
            '0000000420 00000 n ',
            'trailer',
            '<< /Size 7 /Root 1 0 R /Info 6 0 R >>',
            'startxref',
            '470',
            '%%EOF',
            '',
          ].join('\n'),
          'latin1'
        ),
      ]);
      const rev2Stream = deflateSync(
        Buffer.from('BT /F1 12 Tf 72 720 Td (Rev 2 clean) Tj ET\n', 'latin1')
      );
      const rev2Append = Buffer.concat([
        Buffer.from(
          `5 0 obj\n<< /Filter /FlateDecode /Length ${rev2Stream.length} >>\nstream\n`,
          'latin1'
        ),
        rev2Stream,
        Buffer.from(
          '\nendstream\nendobj\nxref\n5 1\n0000000700 00000 n \ntrailer\n<< /Size 7 /Root 1 0 R /Prev 470 >>\nstartxref\n800\n%%EOF\n',
          'latin1'
        ),
      ]);
      const poc1Path = join(dir, 'poc1-comment-stream-incremental.pdf');
      writeFileSync(poc1Path, Buffer.concat([rev1Header, rev2Append]));

      for (const flag of ['--fail-on-incremental', '--strict']) {
        const res = runCli([poc1Path, '--token', 'NON-EXISTENT-SENTINEL', flag, '--format', 'json']);
        assert.equal(res.status, 1, `PoC 1 (${flag}) must FAIL exit 1, got ${res.status}`);
        const report = JSON.parse(res.stdout);
        assert.equal(report.verdict, 'FAIL');
        assert.equal(report.incrementalUpdates.detected, true);
        assert.equal(report.incrementalUpdates.eofCount, 2);
        assert.equal(report.incrementalUpdates.startxrefCount, 2);
      }

      // PoC 2: `% note about stream\n` immediately before a FlateDecode content stream holding a secret token
      const secretFlate = deflateSync(
        Buffer.from('BT /F1 12 Tf 72 720 Td (Leak: CONFIDENTIAL-TOKEN-99) Tj ET\n', 'latin1')
      );
      const poc2Pdf = buildTestPdf([
        '<< /Type /Catalog /Pages 2 0 R >>',
        '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
        '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
        Buffer.concat([
          Buffer.from(
            `% note about stream\n<< /Filter /FlateDecode /Length ${secretFlate.length} >>\nstream\n`,
            'latin1'
          ),
          secretFlate,
          Buffer.from('\nendstream', 'latin1'),
        ]),
      ]);
      const poc2Path = join(dir, 'poc2-comment-before-flate.pdf');
      writeFileSync(poc2Path, poc2Pdf);

      const poc2Res = runCli(
        [poc2Path, '--token', 'CONFIDENTIAL-TOKEN-99', '--format', 'json'],
        pureJsOnlyEnv()
      );
      assert.equal(
        poc2Res.status,
        1,
        `PoC 2 must FAIL exit 1 in pure-JS mode, got ${poc2Res.status}`
      );
      const poc2Report = JSON.parse(poc2Res.stdout);
      assert.equal(poc2Report.verdict, 'FAIL');
      assert.equal(poc2Report.tokenChecks[0].status, 'LEAKED');
    });
  });

  it('does not skip FlateDecode stream when stream dictionary contains `% /Subtype /Image` comment (PoC 3)', () => {
    assert.equal(
      stripPdfComments('<< /Filter /FlateDecode /Length 42 % /Subtype /Image\n>>'),
      '<< /Filter /FlateDecode /Length 42 \n>>'
    );

    withTempDir((dir) => {
      const secretFlate = deflateSync(
        Buffer.from('BT /F1 12 Tf 72 720 Td (Secret: CONFIDENTIAL-TOKEN-99) Tj ET\n', 'latin1')
      );
      const poc3Pdf = buildTestPdf([
        '<< /Type /Catalog /Pages 2 0 R >>',
        '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
        '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
        Buffer.concat([
          Buffer.from(
            `<< /Filter /FlateDecode /Length ${secretFlate.length} % /Subtype /Image\n>>\nstream\n`,
            'latin1'
          ),
          secretFlate,
          Buffer.from('\nendstream', 'latin1'),
        ]),
      ]);
      const poc3Path = join(dir, 'poc3-comment-subtype-image.pdf');
      writeFileSync(poc3Path, poc3Pdf);

      const res = runCli(
        [poc3Path, '--token', 'CONFIDENTIAL-TOKEN-99', '--format', 'json'],
        pureJsOnlyEnv()
      );
      assert.equal(res.status, 1, `PoC 3 must FAIL exit 1 in pure-JS mode, got ${res.status}`);
      const report = JSON.parse(res.stdout);
      assert.equal(report.verdict, 'FAIL');
      assert.equal(report.engines.fallback_pure_js.imageStreamsSkipped, 0);
      assert.equal(report.tokenChecks[0].status, 'LEAKED');
    });
  });

  it('handles 1,000 repeated /EmbeddedFiles 999999 0 R markers in a ~2 MB PDF in O(n) time (< 100ms)', () => {
    const repeatedMarkers = '/EmbeddedFiles 999999 0 R\n'.repeat(1000);
    const padding = '0123456789abcdef'.repeat(128 * 1024); // ~2 MiB
    const largeStructural = `%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Names << ${repeatedMarkers} >> >>\nendobj\n% ${padding}\ntrailer\n<< /Size 2 /Root 1 0 R >>\nstartxref\n0\n%%EOF\n`;

    const t0 = performance.now();
    const res = detectAttachments(largeStructural);
    const elapsedMs = performance.now() - t0;

    assert.equal(res.detected, true);
    assert.ok(
      elapsedMs < 100,
      `1,000 repeated /EmbeddedFiles 999999 0 R in ~2 MB took ${elapsedMs.toFixed(2)}ms (expected < 100ms)`
    );
  });

  it('detects PDF 2.0 /AF associated-file /EF dictionaries without /Type /Filespec', () => {
    withTempDir((dir) => {
      const attachedPayload = deflateSync(Buffer.from('col1,col2\n1,2\n', 'latin1'));
      const afPdf = buildTestPdf([
        '<< /Type /Catalog /Pages 2 0 R /AF [6 0 R] >>',
        '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>',
        '<< /Length 4 >>\nstream\nq\nQ\n\nendstream',
        Buffer.concat([
          Buffer.from(
            `<< /Filter /FlateDecode /Length ${attachedPayload.length} >>\nstream\n`,
            'latin1'
          ),
          attachedPayload,
          Buffer.from('\nendstream', 'latin1'),
        ]),
        '<< /F (associated.csv) /EF << /F 5 0 R >> >>',
      ]);
      const afPath = join(dir, 'pdf2-af-ef.pdf');
      writeFileSync(afPath, afPdf);

      const res = runCli(
        [afPath, '--fail-on-attachments', '--format', 'json'],
        pureJsOnlyEnv()
      );
      assert.equal(res.status, 1, `Expected exit 1 on /AF /EF attachment, got ${res.status}`);
      const report = JSON.parse(res.stdout);
      assert.equal(report.verdict, 'FAIL');
      assert.equal(report.attachments.detected, true);
      assert.ok(report.attachments.names.includes('associated.csv'));
    });
  });

  it('escapes backticks and newlines in hostile attachment names in Markdown output', () => {
    const md = formatMarkdown({
      verdict: 'FAIL',
      exitCode: 1,
      timestamp: '2026-01-01T00:00:00.000Z',
      summary: 'FAIL: embedded attachment(s) detected.',
      tool: { name: 'pdf-redaction-verifier', version: '1.2.2', license: 'MIT' },
      file: { basename: 'test.pdf', bytes: 100, sha256: '0'.repeat(64) },
      policy: {
        strict: false,
        failOnMetadata: false,
        failOnText: false,
        failOnIncremental: false,
        failOnAttachments: true,
        failOnOcg: false,
        builtinPatterns: false,
      },
      engines: {
        external_pdftotext: { status: 'NOT_INSTALLED', version: null, extractableBytes: null, matchedTokens: [] },
        external_qpdf: { status: 'NOT_INSTALLED', version: null, extractableBytes: null, matchedTokens: [] },
        external_pdfdetach: { status: 'NOT_INSTALLED', version: null, attachmentsCount: null, attachmentNames: [] },
        fallback_pure_js: { status: 'VERIFIED', version: 'node', extractableBytes: 0, matchedTokens: [] },
      },
      warnings: [],
      tokenChecks: [],
      patternChecks: [],
      metadata: {
        sensitiveInfoKeyNames: [],
        xmpPresent: false,
        xmpTokenLeaks: [],
        annotationCount: 0,
        annotationTokenLeaks: [],
      },
      incrementalUpdates: { detected: false, eofCount: 1, startxrefCount: 1 },
      attachments: {
        detected: true,
        count: 1,
        names: ['evil`file\n# INJECTED_HEADING'],
        externalPdfdetachStatus: 'NOT_INSTALLED',
      },
      optionalContentLayers: { detected: false, markersFound: [] },
      comparisonConfig: {
        unicodeNormalization: 'NFKC',
        strippedBidiAndZeroWidthChars: true,
        strippedCodePoints: ['U+061C', 'U+200B-U+200F', 'U+202A-U+202E', 'U+2066-U+2069', 'U+FEFF'],
        tokensCheckedCount: 0,
      },
      limitations: [],
    });

    const attLine = md.split('\n').find((l) => l.includes('**Embedded attachments:**'));
    assert.ok(attLine, 'Expected Embedded attachments bullet line in Markdown');
    assert.ok(attLine.includes('``evil`file\\n# INJECTED_HEADING``'));
    assert.equal(
      md.split('\n').some((l) => l.startsWith('# INJECTED_HEADING')),
      false,
      'Hostile filename newline must not inject a Markdown heading line'
    );
  });
});

describe('Multilingual (CJK, Arabic/RTL, Cyrillic, Accented Latin) & Split-Text-Run Verification', () => {
  it('detects CJK leaks (Chinese Identity-UCS, Japanese remapped /ToUnicode bfchar, Korean Hangul) and passes benign CJK queries', () => {
    const leakRes = runCli([
      MULTILINGUAL_CJK_PDF,
      '--token',
      DUMMY_CJK_CHINESE_TOKEN,
      '--token',
      DUMMY_CJK_JAPANESE_TOKEN,
      '--token',
      DUMMY_CJK_KOREAN_TOKEN,
      '--format',
      'json',
    ]);
    assert.equal(leakRes.status, 1, `Expected exit 1 on CJK leak fixture, got ${leakRes.status}`);
    const report = JSON.parse(leakRes.stdout);
    assert.equal(report.verdict, 'FAIL');
    assert.equal(report.tokenChecks.length, 3);
    for (const check of report.tokenChecks) {
      assert.equal(check.status, 'LEAKED', `Expected CJK token to be LEAKED: ${check.token}`);
    }
    assert.equal(report.engines.fallback_pure_js.matchedTokens.length, 3);
    if (report.engines.external_pdftotext.status === 'VERIFIED') {
      assert.equal(report.engines.external_pdftotext.matchedTokens.length, 3);
    }

    // Benign non-matching CJK token must PASS (exit 0)
    const benignRes = runCli([
      MULTILINGUAL_CJK_PDF,
      '--token',
      DUMMY_CJK_BENIGN_TOKEN,
      '--format',
      'json',
    ]);
    assert.equal(benignRes.status, 0);
    const benignReport = JSON.parse(benignRes.stdout);
    assert.equal(benignReport.verdict, 'PASS');
    assert.equal(benignReport.tokenChecks[0].status, 'CLEAN');
  });

  it('detects Arabic/RTL content-stream leaks (logical order, presentation forms, BiDi isolates) and passes benign Arabic queries', () => {
    const leakRes = runCli([
      MULTILINGUAL_ARABIC_RTL_PDF,
      '--token',
      DUMMY_ARABIC_CONTENT_TOKEN,
      '--token',
      DUMMY_ARABIC_ISOLATE_TOKEN,
      '--token',
      DUMMY_ARABIC_SHAPED_BASE_TOKEN,
      '--format',
      'json',
    ]);
    assert.equal(leakRes.status, 1);
    const report = JSON.parse(leakRes.stdout);
    assert.equal(report.verdict, 'FAIL');
    assert.equal(report.tokenChecks.length, 3);
    for (const check of report.tokenChecks) {
      assert.equal(check.status, 'LEAKED');
    }
    assert.equal(report.engines.fallback_pure_js.matchedTokens.length, 3);
    if (report.engines.external_pdftotext.status === 'VERIFIED') {
      assert.equal(report.engines.external_pdftotext.matchedTokens.length, 3);
    }

    // Benign non-matching Arabic tokens (including short Arabic word) must PASS (exit 0)
    const benignRes = runCli([
      MULTILINGUAL_ARABIC_RTL_PDF,
      '--token',
      DUMMY_ARABIC_BENIGN_TOKEN,
      '--token',
      '\u0643\u062A\u0627\u0628',
      '--format',
      'json',
    ]);
    assert.equal(benignRes.status, 0);
    assert.equal(JSON.parse(benignRes.stdout).verdict, 'PASS');
  });

  it('detects Cyrillic, homoglyph-spoofed Latin, NFC/NFD accented Latin, and WinAnsi 0x80..0x9F leaks without false positives on benign Cyrillic', () => {
    const leakRes = runCli([
      MULTILINGUAL_CYRILLIC_LATIN_PDF,
      '--token',
      DUMMY_CYRILLIC_TOKEN,
      '--token',
      DUMMY_HOMOGLYPH_TOKEN,
      '--token',
      DUMMY_ACCENTED_NFC_TOKEN,
      '--token',
      DUMMY_ACCENTED_NFD_TOKEN,
      '--token',
      DUMMY_WINANSI_EXTRA_TOKEN,
      '--format',
      'json',
    ]);
    assert.equal(leakRes.status, 1);
    const report = JSON.parse(leakRes.stdout);
    assert.equal(report.verdict, 'FAIL');
    assert.equal(report.tokenChecks.length, 5);
    for (const check of report.tokenChecks) {
      assert.equal(check.status, 'LEAKED', `Expected leaked token: ${check.token}`);
    }
    assert.equal(report.engines.fallback_pure_js.matchedTokens.length, 5);
    if (report.engines.external_pdftotext.status === 'VERIFIED') {
      assert.equal(report.engines.external_pdftotext.matchedTokens.length, 5);
    }

    // Benign absent Cyrillic token + short (< 6 chars) Latin word vs Cyrillic lookalike ("рах" vs "pax") must PASS
    const benignRes = runCli([
      MULTILINGUAL_CYRILLIC_LATIN_PDF,
      '--token',
      DUMMY_CYRILLIC_BENIGN_TOKEN,
      '--token',
      'pax',
      '--format',
      'json',
    ]);
    assert.equal(benignRes.status, 0);
    const benignReport = JSON.parse(benignRes.stdout);
    assert.equal(benignReport.verdict, 'PASS');
    assert.equal(benignReport.tokenChecks[0].status, 'CLEAN');
    assert.equal(benignReport.tokenChecks[1].status, 'CLEAN');
  });

  it('detects split-text-run leaks (Tj, TJ kerning/spacing, same-line Td/Tm, Tf switch, dash guard, wrapped phrase, CJK TJ) without cross-line false positives', () => {
    const splitTokens = [
      DUMMY_SPLIT_ADJACENT_TJ_TOKEN,
      DUMMY_SPLIT_TJ_KERNING_TOKEN,
      DUMMY_SPLIT_TJ_SPACED_TOKEN,
      DUMMY_SPLIT_SAME_LINE_TD_TOKEN,
      DUMMY_SPLIT_SAME_LINE_TM_TOKEN,
      DUMMY_SPLIT_FONT_SWITCH_TOKEN,
      DUMMY_SPLIT_DASH_GUARD_TOKEN,
      DUMMY_SPLIT_WRAPPED_PHRASE_TOKEN,
      DUMMY_SPLIT_CJK_TJ_TOKEN,
    ];
    const leakArgs = [SPLIT_TEXT_RUNS_PDF, '--format', 'json'];
    for (const t of splitTokens) {
      leakArgs.push('--token', t);
    }
    const leakRes = runCli(leakArgs);
    assert.equal(leakRes.status, 1);
    const report = JSON.parse(leakRes.stdout);
    assert.equal(report.verdict, 'FAIL');
    assert.equal(report.tokenChecks.length, splitTokens.length);
    for (const check of report.tokenChecks) {
      assert.equal(check.status, 'LEAKED', `Expected split-run token LEAKED: ${check.token}`);
    }
    assert.equal(report.engines.fallback_pure_js.matchedTokens.length, splitTokens.length);
    if (report.engines.external_pdftotext.status === 'VERIFIED') {
      assert.equal(report.engines.external_pdftotext.matchedTokens.length, splitTokens.length);
    }

    // Separate lines (NORTH / SOUTH) must NOT concatenate into NORTHSOUTH
    const benignRes = runCli([
      SPLIT_TEXT_RUNS_PDF,
      '--token',
      'NORTHSOUTH',
      '--token',
      'ABSENT-SPLIT-TOKEN',
      '--format',
      'json',
    ]);
    assert.equal(benignRes.status, 0);
    const benignReport = JSON.parse(benignRes.stdout);
    assert.equal(benignReport.verdict, 'PASS');
    assert.equal(benignReport.tokenChecks[0].status, 'CLEAN');
    assert.equal(benignReport.tokenChecks[1].status, 'CLEAN');
  });

  it('PASSES (exit 0) on flattened/clean PDF for all multilingual and split-run tokens in both normal and --no-external modes', () => {
    const allMultilingualTokens = [
      DUMMY_CJK_CHINESE_TOKEN,
      DUMMY_CJK_JAPANESE_TOKEN,
      DUMMY_CJK_KOREAN_TOKEN,
      DUMMY_ARABIC_CONTENT_TOKEN,
      DUMMY_ARABIC_BASE_TOKEN,
      DUMMY_CYRILLIC_TOKEN,
      DUMMY_ACCENTED_NFC_TOKEN,
      DUMMY_ACCENTED_NFD_TOKEN,
      DUMMY_SPLIT_ADJACENT_TJ_TOKEN,
      DUMMY_SPLIT_TJ_KERNING_TOKEN,
    ];

    for (const extraFlags of [[], ['--no-external']]) {
      const args = [FLATTENED_PDF, '--strict', '--fail-on-text', '--format', 'json', ...extraFlags];
      for (const t of allMultilingualTokens) args.push('--token', t);
      const res = runCli(args);
      assert.equal(res.status, 0, `Expected exit 0 on flattened PDF with flags ${extraFlags.join(' ')}`);
      const report = JSON.parse(res.stdout);
      assert.equal(report.verdict, 'PASS');
      assert.equal(report.engines.fallback_pure_js.extractableBytes, 0);
      assert.equal(report.tokenChecks.every((c) => c.status === 'CLEAN'), true);
      if (extraFlags.includes('--no-external')) {
        assert.equal(report.engines.external_pdftotext.status, 'DISABLED');
        assert.equal(report.engines.external_qpdf.status, 'DISABLED');
        assert.equal(report.engines.external_pdfdetach.status, 'DISABLED');
      }
    }
  });

  it('unit-tests /ToUnicode CMap parsing (bfchar, bfrange scalar & array), BOM-less UTF-16BE, and WinAnsi 0x80..0x9F', () => {
    const cmapText = [
      'begincmap',
      '2 beginbfchar',
      '<0001> <79D8>',
      '<0002> <00650301>',
      'endbfchar',
      '2 beginbfrange',
      '<0020> <FFFD> <0020>',
      '<0010> <0011> [<0410> <0411>]',
      'endbfrange',
      'endcmap',
    ].join('\n');
    const cmap = parseToUnicodeCMap(cmapText);
    assert.ok(cmap);
    assert.equal(decodeBufferWithCMap(Buffer.from('00010002', 'hex'), cmap), '\u79D8e\u0301');
    assert.equal(decodeBufferWithCMap(Buffer.from('00100011', 'hex'), cmap), '\u0410\u0411');
    assert.equal(decodeBufferWithCMap(Buffer.from('4E2D', 'hex'), cmap), '\u4E2D');

    // Single 2-byte CJK, BOM-less Cyrillic (0x04..), BOM-less Arabic (0x06..)
    assert.equal(decodePdfHexString('79D8'), '\u79D8');
    assert.equal(decodePdfHexString('04210435043A044004350442'), '\u0421\u0435\u043A\u0440\u0435\u0442');
    assert.equal(decodePdfHexString('0645062B06270644'), '\u0645\u062B\u0627\u0644');

    // WinAnsi 0x80..0x9F bytes via octal escapes
    assert.equal(decodePdfLiteralString('\\214uvre \\212koda 2026\\2262027'), '\u0152uvre \u0160koda 2026\u20132027');

    // Non-text array before Tj must not drop subsequent Tj text
    const dashExtracted = extractTextFromContentStream('BT /F1 12 Tf [3 3] 0 d (AFTER-DASH) Tj ET');
    assert.equal(dashExtracted.text, 'AFTER-DASH');
  });

  it('honestly handles visual-order RTL and missing-/ToUnicode custom-CID limitations without heuristic false positives', () => {
    withTempDir((dir) => {
      // 1. Visual-order Arabic (reversed glyph order in content stream: لاثم instead of مثال)
      const identityCMap = [
        '/CIDInit /ProcSet findresource begin 12 dict begin begincmap',
        '1 begincodespacerange <0000> <FFFF> endcodespacerange',
        '1 beginbfrange <0020> <FFFD> <0020> endbfrange',
        'endcmap end end',
      ].join('\n');
      const visualReversed = '06440627062B0645'; // لاثم
      const visualContent = `BT /F1 12 Tf 72 720 Td <${visualReversed}> Tj ET`;
      const visualPdf = buildTestPdf([
        '<< /Type /Catalog /Pages 2 0 R >>',
        '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 7 0 R >>',
        '<< /Type /Font /Subtype /Type0 /BaseFont /SyntheticArabic /Encoding /Identity-H /DescendantFonts [5 0 R] /ToUnicode 6 0 R >>',
        '<< /Type /Font /Subtype /CIDFontType2 /BaseFont /SyntheticArabic /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /DW 1000 >>',
        `<< /Length ${Buffer.byteLength(identityCMap, 'latin1')} >>\nstream\n${identityCMap}\nendstream`,
        `<< /Length ${Buffer.byteLength(visualContent, 'latin1')} >>\nstream\n${visualContent}\nendstream`,
      ]);
      const visualPath = join(dir, 'visual-rtl.pdf');
      writeFileSync(visualPath, visualPdf);

      // Pure-JS intentionally does not reverse strings; documents limitation transparently
      const pureVisualRes = runCli([
        visualPath,
        '--token',
        DUMMY_ARABIC_BASE_TOKEN,
        '--no-external',
        '--format',
        'json',
      ]);
      const pureVisualReport = JSON.parse(pureVisualRes.stdout);
      assert.equal(pureVisualReport.engines.fallback_pure_js.matchedTokens.length, 0);
      assert.ok(pureVisualReport.limitations.some((l) => /visual glyph order/i.test(l)));

      // When external pdftotext is installed, Poppler layout BiDi reordering catches visual-order Arabic
      const extVisualRes = runCli([visualPath, '--token', DUMMY_ARABIC_BASE_TOKEN, '--format', 'json']);
      const extVisualReport = JSON.parse(extVisualRes.stdout);
      if (extVisualReport.engines.external_pdftotext.status === 'VERIFIED') {
        assert.equal(extVisualRes.status, 1);
        assert.deepEqual(extVisualReport.engines.external_pdftotext.matchedTokens, [
          DUMMY_ARABIC_BASE_TOKEN,
        ]);
      }

      // 2. Custom-CID Type0 font with NO /ToUnicode CMap (arbitrary glyph IDs <000100020003>)
      const noCmapContent = 'BT /F1 12 Tf 72 720 Td <000100020003> Tj ET';
      const noCmapPdf = buildTestPdf([
        '<< /Type /Catalog /Pages 2 0 R >>',
        '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 6 0 R >>',
        '<< /Type /Font /Subtype /Type0 /BaseFont /OpaqueSubset /Encoding /Identity-H /DescendantFonts [5 0 R] >>',
        '<< /Type /Font /Subtype /CIDFontType2 /BaseFont /OpaqueSubset /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /DW 1000 >>',
        `<< /Length ${Buffer.byteLength(noCmapContent, 'latin1')} >>\nstream\n${noCmapContent}\nendstream`,
      ]);
      const noCmapPath = join(dir, 'no-tounicode-cid.pdf');
      writeFileSync(noCmapPath, noCmapPdf);
      const noCmapRes = runCli([
        noCmapPath,
        '--token',
        DUMMY_CJK_CHINESE_TOKEN,
        '--format',
        'json',
      ]);
      const noCmapReport = JSON.parse(noCmapRes.stdout);
      assert.equal(noCmapRes.status, 0);
      assert.equal(noCmapReport.tokenChecks[0].status, 'CLEAN');
      assert.ok(noCmapReport.limitations.some((l) => /\/ToUnicode/i.test(l)));
    });
  });

  it('unit-tests Poppler -bbox -raw fallback and extractPopplerBboxText without reversal heuristics or metadata leakage', () => {
    // 1. extractPopplerBboxText: ignores <head> metadata, single-pass XML unescaping, spacing/line/page handling
    const sampleBboxHtml = [
      '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">',
      '<html xmlns="http://www.w3.org/1999/xhtml">',
      '<head>',
      '<title>HEAD-META-SECRET &lt;word&gt;IGNORED&lt;/word&gt;</title>',
      '<meta name="Author" content="HEAD-AUTHOR-DECOY"/>',
      '</head>',
      '<body>',
      '<doc>',
      '  <page width="612.000000" height="792.000000">',
      '    <word xMin="72.000000" yMin="41.000000" xMax="108.000000" yMax="53.000000">\u0645\u0644\u0641</word>',
      '    <word xMin="120.000000" yMin="41.000000" xMax="156.000000" yMax="53.000000">\u0639\u0627\u0645</word>',
      `    <word xMin="72.000000" yMin="63.000000" xMax="180.000000" yMax="75.000000">${DUMMY_ARABIC_CONTENT_TOKEN}</word>`,
      '    <word xMin="72.000000" yMin="85.000000" xMax="132.000000" yMax="97.000000">\uFEED\uFE9B\uFEF4\uFED8\uFE94</word>',
      '    <word xMin="72.000000" yMin="107.000000" xMax="120.000000" yMax="119.000000">A&amp;B&lt;C&gt;&quot;D&quot;&apos;E&apos;</word>',
      '    <word xMin="120.000000" yMin="107.000000" xMax="156.000000" yMax="119.000000">&amp;lt;RAW</word>',
      '  </page>',
      '  <page width="612.000000" height="792.000000">',
      '    <word xMin="72.000000" yMin="41.000000" xMax="120.000000" yMax="53.000000">PAGE2</word>',
      '  </page>',
      '</doc>',
      '</body>',
      '</html>',
    ].join('\n');

    const extracted = extractPopplerBboxText(sampleBboxHtml);
    assert.equal(extracted.includes('HEAD-META-SECRET'), false);
    assert.equal(extracted.includes('HEAD-AUTHOR-DECOY'), false);
    assert.equal(extracted.includes('IGNORED'), false);
    assert.equal(
      extracted,
      [
        '\u0645\u0644\u0641 \u0639\u0627\u0645',
        DUMMY_ARABIC_CONTENT_TOKEN,
        '\uFEED\uFE9B\uFEF4\uFED8\uFE94',
        'A&B<C>"D"\'E\'&lt;RAW',
        'PAGE2',
      ].join('\n')
    );
    assert.equal(extractPopplerBboxText(''), '');
    assert.equal(extractPopplerBboxText('<html><head><title>NO-DOC</title></head></html>'), '');

    // 2. Simulated Poppler 24.02.0: both -layout AND -raw call reorderText() and reverse Arabic runs,
    //    while -bbox -raw emits TextWord::getText() in true content-stream order.
    const popplerLayoutOut = [
      '\u202B\u0645\u0627\u0639 \u0641\u0644\u0645\u202C',
      '\u202B\u202A-2026\u202C\u0629\u064A\u0627\u063A\u0644\u0644\u202A-\u202C\u064A\u0631\u0633\u202C',
      '\u202B\uFE94\uFED8\uFEF4\uFE9B\uFEED\u202C',
      '\u202B\u2069\u202A\u2067ARABIC\u00AD-\u2060ISOLATE-88\u202C\u202C',
    ].join('\n');
    const popplerRawOut = [
      '\u202B\u0641\u0644\u0645\u202C \u202B\u0645\u0627\u0639\u202C',
      '\u202B-\u0629\u064A\u0627\u063A\u0644\u0644-\u064A\u0631\u0633\u202C2026',
      '\u202B\uFE94\uFED8\uFEF4\uFE9B\uFEED\u202C',
      '\u2067ARABIC\u00AD-\u2060ISOLATE-88\u2069',
    ].join('\n');
    const popplerBboxOut = [
      '<html><head><title>HEAD-META-SECRET</title></head><body><doc><page width="612" height="792">',
      '<word xMin="72" yMin="41" xMax="108" yMax="53">\u0645\u0644\u0641</word>',
      '<word xMin="120" yMin="41" xMax="156" yMax="53">\u0639\u0627\u0645</word>',
      `<word xMin="72" yMin="63" xMax="252" yMax="75">${DUMMY_ARABIC_CONTENT_TOKEN}</word>`,
      '<word xMin="72" yMin="85" xMax="132" yMax="97">\uFEED\uFE9B\uFEF4\uFED8\uFE94</word>',
      '<word xMin="72" yMin="107" xMax="240" yMax="119">\u2067ARABIC\u00AD-\u2060ISOLATE-88\u2069</word>',
      '</page></doc></body></html>',
    ].join('\n');

    const popplerCalls = [];
    const popplerSpawn = (cmd, args) => {
      popplerCalls.push(args.join(' '));
      if (args.includes('-v')) {
        return {
          status: 0,
          stdout: '',
          stderr:
            'pdftotext version 24.02.0\nCopyright 2005-2024 The Poppler Developers - http://poppler.freedesktop.org\n',
        };
      }
      if (args.includes('-bbox')) {
        return { status: 0, stdout: Buffer.from(popplerBboxOut, 'utf8'), stderr: Buffer.alloc(0) };
      }
      if (args.includes('-raw')) {
        return { status: 0, stdout: Buffer.from(popplerRawOut, 'utf8'), stderr: Buffer.alloc(0) };
      }
      return { status: 0, stdout: Buffer.from(popplerLayoutOut, 'utf8'), stderr: Buffer.alloc(0) };
    };

    const popplerLeakRes = runPdftotext('synthetic-arabic.pdf', {
      tokens: [
        DUMMY_ARABIC_CONTENT_TOKEN,
        DUMMY_ARABIC_ISOLATE_TOKEN,
        DUMMY_ARABIC_SHAPED_BASE_TOKEN,
      ],
      _spawnSync: popplerSpawn,
    });
    assert.equal(popplerLeakRes.status, 'VERIFIED');
    assert.equal(popplerLeakRes.matchedTokens.length, 3);
    assert.equal(popplerLeakRes.matchedTokens.includes(DUMMY_ARABIC_CONTENT_TOKEN), true);
    assert.equal(popplerLeakRes.matchedTokens.includes(DUMMY_ARABIC_ISOLATE_TOKEN), true);
    assert.equal(popplerLeakRes.matchedTokens.includes(DUMMY_ARABIC_SHAPED_BASE_TOKEN), true);
    assert.equal(popplerCalls.some((c) => c.includes('-bbox -raw')), true);

    // Benign Arabic + head metadata decoy must produce 0 matches under simulated Poppler
    const popplerBenignRes = runPdftotext('synthetic-arabic.pdf', {
      tokens: [DUMMY_ARABIC_BENIGN_TOKEN, '\u0643\u062A\u0627\u0628', 'HEAD-META-SECRET'],
      _spawnSync: popplerSpawn,
    });
    assert.equal(popplerBenignRes.status, 'VERIFIED');
    assert.deepEqual(popplerBenignRes.matchedTokens, []);

    // 3. Simulated Xpdf 4.00: -raw succeeds in content-stream order, so -bbox -raw is skipped when matched
    //    and safely ignored (exit 99) when benign tokens trigger the fallback check.
    const xpdfRawOut = [
      '\u0645\u0644\u0641 \u0639\u0627\u0645',
      DUMMY_ARABIC_CONTENT_TOKEN,
      '\uFEED\uFE9B\uFEF4\uFED8\uFE94',
      '\u2067ARABIC\u00AD-\u2060ISOLATE-88\u2069',
    ].join('\n');
    const xpdfCalls = [];
    const xpdfSpawn = (cmd, args) => {
      xpdfCalls.push(args.join(' '));
      if (args.includes('-v')) {
        return { status: 99, stdout: '', stderr: 'pdftotext version 4.00\nCopyright 1996-2017 Glyph & Cog, LLC\n' };
      }
      if (args.includes('-bbox')) {
        return { status: 99, stdout: Buffer.alloc(0), stderr: Buffer.from('pdftotext version 4.00\n', 'utf8') };
      }
      if (args.includes('-raw')) {
        return { status: 0, stdout: Buffer.from(xpdfRawOut, 'utf8'), stderr: Buffer.alloc(0) };
      }
      return { status: 0, stdout: Buffer.from(popplerLayoutOut, 'utf8'), stderr: Buffer.alloc(0) };
    };

    const xpdfLeakRes = runPdftotext('synthetic-arabic.pdf', {
      tokens: [
        DUMMY_ARABIC_CONTENT_TOKEN,
        DUMMY_ARABIC_ISOLATE_TOKEN,
        DUMMY_ARABIC_SHAPED_BASE_TOKEN,
      ],
      _spawnSync: xpdfSpawn,
    });
    assert.equal(xpdfLeakRes.status, 'VERIFIED');
    assert.equal(xpdfLeakRes.matchedTokens.length, 3);
    assert.equal(xpdfCalls.some((c) => c.includes('-bbox')), false);

    const xpdfBenignRes = runPdftotext('synthetic-arabic.pdf', {
      tokens: [DUMMY_ARABIC_BENIGN_TOKEN],
      _spawnSync: xpdfSpawn,
    });
    assert.equal(xpdfBenignRes.status, 'VERIFIED');
    assert.deepEqual(xpdfBenignRes.matchedTokens, []);
    assert.equal(xpdfBenignRes.error, null);
  });
});

