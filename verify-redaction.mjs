#!/usr/bin/env node
/**
 * Independent, zero-dependency MIT-licensed PDF Redaction Verification Harness.
 *
 * Verifies whether sensitive tokens, text layers, decompressed PDF streams,
 * annotations, or metadata survive inside a redacted PDF using independent
 * external binaries (`pdftotext`, `qpdf`) when installed on PATH, plus a
 * transparent zero-dependency pure-JS structural fallback.
 *
 * Exit codes:
 *   0 — PASS: zero token leaks detected (and policy checks passed).
 *   1 — FAIL: one or more token leaks (or enabled metadata/text/pattern policy failures).
 *   2 — ERROR: invalid CLI usage, unreadable/missing file, or unmet `--require-external`.
 */

import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { basename, dirname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  inspectPdfBuffer,
  MIN_HOMOGLYPH_TOKEN_LENGTH,
  STRIPPED_CODE_POINTS,
} from './lib/pdf-inspector.mjs';
import { runPdfdetach, runPdftotext, runQpdf } from './lib/external-engines.mjs';
import { formatJson, formatMarkdown, formatTerminal } from './lib/formatters.mjs';

export const TOOL_NAME = 'pdf-redaction-verifier';
export const TOOL_VERSION = '1.2.2';
export const SCHEMA_VERSION = '1.2.2';

const LIMITATIONS = [
  'This harness verifies extractable text layers, decompressed PDF streams, incremental revisions, attachments, optional content layers, annotations, and metadata — it does NOT perform OCR or visual pixel inspection.',
  'Always visually inspect every page of a redacted PDF to confirm black redaction bars fully cover rendered pixels, scanned imagery, stamps, and handwritten notes.',
  'Right-to-left (RTL) scripts (e.g., Arabic, Hebrew) stored in reversed visual glyph order rather than logical Unicode order may not match logical query tokens in pure-JS mode (external pdftotext handles visual-order BiDi via layout extraction); we intentionally avoid automatic string-reversal heuristics to prevent false positives on short tokens.',
  'CID/Type0 fonts with custom glyph IDs require a /ToUnicode CMap (or Identity-Unicode CIDs) to map character codes back to Unicode; subsetted CID fonts that omit /ToUnicode cannot be decoded reliably by either pdftotext or pure-JS inspection.',
  'Cyrillic/Greek confusable homoglyph matching is conservative: it applies only to tokens of at least 6 characters and only when an actual homoglyph is present, to avoid false positives on short words in benign Cyrillic/Greek documents.',
];

const INSTALL_HINT =
  'Install external binaries for independent verification: ' +
  'Debian/Ubuntu: `sudo apt install poppler-utils qpdf` | ' +
  'macOS: `brew install poppler qpdf` | ' +
  'Windows: `winget install oschwartz10612.Poppler qpdf.qpdf` or `choco install poppler qpdf`';

/**
 * Parse a `--tokens-file` input (JSON array, `{ "tokens": [...] }`, or newline-delimited text).
 */
export function parseTokensFile(filePath) {
  const absPath = resolve(filePath);
  if (!existsSync(absPath)) {
    throw new Error(`Tokens file not found: ${filePath}`);
  }
  const raw = readFileSync(absPath, 'utf8');
  const trimmed = raw.trim();
  if (!trimmed) {
    return [];
  }

  // Try JSON when content starts with `[` or `{` or path ends with `.json`
  if (trimmed.startsWith('[') || trimmed.startsWith('{') || absPath.toLowerCase().endsWith('.json')) {
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      throw new Error(`Invalid JSON in tokens file (${filePath}): ${err.message}`);
    }
    const list = Array.isArray(parsed)
      ? parsed
      : parsed && typeof parsed === 'object' && Array.isArray(parsed.tokens)
        ? parsed.tokens
        : null;

    if (!list) {
      throw new Error(
        `JSON tokens file (${filePath}) must be an array of strings or an object with a "tokens" array.`
      );
    }
    return list
      .map((item, idx) => {
        if (typeof item !== 'string') {
          throw new Error(`Non-string token at index ${idx} in ${filePath}.`);
        }
        return item.trim();
      })
      .filter(Boolean);
  }

  // Plain-text newline-delimited list (ignoring empty lines and `#` comments)
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith('#'));
}

function dedupeTokens(tokens) {
  const seen = new Set();
  const out = [];
  for (const raw of tokens) {
    const t = String(raw || '').trim();
    if (!t) continue;
    const key = t.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      out.push(t);
    }
  }
  return out;
}

/**
 * Merge metadata findings from qpdf (if verified) and pure-JS structural fallback.
 */
function mergeMetadata(jsMeta, qpdfMeta) {
  if (!qpdfMeta) return jsMeta;

  const sensitiveInfoKeys = { ...jsMeta.sensitiveInfoKeys };
  for (const [key, val] of Object.entries(qpdfMeta.sensitiveInfoKeys || {})) {
    if (!sensitiveInfoKeys[key]) {
      sensitiveInfoKeys[key] = val;
    } else {
      const mergedTokens = dedupeTokens([
        ...(sensitiveInfoKeys[key].matchedTokens || []),
        ...(val.matchedTokens || []),
      ]);
      sensitiveInfoKeys[key] = {
        present: true,
        count: Math.max(sensitiveInfoKeys[key].count, val.count),
        maxLength: Math.max(sensitiveInfoKeys[key].maxLength, val.maxLength),
        tokenLeak: sensitiveInfoKeys[key].tokenLeak || val.tokenLeak,
        matchedTokens: mergedTokens,
      };
    }
  }

  const sensitiveInfoKeyNames = Object.keys(sensitiveInfoKeys);
  const xmpPresent = Boolean(jsMeta.xmpPresent || qpdfMeta.xmpPresent);
  const xmpTokenLeaks = dedupeTokens([
    ...(jsMeta.xmpTokenLeaks || []),
    ...(qpdfMeta.xmpTokenLeaks || []),
  ]);
  const annotationCount = Math.max(jsMeta.annotationCount || 0, qpdfMeta.annotationCount || 0);
  const annotationTokenLeaks = dedupeTokens([
    ...(jsMeta.annotationTokenLeaks || []),
    ...(qpdfMeta.annotationTokenLeaks || []),
  ]);

  return {
    sensitiveInfoKeys,
    sensitiveInfoKeyNames,
    xmpPresent,
    xmpTokenLeaks,
    annotationCount,
    annotationTokenLeaks,
  };
}

/**
 * Merge attachment findings from external pdfdetach, qpdf QDF inspection, and pure-JS inspection.
 */
function mergeAttachments(jsAtt, qpdfAtt, pdfdetachRes) {
  const seen = new Set();
  const names = [];
  const addNames = (list) => {
    for (const raw of list || []) {
      const val = String(raw || '').trim();
      if (!val || seen.has(val)) continue;
      seen.add(val);
      names.push(val);
    }
  };

  if (pdfdetachRes.status === 'VERIFIED') {
    addNames(pdfdetachRes.names);
  }
  if (qpdfAtt) {
    addNames(qpdfAtt.names);
  }
  if (jsAtt) {
    addNames(jsAtt.names);
  }

  const pdfdetachCount =
    pdfdetachRes.status === 'VERIFIED' && typeof pdfdetachRes.count === 'number'
      ? pdfdetachRes.count
      : 0;
  const qpdfCount = qpdfAtt ? qpdfAtt.count || 0 : 0;
  const jsCount = jsAtt ? jsAtt.count || 0 : 0;
  const count = Math.max(pdfdetachCount, qpdfCount, jsCount, names.length);
  const detected = Boolean(
    count > 0 ||
      (jsAtt && jsAtt.detected) ||
      (qpdfAtt && qpdfAtt.detected) ||
      pdfdetachCount > 0
  );

  return {
    detected,
    count,
    names,
    externalPdfdetachStatus: pdfdetachRes.status,
  };
}

/**
 * Merge Optional Content Group (OCG) layer markers from pure-JS and qpdf QDF inspections.
 */
function mergeOptionalContentLayers(jsOcg, qpdfOcg) {
  const seen = new Set();
  const markersFound = [];
  for (const marker of [...(jsOcg?.markersFound || []), ...(qpdfOcg?.markersFound || [])]) {
    if (!seen.has(marker)) {
      seen.add(marker);
      markersFound.push(marker);
    }
  }
  return {
    detected: Boolean(jsOcg?.detected || qpdfOcg?.detected || markersFound.length > 0),
    markersFound,
  };
}

/**
 * Core verification entry point.
 */
export function verifyPdf(pdfPath, options = {}) {
  const absPath = resolve(pdfPath);
  if (!existsSync(absPath)) {
    throw new Error(`PDF file not found: ${pdfPath}`);
  }
  const stat = statSync(absPath);
  if (!stat.isFile()) {
    throw new Error(`Path is not a file: ${pdfPath}`);
  }

  const pdfBuffer = readFileSync(absPath);
  const header = pdfBuffer.subarray(0, 1024).toString('latin1');
  if (!header.includes('%PDF-')) {
    throw new Error(`File does not appear to be a valid PDF (missing %PDF- header): ${pdfPath}`);
  }

  const sha256 = createHash('sha256').update(pdfBuffer).digest('hex');
  const tokens = dedupeTokens(options.tokens || []);
  const strict = Boolean(options.strict);
  const policy = {
    strict,
    failOnMetadata: Boolean(options.failOnMetadata || strict),
    failOnText: Boolean(options.failOnText),
    failOnIncremental: Boolean(options.failOnIncremental || strict),
    failOnAttachments: Boolean(options.failOnAttachments || strict),
    failOnOcg: Boolean(options.failOnOcg || strict),
    requireExternal: Boolean(options.requireExternal),
    builtinPatterns: Boolean(options.builtinPatterns),
    inspectOnly: Boolean(options.inspectOnly),
    noExternal: Boolean(options.noExternal),
  };

  // Run engines (or explicitly disable all external binaries with --no-external)
  const disabledEngine = () => ({
    status: 'DISABLED',
    version: null,
    extractableBytes: null,
    extractableChars: null,
    matchedTokens: [],
    tokenLocations: {},
    patternMatches: [],
    error: null,
  });
  const pdftotextRes = policy.noExternal
    ? disabledEngine()
    : runPdftotext(absPath, {
        tokens,
        builtinPatterns: policy.builtinPatterns,
      });
  const qpdfRes = policy.noExternal
    ? { ...disabledEngine(), warnings: [] }
    : runQpdf(absPath, {
        tokens,
        builtinPatterns: policy.builtinPatterns,
      });
  const pdfdetachRes = policy.noExternal
    ? { ...disabledEngine(), count: null, names: [] }
    : runPdfdetach(absPath);
  const pureJsRes = inspectPdfBuffer(pdfBuffer, {
    tokens,
    builtinPatterns: policy.builtinPatterns,
  });

  const warnings = [];
  if (policy.noExternal) {
    warnings.push(
      '--no-external was set: external binaries (pdftotext/qpdf/pdfdetach) were not invoked; fallback_pure_js ran exclusively.'
    );
  }
  if (!policy.noExternal && pdftotextRes.status === 'NOT_INSTALLED') {
    warnings.push(
      `pdftotext is NOT installed on PATH (status: NOT_INSTALLED). External text-layer verification did not run; fallback_pure_js ran instead. ${INSTALL_HINT}`
    );
  } else if (pdftotextRes.status === 'ERROR') {
    warnings.push(`pdftotext encountered an error: ${pdftotextRes.error}`);
  }

  if (!policy.noExternal && qpdfRes.status === 'NOT_INSTALLED') {
    warnings.push(
      `qpdf is NOT installed on PATH (status: NOT_INSTALLED). External QDF stream decompression did not run; fallback_pure_js ran instead. ${INSTALL_HINT}`
    );
  } else if (qpdfRes.status === 'ERROR') {
    warnings.push(`qpdf encountered an error: ${qpdfRes.error}`);
  } else if (Array.isArray(qpdfRes.warnings) && qpdfRes.warnings.length > 0) {
    for (const qw of qpdfRes.warnings) {
      warnings.push(qw);
    }
  }

  if (!policy.noExternal && pdfdetachRes.status === 'NOT_INSTALLED') {
    warnings.push(
      `pdfdetach is NOT installed on PATH (status: NOT_INSTALLED). External embedded-attachment enumeration did not run; fallback_pure_js structural attachment detection ran instead. ${INSTALL_HINT}`
    );
  } else if (pdfdetachRes.status === 'ERROR') {
    warnings.push(`pdfdetach encountered an error: ${pdfdetachRes.error}`);
  }

  if (pureJsRes.encrypted) {
    warnings.push(
      'Encrypted PDF detected (/Encrypt dictionary or /Crypt filter present); streams cannot be verified without decryption (fail-closed ERROR).'
    );
  }
  if (pureJsRes.corrupt) {
    warnings.push(
      `Corrupt or malformed PDF structure detected: ${pureJsRes.corruptReasons.join('; ')} (fail-closed ERROR).`
    );
  }
  if (pureJsRes.unsupportedFilters.length > 0) {
    warnings.push(
      `Pure-JS inspector encountered unsupported non-image stream filter(s): ${pureJsRes.unsupportedFilters.join(', ')}. Install qpdf for full stream decompression.`
    );
  }
  if (pureJsRes.failedDecodeStreams > 0) {
    warnings.push(
      `Pure-JS inspector failed to decode ${pureJsRes.failedDecodeStreams} non-image stream(s)` +
        (pureJsRes.failedFilters.length > 0 ? ` (${pureJsRes.failedFilters.join(', ')})` : '') +
        '.'
    );
  }
  if (pureJsRes.decompressionCapped) {
    warnings.push(
      'Pure-JS stream decoder hit its safety decompression byte cap (zip-bomb guard); inspect large streams with external qpdf.'
    );
  }
  if (pureJsRes.scanCapped) {
    warnings.push(
      'Pure-JS content stream scanner hit its per-stream safety byte cap; inspect large streams with external qpdf.'
    );
  }

  const metadata = mergeMetadata(
    pureJsRes.metadata,
    qpdfRes.status === 'VERIFIED' ? qpdfRes.metadata : null
  );
  const incrementalUpdates = pureJsRes.incrementalUpdates;
  const attachments = mergeAttachments(
    pureJsRes.attachments,
    qpdfRes.status === 'VERIFIED' ? qpdfRes.attachments : null,
    pdfdetachRes
  );
  const optionalContentLayers = mergeOptionalContentLayers(
    pureJsRes.optionalContentLayers,
    qpdfRes.status === 'VERIFIED' ? qpdfRes.optionalContentLayers : null
  );
  const comparisonConfig = {
    unicodeNormalization: 'NFKC',
    strippedBidiAndZeroWidthChars: true,
    strippedCodePoints: [...STRIPPED_CODE_POINTS],
    confusableHomoglyphFolding: true,
    minTokenLengthForHomoglyphFolding: MIN_HOMOGLYPH_TOKEN_LENGTH,
    adjacentTextRunsJoined: true,
    toUnicodeCMapDecoding: true,
    tokensCheckedCount: tokens.length,
  };

  // Aggregate per-token findings across all engines
  const tokenChecks = tokens.map((token) => {
    const locations = [];
    if (pdftotextRes.tokenLocations[token]) {
      for (const loc of pdftotextRes.tokenLocations[token]) {
        locations.push(`external_pdftotext:${loc}`);
      }
    }
    if (qpdfRes.tokenLocations[token]) {
      for (const loc of qpdfRes.tokenLocations[token]) {
        locations.push(`external_qpdf:${loc}`);
      }
    }
    if (pureJsRes.tokenLocations[token]) {
      for (const loc of pureJsRes.tokenLocations[token]) {
        locations.push(`fallback_pure_js:${loc}`);
      }
    }
    return {
      token,
      status: locations.length > 0 ? 'LEAKED' : 'CLEAN',
      foundIn: locations,
    };
  });

  // Aggregate built-in pattern matches
  const patternMap = new Map();
  const ingestPatterns = (engineName, list) => {
    for (const item of list || []) {
      if (!patternMap.has(item.id)) {
        patternMap.set(item.id, {
          id: item.id,
          label: item.label,
          count: item.count,
          engines: [engineName],
        });
      } else {
        const cur = patternMap.get(item.id);
        cur.count = Math.max(cur.count, item.count);
        if (!cur.engines.includes(engineName)) cur.engines.push(engineName);
      }
    }
  };
  if (policy.builtinPatterns) {
    ingestPatterns('external_pdftotext', pdftotextRes.patternMatches);
    ingestPatterns('external_qpdf', qpdfRes.patternMatches);
    ingestPatterns('fallback_pure_js', pureJsRes.patternMatches);
  }
  const patternChecks = [...patternMap.values()];

  // Determine verdict & exit code
  const leakedTokensCount = tokenChecks.filter((t) => t.status === 'LEAKED').length;
  const hasSensitiveMetadata =
    metadata.sensitiveInfoKeyNames.length > 0 || metadata.xmpPresent;
  const maxExtractableBytes = Math.max(
    pdftotextRes.status === 'VERIFIED' ? pdftotextRes.extractableBytes : 0,
    qpdfRes.status === 'VERIFIED' ? qpdfRes.extractableBytes : 0,
    pureJsRes.extractableTextBytes
  );

  const missingExternal =
    policy.requireExternal &&
    (pdftotextRes.status !== 'VERIFIED' || qpdfRes.status !== 'VERIFIED');

  const externalEngineErrors = [];
  if (pdftotextRes.status === 'ERROR') {
    externalEngineErrors.push(`external_pdftotext error: ${pdftotextRes.error || 'unknown error'}`);
  }
  if (qpdfRes.status === 'ERROR') {
    externalEngineErrors.push(`external_qpdf error: ${qpdfRes.error || 'unknown error'}`);
  }
  if (pdfdetachRes.status === 'ERROR') {
    externalEngineErrors.push(`external_pdfdetach error: ${pdfdetachRes.error || 'unknown error'}`);
  }

  const pureJsUndecodedReasons = [];
  if (pureJsRes.unsupportedFilters.length > 0) {
    pureJsUndecodedReasons.push(
      `unsupported non-image stream filter(s): ${pureJsRes.unsupportedFilters.join(', ')}`
    );
  }
  if (pureJsRes.failedDecodeStreams > 0) {
    pureJsUndecodedReasons.push(
      `${pureJsRes.failedDecodeStreams} non-image stream(s) failed to decode`
    );
  }
  if (pureJsRes.decompressionCapped) {
    pureJsUndecodedReasons.push('stream decompression exceeded safety byte cap');
  }
  if (pureJsRes.scanCapped) {
    pureJsUndecodedReasons.push('content stream exceeded safety scan byte cap');
  }

  const undecodedWithoutQpdf =
    pureJsUndecodedReasons.length > 0 && qpdfRes.status !== 'VERIFIED';

  const failReasons = [];
  if (leakedTokensCount > 0) {
    failReasons.push(`${leakedTokensCount} of ${tokens.length} token(s) leaked`);
  }
  if (policy.builtinPatterns && patternChecks.length > 0) {
    failReasons.push(`${patternChecks.length} built-in PII pattern category(ies) matched`);
  }
  if (policy.failOnMetadata && hasSensitiveMetadata) {
    const parts = [];
    if (metadata.sensitiveInfoKeyNames.length > 0) {
      parts.push(`/Info keys (${metadata.sensitiveInfoKeyNames.join(', ')})`);
    }
    if (metadata.xmpPresent) {
      parts.push('XMP packet');
    }
    failReasons.push(`sensitive metadata present: ${parts.join(' + ')}`);
  }
  if (policy.failOnText && maxExtractableBytes > 0) {
    failReasons.push(`${maxExtractableBytes} extractable text byte(s) remain`);
  }
  if (policy.failOnIncremental && incrementalUpdates.detected) {
    failReasons.push(
      `incremental saves / multiple revisions detected (%%EOF=${incrementalUpdates.eofCount}, startxref=${incrementalUpdates.startxrefCount})`
    );
  }
  if (policy.failOnAttachments && attachments.detected) {
    const namesDetail =
      attachments.names.length > 0 ? `: ${attachments.names.join(', ')}` : '';
    failReasons.push(`embedded attachment(s) detected (count=${attachments.count}${namesDetail})`);
  }
  if (policy.failOnOcg && optionalContentLayers.detected) {
    failReasons.push(
      `optional content layers (OCG) detected (${optionalContentLayers.markersFound.join(', ')})`
    );
  }

  let verdict = 'PASS';
  let exitCode = 0;
  let summary = '';

  if (missingExternal) {
    verdict = 'ERROR';
    exitCode = 2;
    summary =
      'ERROR: --require-external was set, but one or more external binaries (pdftotext/qpdf) did not run.';
  } else if (pureJsRes.encrypted) {
    verdict = 'ERROR';
    exitCode = 2;
    summary =
      'ERROR: Encrypted PDF detected (/Encrypt); cannot verify redaction without decrypting first (fail-closed).';
  } else if (pureJsRes.corrupt) {
    verdict = 'ERROR';
    exitCode = 2;
    summary = `ERROR: Corrupt or malformed PDF structure (${pureJsRes.corruptReasons.join('; ')}); cannot verify redaction (fail-closed).`;
  } else if (failReasons.length > 0) {
    verdict = 'FAIL';
    exitCode = 1;
    summary = `FAIL: ${failReasons.join('; ')}.`;
  } else if (externalEngineErrors.length > 0) {
    verdict = 'ERROR';
    exitCode = 2;
    summary = `ERROR: External verification engine failed (${externalEngineErrors.join('; ')}); refusing false PASS (fail-closed).`;
  } else if (undecodedWithoutQpdf) {
    verdict = 'ERROR';
    exitCode = 2;
    summary = `ERROR: Incomplete stream inspection without external qpdf (${pureJsUndecodedReasons.join('; ')}); refusing false PASS (fail-closed).`;
  } else if (
    tokens.length === 0 &&
    !policy.builtinPatterns &&
    (policy.inspectOnly ||
      maxExtractableBytes > 0 ||
      hasSensitiveMetadata ||
      incrementalUpdates.detected ||
      attachments.detected ||
      optionalContentLayers.detected)
  ) {
    verdict = 'INSPECTED';
    exitCode = 0;
    const textNote = `extractable text: ${maxExtractableBytes} bytes`;
    const metaNote = hasSensitiveMetadata
      ? `sensitive metadata present (${metadata.sensitiveInfoKeyNames.join(', ') || 'XMP'})`
      : 'no sensitive metadata detected';
    summary = `INSPECTED (no tokens checked): ${textNote}; ${metaNote}; annotations: ${metadata.annotationCount}.`;
  } else {
    verdict = 'PASS';
    exitCode = 0;
    const tokenNote =
      tokens.length > 0
        ? `0 of ${tokens.length} checked token(s) leaked`
        : 'policy checks passed';
    const textNote = `extractable text: ${maxExtractableBytes} bytes`;
    const metaNote = hasSensitiveMetadata
      ? `warning: sensitive metadata present (${metadata.sensitiveInfoKeyNames.join(', ') || 'XMP'})`
      : 'no sensitive metadata detected';
    summary = `PASS: ${tokenNote}; ${textNote}; ${metaNote}.`;
  }

  return {
    schemaVersion: SCHEMA_VERSION,
    tool: {
      name: TOOL_NAME,
      version: TOOL_VERSION,
      license: 'MIT',
    },
    timestamp: new Date().toISOString(),
    file: {
      path: absPath,
      basename: basename(absPath),
      bytes: pdfBuffer.length,
      sha256,
    },
    verdict,
    exitCode,
    policy,
    engines: {
      external_pdftotext: {
        status: pdftotextRes.status,
        version: pdftotextRes.version,
        extractableBytes: pdftotextRes.extractableBytes,
        extractableChars: pdftotextRes.extractableChars,
        matchedTokens: pdftotextRes.matchedTokens,
        error: pdftotextRes.error,
      },
      external_qpdf: {
        status: qpdfRes.status,
        version: qpdfRes.version,
        extractableBytes: qpdfRes.extractableBytes ?? null,
        extractableChars: qpdfRes.extractableChars ?? null,
        matchedTokens: qpdfRes.matchedTokens,
        warnings: qpdfRes.warnings || [],
        error: qpdfRes.error,
      },
      external_pdfdetach: {
        status: pdfdetachRes.status,
        version: pdfdetachRes.version,
        attachmentsCount: pdfdetachRes.count,
        attachmentNames: pdfdetachRes.names,
        error: pdfdetachRes.error,
      },
      fallback_pure_js: {
        status: pureJsRes.incomplete ? 'INCOMPLETE' : 'VERIFIED',
        version: `node ${process.version} (built-in zlib)`,
        encrypted: pureJsRes.encrypted,
        corrupt: pureJsRes.corrupt,
        corruptReasons: pureJsRes.corruptReasons,
        streamsInspected: pureJsRes.streamsInspected,
        flateStreamsInflated: pureJsRes.flateStreamsInflated,
        decodedFilterStreams: pureJsRes.decodedFilterStreams,
        imageStreamsSkipped: pureJsRes.imageStreamsSkipped,
        unsupportedFilters: pureJsRes.unsupportedFilters,
        failedFilters: pureJsRes.failedFilters,
        failedDecodeStreams: pureJsRes.failedDecodeStreams,
        decompressionCapped: pureJsRes.decompressionCapped,
        scanCapped: pureJsRes.scanCapped,
        extractableBytes: pureJsRes.extractableTextBytes,
        extractableChars: pureJsRes.extractableTextChars,
        matchedTokens: pureJsRes.matchedTokens,
        error: null,
      },
    },
    tokenChecks,
    patternChecks,
    comparisonConfig,
    incrementalUpdates,
    attachments,
    optionalContentLayers,
    metadata,
    warnings,
    limitations: LIMITATIONS,
    summary,
  };
}

function printHelp() {
  process.stdout.write(`
${TOOL_NAME} v${TOOL_VERSION} (MIT License)
Independent third-party PDF redaction verification harness.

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
      --no-external          Disable all external binaries; run pure-JS fallback exclusively
      --inspect-only         Run structural/metadata inspection without tokens (verdict: INSPECTED)
      --format <type>        Stdout format: text (default), md, or json
      --json-out <path>      Write full JSON report to path
      --md-out <path>        Write full Markdown report to path
  -v, --version              Print tool version
  -h, --help                 Show this help text

Exit codes:
  0  PASS / INSPECTED — zero leaks detected (or --inspect-only completed cleanly)
  1  FAIL             — one or more leaks detected (or enabled metadata/text/incremental/attachment/ocg/pattern policy failed)
  2  ERROR            — invalid arguments, missing/corrupt/encrypted PDF, undecoded stream filter without qpdf, external engine error, or unmet --require-external
`);
}

function parseArgs(argv) {
  const opts = {
    pdfPath: null,
    tokens: [],
    tokensFiles: [],
    builtinPatterns: false,
    failOnMetadata: false,
    failOnText: false,
    failOnIncremental: false,
    failOnAttachments: false,
    failOnOcg: false,
    strict: false,
    requireExternal: false,
    noExternal: false,
    inspectOnly: false,
    format: 'text',
    jsonOut: null,
    mdOut: null,
    help: false,
    version: false,
  };

  const requireValue = (flag, idx) => {
    if (idx + 1 >= argv.length) {
      throw new Error(`Missing value for ${flag}`);
    }
    return argv[idx + 1];
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    switch (arg) {
      case '-h':
      case '--help':
        opts.help = true;
        break;
      case '-v':
      case '--version':
        opts.version = true;
        break;
      case '-f':
      case '--file':
        opts.pdfPath = requireValue(arg, i++);
        break;
      case '-t':
      case '--token':
        opts.tokens.push(requireValue(arg, i++));
        break;
      case '--tokens': {
        const csv = requireValue(arg, i++);
        for (const piece of csv.split(',')) {
          if (piece.trim()) opts.tokens.push(piece.trim());
        }
        break;
      }
      case '--tokens-file':
        opts.tokensFiles.push(requireValue(arg, i++));
        break;
      case '--builtin-patterns':
        opts.builtinPatterns = true;
        break;
      case '--fail-on-metadata':
        opts.failOnMetadata = true;
        break;
      case '--fail-on-text':
        opts.failOnText = true;
        break;
      case '--fail-on-incremental':
        opts.failOnIncremental = true;
        break;
      case '--fail-on-attachments':
        opts.failOnAttachments = true;
        break;
      case '--fail-on-ocg':
        opts.failOnOcg = true;
        break;
      case '--strict':
        opts.strict = true;
        opts.failOnMetadata = true;
        opts.failOnIncremental = true;
        opts.failOnAttachments = true;
        opts.failOnOcg = true;
        break;
      case '--require-external':
        opts.requireExternal = true;
        break;
      case '--no-external':
        opts.noExternal = true;
        break;
      case '--inspect-only':
        opts.inspectOnly = true;
        break;
      case '--format': {
        const fmt = requireValue(arg, i++).toLowerCase();
        if (!['text', 'md', 'json'].includes(fmt)) {
          throw new Error(`Unsupported --format "${fmt}". Use text, md, or json.`);
        }
        opts.format = fmt;
        break;
      }
      case '--json-out':
        opts.jsonOut = requireValue(arg, i++);
        break;
      case '--md-out':
        opts.mdOut = requireValue(arg, i++);
        break;
      default:
        if (arg.startsWith('-')) {
          throw new Error(`Unknown option: ${arg}`);
        }
        if (opts.pdfPath) {
          throw new Error(`Unexpected extra positional argument: ${arg}`);
        }
        opts.pdfPath = arg;
        break;
    }
  }

  return opts;
}

function writeOutFile(outPath, content) {
  const abs = resolve(outPath);
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, content, 'utf8');
}

export function runCli(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\nRun with --help for usage.\n`);
    return 2;
  }

  if (opts.help) {
    printHelp();
    return 0;
  }

  if (opts.version) {
    process.stdout.write(`${TOOL_NAME} ${TOOL_VERSION}\n`);
    return 0;
  }

  if (!opts.pdfPath) {
    process.stderr.write('Error: PDF path is required.\nRun with --help for usage.\n');
    return 2;
  }

  const allTokens = [...opts.tokens];
  try {
    for (const tf of opts.tokensFiles) {
      allTokens.push(...parseTokensFile(tf));
    }
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    return 2;
  }

  const dedupedTokens = dedupeTokens(allTokens);
  if (
    dedupedTokens.length === 0 &&
    !opts.builtinPatterns &&
    !opts.failOnMetadata &&
    !opts.failOnText &&
    !opts.failOnIncremental &&
    !opts.failOnAttachments &&
    !opts.failOnOcg &&
    !opts.strict &&
    !opts.inspectOnly
  ) {
    process.stderr.write(
      'Error: Provide at least one sensitive token (--token, --tokens, or --tokens-file), or pass --builtin-patterns / --fail-on-metadata / --fail-on-text / --fail-on-incremental / --fail-on-attachments / --fail-on-ocg / --strict / --inspect-only.\n'
    );
    return 2;
  }

  let report;
  try {
    report = verifyPdf(opts.pdfPath, {
      tokens: dedupedTokens,
      builtinPatterns: opts.builtinPatterns,
      failOnMetadata: opts.failOnMetadata,
      failOnText: opts.failOnText,
      failOnIncremental: opts.failOnIncremental,
      failOnAttachments: opts.failOnAttachments,
      failOnOcg: opts.failOnOcg,
      strict: opts.strict,
      requireExternal: opts.requireExternal,
      noExternal: opts.noExternal,
      inspectOnly: opts.inspectOnly,
    });
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    return 2;
  }

  if (opts.jsonOut) {
    writeOutFile(opts.jsonOut, formatJson(report));
  }
  if (opts.mdOut) {
    writeOutFile(opts.mdOut, formatMarkdown(report));
  }

  if (opts.format === 'json') {
    process.stdout.write(formatJson(report));
  } else if (opts.format === 'md') {
    process.stdout.write(formatMarkdown(report));
  } else {
    process.stdout.write(formatTerminal(report));
  }

  return report.exitCode;
}

const isMain =
  process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url;

if (isMain) {
  const code = runCli();
  process.exit(code);
}
