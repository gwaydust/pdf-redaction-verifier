/**
 * Safe wrappers around independent external PDF inspection binaries:
 *   - pdftotext (Poppler or Xpdf)
 *   - qpdf
 *   - pdfdetach (Poppler)
 *
 * Security properties:
 * - Uses spawnSync with argument arrays (`shell: false`) ONLY — zero command injection risk.
 * - Never fabricates results when a binary is absent (`status: 'NOT_INSTALLED'`).
 * - Cleans up temporary QDF files in `finally`.
 */

import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, existsSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  findTokenMatches,
  findBuiltinPatternMatches,
  inspectPdfBuffer,
} from './pdf-inspector.mjs';

const VERSION_TIMEOUT_MS = 10_000;
const RUN_TIMEOUT_MS = 60_000;
const MAX_TEXT_BUFFER_BYTES = 64 * 1024 * 1024;
export const MAX_QDF_READ_BYTES = 64 * 1024 * 1024;

function parseFirstLine(output) {
  const lines = String(output || '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  return lines[0] || null;
}

/**
 * Decode the five XML entities emitted by Poppler's `myXmlTokenReplace` in a
 * single O(n) pass (never double-unescapes sequences like `&amp;lt;`).
 */
function decodeXmlEntities(str) {
  return String(str || '').replace(/&(amp|apos|quot|lt|gt);/g, (_, entity) => {
    switch (entity) {
      case 'amp':
        return '&';
      case 'apos':
        return "'";
      case 'quot':
        return '"';
      case 'lt':
        return '<';
      case 'gt':
        return '>';
      default:
        return `&${entity};`;
    }
  });
}

/**
 * Extract plain text strictly from `<word ...>...</word>` elements inside
 * Poppler `pdftotext -bbox -raw` XHTML `<doc>...</doc>` output.
 *
 * Security & correctness properties:
 * - Strictly ignores `<head>` (`<title>`, `<meta>` from PDF `/Info` metadata)
 *   so document metadata never contaminates `text_layer` verification.
 * - Uses strict O(n) non-backtracking regexes (zero ReDoS surface).
 * - Reconstructs line breaks and intra-line spacing from word bounding boxes
 *   matching Poppler's `TextPage::dump` `rawOrder` spacing heuristic.
 */
export function extractPopplerBboxText(html) {
  const source = String(html || '');
  if (!source) return '';

  const headEnd = source.indexOf('</head>');
  const searchFrom = headEnd !== -1 ? headEnd + '</head>'.length : 0;
  const docStart = source.indexOf('<doc>', searchFrom);
  if (docStart === -1) return '';
  const docEnd = source.lastIndexOf('</doc>');
  const docBody =
    docEnd > docStart
      ? source.slice(docStart + '<doc>'.length, docEnd)
      : source.slice(docStart + '<doc>'.length);

  const parts = [];
  let prevYMin = null;
  let prevXMax = null;
  let prevLineHeight = 0;
  let pendingPageBreak = false;

  const tokenRegex = /<page\b[^>]*>|<word\b([^>]*)>([^<]*)<\/word>/g;
  let match;
  while ((match = tokenRegex.exec(docBody)) !== null) {
    if (match[1] === undefined) {
      if (parts.length > 0) {
        pendingPageBreak = true;
      }
      prevYMin = null;
      prevXMax = null;
      prevLineHeight = 0;
      continue;
    }

    const wordText = decodeXmlEntities(match[2]);
    if (!wordText) continue;

    const attrs = match[1];
    const xMinMatch = attrs.match(/\bxMin="([^"]+)"/);
    const yMinMatch = attrs.match(/\byMin="([^"]+)"/);
    const xMaxMatch = attrs.match(/\bxMax="([^"]+)"/);
    const yMaxMatch = attrs.match(/\byMax="([^"]+)"/);
    const xMin = xMinMatch ? Number.parseFloat(xMinMatch[1]) : Number.NaN;
    const yMin = yMinMatch ? Number.parseFloat(yMinMatch[1]) : Number.NaN;
    const xMax = xMaxMatch ? Number.parseFloat(xMaxMatch[1]) : Number.NaN;
    const yMax = yMaxMatch ? Number.parseFloat(yMaxMatch[1]) : Number.NaN;
    const lineHeight =
      Number.isFinite(yMin) && Number.isFinite(yMax) && yMax > yMin ? yMax - yMin : prevLineHeight;

    if (parts.length > 0) {
      if (pendingPageBreak) {
        parts.push('\n');
      } else if (prevYMin !== null && Number.isFinite(yMin)) {
        const refHeight = Math.max(lineHeight, prevLineHeight);
        const yTolerance = Math.max(2, refHeight * 0.5);
        if (Math.abs(yMin - prevYMin) <= yTolerance) {
          if (Number.isFinite(xMin) && Number.isFinite(prevXMax) && refHeight > 0) {
            const dx = xMin - prevXMax;
            const abutting = dx >= -0.1 * refHeight && dx <= 0.2 * refHeight;
            if (!abutting) parts.push(' ');
          } else {
            parts.push(' ');
          }
        } else {
          parts.push('\n');
        }
      } else {
        parts.push(' ');
      }
    }

    pendingPageBreak = false;
    parts.push(wordText);
    if (Number.isFinite(yMin)) prevYMin = yMin;
    if (Number.isFinite(xMax)) prevXMax = xMax;
    if (lineHeight > 0) prevLineHeight = lineHeight;
  }

  return parts.join('');
}

function mergeTextMatches(candidateText, tokens, checkBuiltinPatterns, matchedTokens, patternMatches) {
  if (!candidateText) return patternMatches;
  const extraTokens = findTokenMatches(candidateText, tokens);
  if (extraTokens.length > 0) {
    const seen = new Set(matchedTokens);
    for (const t of extraTokens) {
      if (!seen.has(t)) {
        seen.add(t);
        matchedTokens.push(t);
      }
    }
  }
  if (checkBuiltinPatterns) {
    const extraPatterns = findBuiltinPatternMatches(candidateText);
    if (extraPatterns.length > 0) {
      const byId = new Map(patternMatches.map((p) => [p.id, { ...p }]));
      for (const p of extraPatterns) {
        if (!byId.has(p.id)) byId.set(p.id, p);
        else byId.get(p.id).count = Math.max(byId.get(p.id).count, p.count);
      }
      return [...byId.values()];
    }
  }
  return patternMatches;
}

/**
 * Detect whether `pdftotext` is installed on PATH and return its version string.
 */
export function detectPdftotext(spawnFn = spawnSync) {
  const execSpawn = typeof spawnFn === 'function' ? spawnFn : spawnSync;
  const res = execSpawn('pdftotext', ['-v'], {
    encoding: 'utf8',
    shell: false,
    timeout: VERSION_TIMEOUT_MS,
  });

  if (res.error && res.error.code === 'ENOENT') {
    return { installed: false, version: null, error: null };
  }
  if (res.error) {
    return { installed: false, version: null, error: res.error.message };
  }

  // Both Poppler and Xpdf print version info to stderr (and Xpdf may exit 0 or 99)
  const combined = `${res.stderr || ''}\n${res.stdout || ''}`;
  const firstLine = parseFirstLine(combined);
  const copyrightLine = combined
    .split(/\r?\n/)
    .map((l) => l.trim())
    .find((l) => /poppler|glyph & cog|xpdf/i.test(l));

  const version =
    firstLine && copyrightLine && !firstLine.toLowerCase().includes('poppler')
      ? `${firstLine} (${copyrightLine})`
      : firstLine || 'pdftotext (version unknown)';

  return { installed: true, version, error: null };
}

/**
 * Run `pdftotext -enc UTF-8 -layout -nopgbrk <pdfPath> -` and inspect extracted text.
 */
export function runPdftotext(pdfPath, options = {}) {
  const tokens = options.tokens || [];
  const checkBuiltinPatterns = Boolean(options.builtinPatterns);
  const execSpawn = typeof options._spawnSync === 'function' ? options._spawnSync : spawnSync;

  const probe = detectPdftotext(execSpawn);
  if (!probe.installed) {
    return {
      status: probe.error ? 'ERROR' : 'NOT_INSTALLED',
      version: null,
      extractableBytes: null,
      extractableChars: null,
      matchedTokens: [],
      tokenLocations: {},
      patternMatches: [],
      error: probe.error,
    };
  }

  const res = execSpawn(
    'pdftotext',
    ['-enc', 'UTF-8', '-layout', '-nopgbrk', pdfPath, '-'],
    {
      encoding: 'buffer',
      shell: false,
      timeout: RUN_TIMEOUT_MS,
      maxBuffer: MAX_TEXT_BUFFER_BYTES,
    }
  );

  if (res.error) {
    return {
      status: 'ERROR',
      version: probe.version,
      extractableBytes: null,
      extractableChars: null,
      matchedTokens: [],
      tokenLocations: {},
      patternMatches: [],
      error: res.error.message,
    };
  }

  if (res.status !== 0) {
    const stderrText = res.stderr ? res.stderr.toString('utf8').trim() : '';
    return {
      status: 'ERROR',
      version: probe.version,
      extractableBytes: null,
      extractableChars: null,
      matchedTokens: [],
      tokenLocations: {},
      patternMatches: [],
      error: stderrText || `pdftotext exited with status ${res.status}`,
    };
  }

  const rawBuf = res.stdout || Buffer.alloc(0);
  const text = rawBuf.toString('utf8');
  const trimmed = text.trim();
  const extractableBytes = trimmed.length === 0 ? 0 : Buffer.byteLength(trimmed, 'utf8');
  const extractableChars = trimmed.length;

  const matchedTokens = findTokenMatches(text, tokens);
  let patternMatches = checkBuiltinPatterns ? findBuiltinPatternMatches(text) : [];

  // Both Xpdf and Poppler `-layout` apply visual BiDi reordering (`reorderText`) to RTL
  // scripts (e.g., Arabic/Hebrew), turning logical-order content streams into reversed
  // visual strings. When RTL/BiDi characters are present in `-layout` output:
  //   1. Run `-raw` (Xpdf `-raw` emits un-reordered content-stream text directly).
  //   2. If tokens/patterns remain unmatched, run Poppler `-bbox -raw`: in Poppler
  //      (`TextOutputDev.cc`), `TextPage::dump()` still calls `dumpFragment()` ->
  //      `reorderText()` under `-raw` with `-enc UTF-8`, whereas `-bbox -raw` calls
  //      `printWordBBox()` -> `TextWord::getText()`, emitting true content-stream Unicode
  //      order without `reorderText()` and without blind string-reversal heuristics.
  //      On Xpdf (which does not support `-bbox`), `-bbox -raw` exits non-zero and is ignored.
  const hasRtlOrBidi = /[\u0590-\u08FF\uFB1D-\uFDFF\uFE70-\uFEFF\u200F\u202B\u202E\u2067]/.test(text);
  if (hasRtlOrBidi && (matchedTokens.length < tokens.length || checkBuiltinPatterns)) {
    const rawRes = execSpawn(
      'pdftotext',
      ['-enc', 'UTF-8', '-raw', '-nopgbrk', pdfPath, '-'],
      {
        encoding: 'buffer',
        shell: false,
        timeout: RUN_TIMEOUT_MS,
        maxBuffer: MAX_TEXT_BUFFER_BYTES,
      }
    );
    if (!rawRes.error && rawRes.status === 0 && rawRes.stdout) {
      patternMatches = mergeTextMatches(
        rawRes.stdout.toString('utf8'),
        tokens,
        checkBuiltinPatterns,
        matchedTokens,
        patternMatches
      );
    }

    if (matchedTokens.length < tokens.length || checkBuiltinPatterns) {
      const bboxRes = execSpawn(
        'pdftotext',
        ['-enc', 'UTF-8', '-bbox', '-raw', '-nopgbrk', pdfPath, '-'],
        {
          encoding: 'buffer',
          shell: false,
          timeout: RUN_TIMEOUT_MS,
          maxBuffer: MAX_TEXT_BUFFER_BYTES,
        }
      );
      if (!bboxRes.error && bboxRes.status === 0 && bboxRes.stdout) {
        const bboxText = extractPopplerBboxText(bboxRes.stdout.toString('utf8'));
        patternMatches = mergeTextMatches(
          bboxText,
          tokens,
          checkBuiltinPatterns,
          matchedTokens,
          patternMatches
        );
      }
    }
  }

  const tokenLocations = Object.fromEntries(
    matchedTokens.map((t) => [t, ['text_layer']])
  );

  return {
    status: 'VERIFIED',
    version: probe.version,
    extractableBytes,
    extractableChars,
    rawStdoutBytes: rawBuf.length,
    matchedTokens,
    tokenLocations,
    patternMatches,
    error: null,
  };
}

/**
 * Detect whether `qpdf` is installed on PATH and return its version string.
 */
export function detectQpdf() {
  const res = spawnSync('qpdf', ['--version'], {
    encoding: 'utf8',
    shell: false,
    timeout: VERSION_TIMEOUT_MS,
  });

  if (res.error && res.error.code === 'ENOENT') {
    return { installed: false, version: null, error: null };
  }
  if (res.error) {
    return { installed: false, version: null, error: res.error.message };
  }

  const combined = `${res.stdout || ''}\n${res.stderr || ''}`;
  const version = parseFirstLine(combined) || 'qpdf (version unknown)';
  return { installed: true, version, error: null };
}

/**
 * Run `qpdf --qdf --object-streams=disable <pdfPath> <tmp.qdf>` in an isolated temp dir,
 * inspect the decompressed QDF structure, and remove the temp dir in `finally`.
 */
export function runQpdf(pdfPath, options = {}) {
  const probe = detectQpdf();
  if (!probe.installed) {
    return {
      status: probe.error ? 'ERROR' : 'NOT_INSTALLED',
      version: null,
      matchedTokens: [],
      tokenLocations: {},
      patternMatches: [],
      metadata: null,
      attachments: null,
      optionalContentLayers: null,
      warnings: [],
      error: probe.error,
    };
  }

  let tempDir = null;
  try {
    tempDir = mkdtempSync(join(tmpdir(), 'pdf-redaction-verifier-'));
    const qdfOutPath = join(tempDir, 'decompressed.qdf.pdf');

    const res = spawnSync(
      'qpdf',
      ['--qdf', '--object-streams=disable', pdfPath, qdfOutPath],
      {
        encoding: 'utf8',
        shell: false,
        timeout: RUN_TIMEOUT_MS,
      }
    );

    if (res.error) {
      return {
        status: 'ERROR',
        version: probe.version,
        matchedTokens: [],
        tokenLocations: {},
        patternMatches: [],
        metadata: null,
        attachments: null,
        optionalContentLayers: null,
        warnings: [],
        error: res.error.message,
      };
    }

    // qpdf exits 0 on clean success and 3 on success with warnings
    const qdfSize = existsSync(qdfOutPath) ? statSync(qdfOutPath).size : 0;
    const qdfExists = qdfSize > 0;
    if ((res.status !== 0 && res.status !== 3) || !qdfExists) {
      return {
        status: 'ERROR',
        version: probe.version,
        matchedTokens: [],
        tokenLocations: {},
        patternMatches: [],
        metadata: null,
        attachments: null,
        optionalContentLayers: null,
        warnings: [],
        error: (res.stderr || '').trim() || `qpdf exited with status ${res.status}`,
      };
    }

    if (qdfSize > MAX_QDF_READ_BYTES) {
      return {
        status: 'ERROR',
        version: probe.version,
        matchedTokens: [],
        tokenLocations: {},
        patternMatches: [],
        metadata: null,
        attachments: null,
        optionalContentLayers: null,
        warnings: [],
        error: `qpdf QDF output (${qdfSize} bytes) exceeds safety read cap (${MAX_QDF_READ_BYTES} bytes).`,
      };
    }

    const warnings = [];
    if (res.status === 3) {
      const detail = (res.stderr || '').trim();
      warnings.push(
        detail
          ? `qpdf exited with status 3 (succeeded with warnings): ${detail}`
          : 'qpdf exited with status 3 (succeeded with warnings).'
      );
    }

    const qdfBuffer = readFileSync(qdfOutPath);
    const inspection = inspectPdfBuffer(qdfBuffer, options);

    return {
      status: 'VERIFIED',
      version: probe.version,
      qdfBytes: qdfBuffer.length,
      extractableBytes: inspection.extractableTextBytes,
      extractableChars: inspection.extractableTextChars,
      matchedTokens: inspection.matchedTokens,
      tokenLocations: inspection.tokenLocations,
      patternMatches: inspection.patternMatches,
      metadata: inspection.metadata,
      attachments: inspection.attachments,
      optionalContentLayers: inspection.optionalContentLayers,
      warnings,
      error: null,
    };
  } catch (err) {
    return {
      status: 'ERROR',
      version: probe.version,
      matchedTokens: [],
      tokenLocations: {},
      patternMatches: [],
      metadata: null,
      attachments: null,
      optionalContentLayers: null,
      warnings: [],
      error: err instanceof Error ? err.message : String(err),
    };
  } finally {
    if (tempDir) {
      try {
        rmSync(tempDir, { recursive: true, force: true });
      } catch {
        // Best-effort cleanup
      }
    }
  }
}

/**
 * Parse `pdfdetach -list <pdf>` stdout into `{ count, names }`.
 */
export function parsePdfdetachListOutput(stdout) {
  const lines = String(stdout || '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

  let reportedCount = 0;
  const names = [];
  const seen = new Set();

  for (const line of lines) {
    const headerMatch = line.match(/^(\d+)\s+embedded\s+files?\b/i);
    if (headerMatch) {
      reportedCount = Math.max(reportedCount, Number.parseInt(headerMatch[1], 10) || 0);
      continue;
    }
    const itemMatch = line.match(/^\d+:\s+(.+)$/);
    if (itemMatch) {
      const name = itemMatch[1].trim();
      if (name && !seen.has(name)) {
        seen.add(name);
        names.push(name);
      }
    }
  }

  return {
    count: Math.max(reportedCount, names.length),
    names,
  };
}

/**
 * Detect whether `pdfdetach` is installed on PATH and return its version string.
 */
export function detectPdfdetach() {
  const res = spawnSync('pdfdetach', ['-v'], {
    encoding: 'utf8',
    shell: false,
    timeout: VERSION_TIMEOUT_MS,
  });

  if (res.error && res.error.code === 'ENOENT') {
    return { installed: false, version: null, error: null };
  }
  if (res.error) {
    return { installed: false, version: null, error: res.error.message };
  }

  const combined = `${res.stderr || ''}\n${res.stdout || ''}`;
  const firstLine = parseFirstLine(combined);
  const copyrightLine = combined
    .split(/\r?\n/)
    .map((l) => l.trim())
    .find((l) => /poppler|glyph & cog|xpdf/i.test(l));

  const version =
    firstLine && copyrightLine && !firstLine.toLowerCase().includes('poppler')
      ? `${firstLine} (${copyrightLine})`
      : firstLine || 'pdfdetach (version unknown)';

  return { installed: true, version, error: null };
}

/**
 * Run `pdfdetach -list <pdfPath>` via `spawnSync` (`shell: false`) and parse embedded filenames.
 */
export function runPdfdetach(pdfPath) {
  const probe = detectPdfdetach();
  if (!probe.installed) {
    return {
      status: probe.error ? 'ERROR' : 'NOT_INSTALLED',
      version: null,
      count: null,
      names: [],
      error: probe.error,
    };
  }

  const res = spawnSync('pdfdetach', ['-list', pdfPath], {
    encoding: 'utf8',
    shell: false,
    timeout: RUN_TIMEOUT_MS,
    maxBuffer: MAX_TEXT_BUFFER_BYTES,
  });

  if (res.error) {
    return {
      status: 'ERROR',
      version: probe.version,
      count: null,
      names: [],
      error: res.error.message,
    };
  }

  if (res.status !== 0) {
    const stderrText = (res.stderr || '').trim();
    return {
      status: 'ERROR',
      version: probe.version,
      count: null,
      names: [],
      error: stderrText || `pdfdetach exited with status ${res.status}`,
    };
  }

  const parsed = parsePdfdetachListOutput(res.stdout || '');
  return {
    status: 'VERIFIED',
    version: probe.version,
    count: parsed.count,
    names: parsed.names,
    error: null,
  };
}
