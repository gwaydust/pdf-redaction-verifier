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
 * Detect whether `pdftotext` is installed on PATH and return its version string.
 */
export function detectPdftotext() {
  const res = spawnSync('pdftotext', ['-v'], {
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

  const probe = detectPdftotext();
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

  const res = spawnSync(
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

  let matchedTokens = findTokenMatches(text, tokens);
  let patternMatches = checkBuiltinPatterns ? findBuiltinPatternMatches(text) : [];

  // Poppler `-layout` applies visual BiDi reordering to RTL scripts (e.g., Arabic/Hebrew),
  // which turns logical-order content streams into reversed visual strings. When RTL/BiDi
  // characters are detected in `-layout` output, also inspect `-raw` (content-stream order)
  // so both visual-order and logical-order RTL PDFs are verified without reversal heuristics.
  const hasRtlOrBidi = /[\u0590-\u08FF\uFB1D-\uFDFF\uFE70-\uFEFF\u202B\u202E]/.test(text);
  if (hasRtlOrBidi && (matchedTokens.length < tokens.length || checkBuiltinPatterns)) {
    const rawRes = spawnSync(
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
      const rawText = rawRes.stdout.toString('utf8');
      const rawMatched = findTokenMatches(rawText, tokens);
      if (rawMatched.length > 0) {
        const seen = new Set(matchedTokens);
        for (const t of rawMatched) {
          if (!seen.has(t)) {
            seen.add(t);
            matchedTokens.push(t);
          }
        }
      }
      if (checkBuiltinPatterns) {
        const rawPatterns = findBuiltinPatternMatches(rawText);
        if (rawPatterns.length > 0) {
          const byId = new Map(patternMatches.map((p) => [p.id, { ...p }]));
          for (const p of rawPatterns) {
            if (!byId.has(p.id)) byId.set(p.id, p);
            else byId.get(p.id).count = Math.max(byId.get(p.id).count, p.count);
          }
          patternMatches = [...byId.values()];
        }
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
