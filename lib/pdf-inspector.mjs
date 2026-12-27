/**
 * Zero-dependency pure-JS PDF structural & stream inspector.
 *
 * Used both as a transparent fallback when external binaries (pdftotext/qpdf)
 * are unavailable AND as the structural parser for QDF files produced by qpdf.
 *
 * Security properties:
 * - No shell execution.
 * - Strict linear-time O(n) delimiter/string scanning (no quadratic backtracking).
 * - Strict decompression byte caps (zip-bomb protection) via zlib maxOutputLength
 *   and bounded ASCIIHexDecode / ASCII85Decode decoders.
 * - Fail-closed detection for encrypted PDFs (/Encrypt), corrupt PDF structure,
 *   and unsupported/undecoded non-image stream filters.
 * - Fixed linear-time string matching for user tokens (zero ReDoS surface).
 */

import { inflateSync, inflateRawSync } from 'node:zlib';

export const SENSITIVE_INFO_KEYS = [
  'Author',
  'Creator',
  'Producer',
  'Title',
  'Subject',
  'Keywords',
];

export const MAX_SINGLE_STREAM_BYTES = 8 * 1024 * 1024; // 8 MiB per stream
export const MAX_TOTAL_INFLATED_BYTES = 32 * 1024 * 1024; // 32 MiB total
export const MAX_CONTENT_STREAM_SCAN_BYTES = 8 * 1024 * 1024; // 8 MiB per content stream scan
export const MAX_DICTIONARY_VALUE_SCAN_CHARS = 65_536;

const FILTER_ALIASES = {
  Fl: 'FlateDecode',
  FlateDecode: 'FlateDecode',
  AHx: 'ASCIIHexDecode',
  ASCIIHexDecode: 'ASCIIHexDecode',
  A85: 'ASCII85Decode',
  ASCII85Decode: 'ASCII85Decode',
  LZW: 'LZWDecode',
  LZWDecode: 'LZWDecode',
  RL: 'RunLengthDecode',
  RunLengthDecode: 'RunLengthDecode',
  DCT: 'DCTDecode',
  DCTDecode: 'DCTDecode',
  CCF: 'CCITTFaxDecode',
  CCITTFaxDecode: 'CCITTFaxDecode',
  JPXDecode: 'JPXDecode',
  JBIG2Decode: 'JBIG2Decode',
  Crypt: 'Crypt',
};

const SUPPORTED_STREAM_FILTERS = new Set([
  'FlateDecode',
  'ASCIIHexDecode',
  'ASCII85Decode',
]);

/**
 * Built-in linear-time patterns for optional `--builtin-patterns` scans.
 * Kept intentionally simple with bounded quantifiers to prevent ReDoS.
 */
export const BUILTIN_PATTERNS = [
  {
    id: 'us_ssn',
    label: 'US SSN (XXX-XX-XXXX)',
    regex: /\b\d{3}-\d{2}-\d{4}\b/g,
  },
  {
    id: 'email',
    label: 'Email address',
    regex: /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,128}\.[A-Za-z]{2,16}\b/g,
  },
  {
    id: 'us_phone',
    label: 'US phone number',
    regex: /(?<!\d)(?:\(\d{3}\)\s?|\d{3}[-.])\d{3}[-.]\d{4}(?!\d)/g,
  },
];

/**
 * Normalize whitespace for resilient literal token matching across line wraps.
 */
export function normalizeWhitespace(text) {
  return String(text || '').replace(/\s+/g, ' ').trim();
}

/**
 * Decode a PDF literal string body (contents between outer '(' and ')').
 */
export function decodePdfLiteralString(raw) {
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch !== '\\') {
      out += ch;
      continue;
    }
    i++;
    if (i >= raw.length) break;
    const next = raw[i];
    switch (next) {
      case 'n':
        out += '\n';
        break;
      case 'r':
        out += '\r';
        break;
      case 't':
        out += '\t';
        break;
      case 'b':
        out += '\b';
        break;
      case 'f':
        out += '\f';
        break;
      case '(':
      case ')':
      case '\\':
        out += next;
        break;
      case '\r':
        if (raw[i + 1] === '\n') i++;
        break;
      case '\n':
        break;
      default:
        if (next >= '0' && next <= '7') {
          let oct = next;
          if (raw[i + 1] >= '0' && raw[i + 1] <= '7') {
            oct += raw[++i];
            if (raw[i + 1] >= '0' && raw[i + 1] <= '7') {
              oct += raw[++i];
            }
          }
          out += String.fromCharCode(parseInt(oct, 8) & 0xff);
        } else {
          out += next;
        }
        break;
    }
  }
  return out;
}

/**
 * Decode a PDF hex string body (contents between '<' and '>'), supporting
 * UTF-16BE BOM (FEFF), UTF-16LE BOM (FFFE), and UTF-8 fallback.
 */
export function decodePdfHexString(hexRaw) {
  const cleaned = hexRaw.replace(/\s+/g, '');
  if (!cleaned || !/^[0-9a-fA-F]+$/.test(cleaned)) {
    return '';
  }
  const padded = cleaned.length % 2 === 1 ? `${cleaned}0` : cleaned;
  const buf = Buffer.from(padded, 'hex');
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    let out = '';
    for (let i = 2; i + 1 < buf.length; i += 2) {
      out += String.fromCharCode((buf[i] << 8) | buf[i + 1]);
    }
    return out;
  }
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    return buf.subarray(2).toString('utf16le');
  }
  return buf.toString('utf8');
}

/**
 * Decode a PDF `/ASCIIHexDecode` stream with output byte cap.
 */
export function decodeAsciiHexStream(buf, maxBytes) {
  const out = [];
  let highNibble = -1;

  for (let i = 0; i < buf.length; i++) {
    const b = buf[i];
    // PDF whitespace: NUL, HT, LF, FF, CR, SP
    if (b === 0x00 || b === 0x09 || b === 0x0a || b === 0x0c || b === 0x0d || b === 0x20) {
      continue;
    }
    // '>' marks End-of-Data
    if (b === 0x3e) {
      break;
    }

    let nibble = -1;
    if (b >= 0x30 && b <= 0x39) nibble = b - 0x30;
    else if (b >= 0x41 && b <= 0x46) nibble = b - 0x41 + 10;
    else if (b >= 0x61 && b <= 0x66) nibble = b - 0x61 + 10;
    else {
      return { ok: false, capped: false, buffer: null };
    }

    if (highNibble === -1) {
      highNibble = nibble;
    } else {
      if (out.length >= maxBytes) {
        return { ok: false, capped: true, buffer: null };
      }
      out.push((highNibble << 4) | nibble);
      highNibble = -1;
    }
  }

  // ISO 32000-1 §7.4.2: odd final hex digit is padded with trailing 0
  if (highNibble !== -1) {
    if (out.length >= maxBytes) {
      return { ok: false, capped: true, buffer: null };
    }
    out.push(highNibble << 4);
  }

  return { ok: true, capped: false, buffer: Buffer.from(out) };
}

/**
 * Decode a PDF `/ASCII85Decode` stream with output byte cap.
 */
export function decodeAscii85Stream(buf, maxBytes) {
  const out = [];
  const tuple = [];
  let foundEod = false;

  for (let i = 0; i < buf.length; i++) {
    const b = buf[i];
    if (b === 0x00 || b === 0x09 || b === 0x0a || b === 0x0c || b === 0x0d || b === 0x20) {
      continue;
    }
    // '~>' marks End-of-Data
    if (b === 0x7e) {
      let j = i + 1;
      while (
        j < buf.length &&
        (buf[j] === 0x00 ||
          buf[j] === 0x09 ||
          buf[j] === 0x0a ||
          buf[j] === 0x0c ||
          buf[j] === 0x0d ||
          buf[j] === 0x20)
      ) {
        j++;
      }
      if (j < buf.length && buf[j] === 0x3e) {
        foundEod = true;
        break;
      }
      return { ok: false, capped: false, buffer: null };
    }
    // 'z' shorthand for four zero bytes (only valid at tuple boundary)
    if (b === 0x7a) {
      if (tuple.length !== 0) {
        return { ok: false, capped: false, buffer: null };
      }
      if (out.length + 4 > maxBytes) {
        return { ok: false, capped: true, buffer: null };
      }
      out.push(0, 0, 0, 0);
      continue;
    }
    // Valid base-85 digits: '!' (33) .. 'u' (117)
    if (b < 0x21 || b > 0x75) {
      return { ok: false, capped: false, buffer: null };
    }

    tuple.push(b - 0x21);
    if (tuple.length === 5) {
      const value =
        tuple[0] * 52200625 +
        tuple[1] * 614125 +
        tuple[2] * 7225 +
        tuple[3] * 85 +
        tuple[4];
      if (value > 0xffffffff) {
        return { ok: false, capped: false, buffer: null };
      }
      if (out.length + 4 > maxBytes) {
        return { ok: false, capped: true, buffer: null };
      }
      out.push((value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff);
      tuple.length = 0;
    }
  }

  // Handle partial trailing tuple (2..4 digits -> 1..3 bytes)
  if (tuple.length === 1) {
    return { ok: false, capped: false, buffer: null };
  }
  if (tuple.length > 1) {
    const count = tuple.length;
    while (tuple.length < 5) tuple.push(84); // pad with 'u' (84)
    const value =
      tuple[0] * 52200625 +
      tuple[1] * 614125 +
      tuple[2] * 7225 +
      tuple[3] * 85 +
      tuple[4];
    if (value > 0xffffffff) {
      return { ok: false, capped: false, buffer: null };
    }
    const emit = count - 1;
    if (out.length + emit > maxBytes) {
      return { ok: false, capped: true, buffer: null };
    }
    if (emit >= 1) out.push((value >>> 24) & 0xff);
    if (emit >= 2) out.push((value >>> 16) & 0xff);
    if (emit >= 3) out.push((value >>> 8) & 0xff);
  }

  void foundEod;
  return { ok: true, capped: false, buffer: Buffer.from(out) };
}

/**
 * Single-pass balanced PDF literal string reader starting at index `start` ('(').
 *
 * Always advances monotonically: if the closing ')' is never found before `endLimit`,
 * returns `{ value, endIndex: endLimit, unterminated: true }` so callers NEVER rescan
 * already-visited characters (strictly O(n)).
 */
function readLiteralStringLinear(str, start, endLimit = str.length) {
  if (str[start] !== '(') return null;
  const limit = Math.min(endLimit, str.length);
  let depth = 0;
  let raw = '';
  for (let i = start; i < limit; i++) {
    const ch = str[i];
    if (ch === '\\' && i + 1 < limit) {
      if (depth > 0) raw += ch + str[i + 1];
      i++;
      continue;
    }
    if (ch === '(') {
      if (depth > 0) raw += ch;
      depth++;
    } else if (ch === ')') {
      depth--;
      if (depth === 0) {
        return { value: decodePdfLiteralString(raw), endIndex: i + 1, unterminated: false };
      }
      raw += ch;
    } else if (depth > 0) {
      raw += ch;
    }
  }
  // Unterminated literal string: return decoded tail and jump cursor to limit (O(n))
  return { value: decodePdfLiteralString(raw), endIndex: limit, unterminated: true };
}

/**
 * Linear-time PDF hex string reader starting at `start` (single '<', not '<<').
 * Uses an explicit scan state object so missing '>' never triggers repeated O(n) indexOf calls.
 */
function readHexStringLinear(str, start, scanState) {
  if (str[start] !== '<' || str[start + 1] === '<') return null;
  if (scanState.noMoreCloseAngle) return null;

  const close = str.indexOf('>', start + 1);
  if (close === -1) {
    scanState.noMoreCloseAngle = true;
    return null;
  }
  const body = str.slice(start + 1, close);
  if (!/^[0-9a-fA-F\s]+$/.test(body)) {
    return null;
  }
  return { value: decodePdfHexString(body), endIndex: close + 1 };
}

/**
 * Single-pass O(n) extractor for readable text strings in a PDF content stream
 * (handling Tj, TJ, ', " and kerning-split `[...] TJ` arrays).
 *
 * Guarantees every character is visited at most once — immune to quadratic DoS
 * from repeated unmatched `(`, `[`, or `<` delimiters.
 */
export function extractTextFromContentStream(streamText, options = {}) {
  const maxScanBytes = options.maxScanBytes ?? MAX_CONTENT_STREAM_SCAN_BYTES;
  let scanCapped = false;
  let textToScan = streamText;
  if (textToScan.length > maxScanBytes) {
    textToScan = textToScan.slice(0, maxScanBytes);
    scanCapped = true;
  }

  const extractBlockLinear = (block) => {
    const pieces = [];
    const scanState = { noMoreCloseAngle: false };
    let arrayDepth = 0;
    let arrayPieces = [];
    let i = 0;

    while (i < block.length) {
      const ch = block[i];
      if (ch === '(') {
        const lit = readLiteralStringLinear(block, i, block.length);
        if (lit) {
          if (lit.value) {
            if (arrayDepth > 0) arrayPieces.push(lit.value);
            else pieces.push(lit.value);
          }
          i = lit.endIndex;
          continue;
        }
      } else if (ch === '<' && block[i + 1] !== '<') {
        const hex = readHexStringLinear(block, i, scanState);
        if (hex) {
          if (hex.value) {
            if (arrayDepth > 0) arrayPieces.push(hex.value);
            else pieces.push(hex.value);
          }
          i = hex.endIndex;
          continue;
        }
      } else if (ch === '[') {
        if (arrayDepth === 0) arrayPieces = [];
        arrayDepth++;
      } else if (ch === ']') {
        if (arrayDepth > 0) {
          arrayDepth--;
          if (arrayDepth === 0 && arrayPieces.length > 0) {
            pieces.push(arrayPieces.join(''));
            arrayPieces = [];
          }
        }
      }
      i++;
    }

    if (arrayDepth > 0 && arrayPieces.length > 0) {
      pieces.push(arrayPieces.join(''));
    }

    return pieces.join('\n');
  };

  const chunks = [];
  const btRegex = /\bBT\b/g;
  let foundBt = false;
  let searchPos = 0;

  while (searchPos < textToScan.length) {
    btRegex.lastIndex = searchPos;
    const btMatch = btRegex.exec(textToScan);
    if (!btMatch) break;

    foundBt = true;
    const blockStart = btMatch.index + btMatch[0].length;
    const etRegex = /\bET\b/g;
    etRegex.lastIndex = blockStart;
    const etMatch = etRegex.exec(textToScan);
    const blockEnd = etMatch ? etMatch.index : textToScan.length;

    const extracted = extractBlockLinear(textToScan.slice(blockStart, blockEnd));
    if (extracted) chunks.push(extracted);

    searchPos = etMatch ? etMatch.index + etMatch[0].length : textToScan.length;
  }

  // Fallback for streams that use text operators without matching BT/ET wrapper
  if (!foundBt && /\b(Tj|TJ)\b/.test(textToScan)) {
    const extracted = extractBlockLinear(textToScan);
    if (extracted) chunks.push(extracted);
  }

  return {
    text: chunks.join('\n'),
    scanCapped,
  };
}

/**
 * Extract all decoded PDF literal/hex values for a given dictionary key (e.g., `/Author`, `/Contents`).
 * Uses bounded linear scanning so malformed/unterminated values cannot cause O(n^2) behavior.
 */
export function extractDictionaryValues(text, keyName) {
  const results = [];
  const pattern = new RegExp(`/${keyName}(?=[\\s(<\\[])\\s*`, 'g');
  const scanState = { noMoreCloseAngle: false };
  let m;
  while ((m = pattern.exec(text)) !== null) {
    const pos = m.index + m[0].length;
    if (text[pos] === '(') {
      const lit = readLiteralStringLinear(
        text,
        pos,
        Math.min(text.length, pos + MAX_DICTIONARY_VALUE_SCAN_CHARS)
      );
      if (lit && !lit.unterminated) {
        results.push(lit.value);
        pattern.lastIndex = Math.max(pattern.lastIndex, lit.endIndex);
      } else if (lit && lit.unterminated && lit.value) {
        results.push(lit.value);
        pattern.lastIndex = Math.max(pattern.lastIndex, lit.endIndex);
      }
    } else if (text[pos] === '<' && text[pos + 1] !== '<') {
      const hex = readHexStringLinear(text, pos, scanState);
      if (hex) {
        results.push(hex.value);
        pattern.lastIndex = Math.max(pattern.lastIndex, hex.endIndex);
      }
    }
  }
  return results;
}

/**
 * Extract XMP XML packets from text.
 */
export function extractXmpBlocks(text) {
  const blocks = [];
  const xmpRegex = /<x:xmpmeta\b[\s\S]*?<\/x:xmpmeta>/gi;
  let m;
  while ((m = xmpRegex.exec(text)) !== null) {
    blocks.push(m[0]);
  }
  if (blocks.length === 0) {
    const rdfRegex = /<rdf:RDF\b[\s\S]*?<\/rdf:RDF>/gi;
    while ((m = rdfRegex.exec(text)) !== null) {
      if (/(?:xmp:|dc:|pdf:|adobe:ns:meta)/i.test(m[0])) {
        blocks.push(m[0]);
      }
    }
  }
  return blocks;
}

function stripXmlTags(xml) {
  return xml
    .replace(/<[^>]+>/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'");
}

/**
 * Check which literal tokens match a candidate text (case-insensitive, raw + whitespace-normalized).
 */
export function findTokenMatches(text, tokens) {
  if (!text || tokens.length === 0) return [];
  const lowerRaw = text.toLowerCase();
  const lowerNorm = normalizeWhitespace(lowerRaw);
  const matched = [];
  for (const token of tokens) {
    const needleRaw = token.toLowerCase();
    const needleNorm = normalizeWhitespace(needleRaw);
    if (!needleRaw) continue;
    if (lowerRaw.includes(needleRaw) || (needleNorm && lowerNorm.includes(needleNorm))) {
      matched.push(token);
    }
  }
  return matched;
}

/**
 * Check built-in safe PII patterns against a candidate text.
 */
export function findBuiltinPatternMatches(text) {
  if (!text) return [];
  const matches = [];
  for (const pat of BUILTIN_PATTERNS) {
    pat.regex.lastIndex = 0;
    const found = text.match(pat.regex);
    if (found && found.length > 0) {
      matches.push({
        id: pat.id,
        label: pat.label,
        count: found.length,
      });
    }
  }
  return matches;
}

/**
 * Extract ordered filter names from a PDF stream dictionary snippet.
 */
export function extractStreamFilters(dictText) {
  const arrayMatch = dictText.match(/\/Filter\s*\[([^\]]*)\]/);
  if (arrayMatch) {
    const names = [];
    const nameRegex = /\/([A-Za-z0-9]+)/g;
    let nm;
    while ((nm = nameRegex.exec(arrayMatch[1])) !== null) {
      names.push(FILTER_ALIASES[nm[1]] || nm[1]);
    }
    return names;
  }

  const singleMatch = dictText.match(/\/Filter\s*\/([A-Za-z0-9]+)/);
  if (singleMatch) {
    const raw = singleMatch[1];
    return [FILTER_ALIASES[raw] || raw];
  }

  return [];
}

/**
 * Safely inflate a FlateDecode buffer with zip-bomb byte caps.
 */
function safeInflate(streamBuf, maxBytes) {
  try {
    return {
      ok: true,
      capped: false,
      buffer: inflateSync(streamBuf, { maxOutputLength: maxBytes }),
    };
  } catch (err) {
    if (err && err.code === 'ERR_BUFFER_TOO_LARGE') {
      return { ok: false, capped: true, buffer: null };
    }
    try {
      return {
        ok: true,
        capped: false,
        buffer: inflateRawSync(streamBuf, { maxOutputLength: maxBytes }),
      };
    } catch (err2) {
      if (err2 && err2.code === 'ERR_BUFFER_TOO_LARGE') {
        return { ok: false, capped: true, buffer: null };
      }
      return { ok: false, capped: false, buffer: null };
    }
  }
}

/**
 * Decode a stream through an ordered PDF filter pipeline (FlateDecode, ASCIIHexDecode, ASCII85Decode).
 */
function decodeStreamPipeline(rawSlice, filters, maxBytes) {
  let current = rawSlice;
  for (const filter of filters) {
    if (!SUPPORTED_STREAM_FILTERS.has(filter)) {
      return { ok: false, capped: false, unsupportedFilter: filter, buffer: null };
    }
    let step;
    if (filter === 'FlateDecode') {
      step = safeInflate(current, maxBytes);
    } else if (filter === 'ASCIIHexDecode') {
      step = decodeAsciiHexStream(current, maxBytes);
    } else if (filter === 'ASCII85Decode') {
      step = decodeAscii85Stream(current, maxBytes);
    }
    if (!step.ok) {
      return {
        ok: false,
        capped: Boolean(step.capped),
        unsupportedFilter: null,
        failedFilter: filter,
        buffer: null,
      };
    }
    current = step.buffer;
  }
  return { ok: true, capped: false, unsupportedFilter: null, failedFilter: null, buffer: current };
}

/**
 * Validate core PDF structural integrity so corrupt/truncated `%PDF-` files fail closed.
 */
function validatePdfStructure(pdfBuffer, latin1, options = {}) {
  const reasons = [];
  const head = latin1.slice(0, 1024);
  if (!/%PDF-\d+\.\d+/.test(head)) {
    reasons.push('Missing valid %PDF-x.y header');
  }

  const hasIndirectObj = /\b\d+\s+\d+\s+obj\b[\s\S]*?\bendobj\b/.test(latin1);
  if (!hasIndirectObj) {
    reasons.push('No parseable PDF indirect objects (obj..endobj) found');
  }

  const tail = latin1.slice(Math.max(0, latin1.length - 2048));
  if (!tail.includes('%%EOF')) {
    reasons.push('Missing %%EOF trailer marker');
  }

  if (options.requireXrefOrTrailer !== false) {
    const hasXrefOrTrailer =
      /\b(?:xref|startxref|trailer)\b/.test(latin1) || /\/Type\s*\/XRef\b/.test(latin1);
    if (!hasXrefOrTrailer) {
      reasons.push('Missing PDF cross-reference table/stream or trailer (xref/startxref/trailer)');
    }
  }

  if (pdfBuffer.length < 32) {
    reasons.push('File too small to be a valid PDF');
  }

  return reasons;
}

/**
 * Inspect a PDF buffer (or a QDF text buffer produced by qpdf).
 *
 * @param {Buffer} pdfBuffer
 * @param {object} options
 * @param {string[]} options.tokens
 * @param {boolean} [options.builtinPatterns]
 * @param {number} [options.maxSingleStreamBytes]
 * @param {number} [options.maxTotalInflatedBytes]
 * @param {number} [options.maxContentStreamScanBytes]
 * @param {boolean} [options.requireXrefOrTrailer]
 */
export function inspectPdfBuffer(pdfBuffer, options = {}) {
  const tokens = options.tokens || [];
  const checkBuiltinPatterns = Boolean(options.builtinPatterns);
  const maxSingle = options.maxSingleStreamBytes ?? MAX_SINGLE_STREAM_BYTES;
  const maxTotal = options.maxTotalInflatedBytes ?? MAX_TOTAL_INFLATED_BYTES;
  const maxScan = options.maxContentStreamScanBytes ?? MAX_CONTENT_STREAM_SCAN_BYTES;

  const latin1 = pdfBuffer.toString('latin1');
  const corruptReasons = validatePdfStructure(pdfBuffer, latin1, options);

  let streamsInspected = 0;
  let flateStreamsInflated = 0;
  let decodedFilterStreams = 0;
  let imageStreamsSkipped = 0;
  let decompressionCapped = false;
  let scanCapped = false;
  let failedDecodeStreams = 0;
  let totalInflatedBytes = 0;
  let cryptFilterSeen = false;

  const unsupportedFiltersSet = new Set();
  const failedFiltersSet = new Set();
  const nonImageStreamTexts = [];
  const extractedContentTexts = [];
  const objectStreamTexts = [];

  // Locate `stream` ... `endstream` blocks using exact buffer slices
  const streamToken = /\bstream(?:\r\n|\n|\r)/g;
  let m;
  while ((m = streamToken.exec(latin1)) !== null) {
    const dataStart = m.index + m[0].length;
    const endIdx = latin1.indexOf('endstream', dataStart);
    if (endIdx === -1) {
      corruptReasons.push('Unterminated PDF stream (missing endstream)');
      break;
    }

    streamsInspected++;
    const dictWindowStart = Math.max(0, m.index - 1024);
    const dictSlice = latin1.slice(dictWindowStart, m.index);
    const lastDictStart = dictSlice.lastIndexOf('<<');
    const dictText = lastDictStart !== -1 ? dictSlice.slice(lastDictStart) : dictSlice;

    const isImage = /\/Subtype\s*\/Image\b/.test(dictText);
    const isObjStm = /\/Type\s*\/ObjStm\b/.test(dictText);
    const filters = extractStreamFilters(dictText);

    if (filters.includes('Crypt')) {
      cryptFilterSeen = true;
    }

    if (isImage) {
      if (filters.includes('Crypt')) {
        unsupportedFiltersSet.add('Crypt');
      } else {
        imageStreamsSkipped++;
      }
      streamToken.lastIndex = endIdx + 'endstream'.length;
      continue;
    }

    // Trim trailing EOL right before `endstream`
    let dataEnd = endIdx;
    if (dataEnd > dataStart && pdfBuffer[dataEnd - 1] === 0x0a) dataEnd--;
    if (dataEnd > dataStart && pdfBuffer[dataEnd - 1] === 0x0d) dataEnd--;

    const rawSlice = pdfBuffer.subarray(dataStart, dataEnd);
    let streamText = '';

    if (filters.length > 0) {
      const unsupportedInChain = filters.filter((f) => !SUPPORTED_STREAM_FILTERS.has(f));
      if (unsupportedInChain.length > 0) {
        for (const f of unsupportedInChain) unsupportedFiltersSet.add(f);
      } else {
        const remainingBudget = maxTotal - totalInflatedBytes;
        if (remainingBudget <= 0) {
          decompressionCapped = true;
        } else {
          const cap = Math.min(maxSingle, remainingBudget);
          const decoded = decodeStreamPipeline(rawSlice, filters, cap);
          if (decoded.capped) {
            decompressionCapped = true;
          } else if (decoded.unsupportedFilter) {
            unsupportedFiltersSet.add(decoded.unsupportedFilter);
          } else if (!decoded.ok || !decoded.buffer) {
            failedDecodeStreams++;
            if (decoded.failedFilter) failedFiltersSet.add(decoded.failedFilter);
          } else {
            decodedFilterStreams++;
            if (filters.includes('FlateDecode')) flateStreamsInflated++;
            totalInflatedBytes += decoded.buffer.length;
            streamText = decoded.buffer.toString('latin1');
          }
        }
      }
    } else {
      streamText = rawSlice.toString('latin1');
    }

    if (streamText) {
      nonImageStreamTexts.push(streamText);
      if (isObjStm) {
        objectStreamTexts.push(streamText);
      } else {
        const extracted = extractTextFromContentStream(streamText, { maxScanBytes: maxScan });
        if (extracted.scanCapped) scanCapped = true;
        if (extracted.text) extractedContentTexts.push(extracted.text);
      }
    }

    streamToken.lastIndex = endIdx + 'endstream'.length;
  }

  // Combine raw PDF structure + decompressed object streams for metadata/annotation inspection
  const structuralCorpus = [latin1, ...objectStreamTexts].join('\n');
  const fullStreamCorpus = nonImageStreamTexts.join('\n');
  const extractedText = extractedContentTexts.join('\n').trim();

  // Encryption detection: /Encrypt dictionary or indirect reference, or /Crypt stream filter
  const encrypted =
    cryptFilterSeen ||
    /\/Encrypt(?:\s+\d+\s+\d+\s+R|\s*<<)/.test(structuralCorpus) ||
    (/\/Filter\s*\/Standard\b/.test(structuralCorpus) && /\/[OU]\s*(?:\(|<)/.test(structuralCorpus));

  const corrupt = corruptReasons.length > 0;
  const unsupportedFilters = [...unsupportedFiltersSet];
  const failedFilters = [...failedFiltersSet];

  // 1. /Info sensitive metadata keys
  const sensitiveInfoKeys = {};
  const sensitiveInfoKeyNames = [];
  const infoTokenLeaksSet = new Set();

  for (const key of SENSITIVE_INFO_KEYS) {
    const values = extractDictionaryValues(structuralCorpus, key).filter((v) => v.trim().length > 0);
    if (values.length > 0) {
      sensitiveInfoKeyNames.push(key);
      const joined = values.join(' ');
      const leaked = findTokenMatches(joined, tokens);
      for (const t of leaked) infoTokenLeaksSet.add(t);
      sensitiveInfoKeys[key] = {
        present: true,
        count: values.length,
        maxLength: Math.max(...values.map((v) => v.length)),
        tokenLeak: leaked.length > 0,
        matchedTokens: leaked,
      };
    }
  }

  // 2. XMP metadata packets
  const xmpBlocks = extractXmpBlocks([latin1, fullStreamCorpus].join('\n'));
  const xmpPresent =
    xmpBlocks.length > 0 ||
    /\/Subtype\s*\/XML\b/.test(structuralCorpus) ||
    /\/Type\s*\/Metadata\b/.test(structuralCorpus);
  const xmpPlainText = xmpBlocks.map(stripXmlTags).join('\n');
  const xmpTokenLeaks = findTokenMatches(xmpPlainText, tokens);

  // 3. Annotations (/Annots, /Type /Annot, /Contents, /T, /Subj, /RC)
  const annotTypeMatches = structuralCorpus.match(/\/Type\s*\/Annot\b/g) || [];
  const annotSubtypes =
    structuralCorpus.match(
      /\/Subtype\s*\/(?:Text|FreeText|Highlight|Underline|Squiggly|StrikeOut|Stamp|Caret|Ink|Popup|Redact|Link|Widget)\b/g
    ) || [];
  const hasAnnotsArray = /\/Annots\s*(?:\[|\d+\s+\d+\s+R)/.test(structuralCorpus);
  const annotationCount = Math.max(
    annotTypeMatches.length,
    annotSubtypes.length,
    hasAnnotsArray ? 1 : 0
  );

  const annotFields = [
    ...extractDictionaryValues(structuralCorpus, 'Contents'),
    ...extractDictionaryValues(structuralCorpus, 'T'),
    ...extractDictionaryValues(structuralCorpus, 'Subj'),
    ...extractDictionaryValues(structuralCorpus, 'RC'),
  ];
  const annotText = annotFields.join('\n');
  const annotationTokenLeaks = findTokenMatches(annotText, tokens);

  // 4. Token matching across decoded text streams, raw decompressed streams, and raw PDF objects
  const contentStreamTokenLeaks = findTokenMatches(extractedText, tokens);
  const decompressedStreamTokenLeaks = findTokenMatches(fullStreamCorpus, tokens);

  // Decode standalone hex strings in structural corpus (excluding image binary streams)
  const decodedHexStrings = [];
  const hexScan = /(?<!<)<([0-9a-fA-F\s]{6,})>(?!>)/g;
  let hm;
  while ((hm = hexScan.exec(structuralCorpus)) !== null) {
    const decoded = decodePdfHexString(hm[1]);
    if (decoded) decodedHexStrings.push(decoded);
  }
  const rawObjectCorpus =
    decodedHexStrings.length > 0
      ? `${structuralCorpus}\n${decodedHexStrings.join('\n')}`
      : structuralCorpus;
  const rawObjectTokenLeaks = findTokenMatches(rawObjectCorpus, tokens);

  const tokenLocations = new Map();
  const addLocations = (matchedList, locationLabel) => {
    for (const t of matchedList) {
      if (!tokenLocations.has(t)) tokenLocations.set(t, new Set());
      tokenLocations.get(t).add(locationLabel);
    }
  };

  addLocations(contentStreamTokenLeaks, 'content_stream');
  addLocations(decompressedStreamTokenLeaks, 'decompressed_stream');
  addLocations([...infoTokenLeaksSet], 'metadata_info');
  addLocations(xmpTokenLeaks, 'metadata_xmp');
  addLocations(annotationTokenLeaks, 'annotations');
  addLocations(rawObjectTokenLeaks, 'raw_pdf_object');

  const allMatchedTokens = [...tokenLocations.keys()];

  const patternCorpus = [
    extractedText,
    xmpPlainText,
    annotText,
    ...SENSITIVE_INFO_KEYS.flatMap((k) => extractDictionaryValues(structuralCorpus, k)),
  ].join('\n');
  const patternMatches = checkBuiltinPatterns ? findBuiltinPatternMatches(patternCorpus) : [];

  const incomplete =
    encrypted ||
    corrupt ||
    unsupportedFilters.length > 0 ||
    failedDecodeStreams > 0 ||
    decompressionCapped ||
    scanCapped;

  return {
    encrypted,
    corrupt,
    corruptReasons,
    incomplete,
    streamsInspected,
    flateStreamsInflated,
    decodedFilterStreams,
    imageStreamsSkipped,
    unsupportedFilters,
    failedFilters,
    failedDecodeStreams,
    decompressionCapped,
    scanCapped,
    extractableTextBytes: Buffer.byteLength(extractedText, 'utf8'),
    extractableTextChars: extractedText.length,
    matchedTokens: allMatchedTokens,
    tokenLocations: Object.fromEntries(
      [...tokenLocations.entries()].map(([k, set]) => [k, [...set]])
    ),
    patternMatches,
    metadata: {
      sensitiveInfoKeys,
      sensitiveInfoKeyNames,
      xmpPresent,
      xmpTokenLeaks,
      annotationCount,
      annotationTokenLeaks,
    },
  };
}
