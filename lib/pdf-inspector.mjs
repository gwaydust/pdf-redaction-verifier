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

export const BIDI_AND_ZERO_WIDTH_REGEX =
  /[\u00AD\u034F\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/g;

export const STRIPPED_CODE_POINTS = [
  'U+00AD',
  'U+034F',
  'U+061C',
  'U+180E',
  'U+200B-U+200F',
  'U+202A-U+202E',
  'U+2060-U+2069',
  'U+FEFF',
];

/**
 * Conservative single-code-point Cyrillic/Greek -> Latin homoglyph fold.
 * Applied only as an additional matching view for tokens >= MIN_HOMOGLYPH_TOKEN_LENGTH
 * and only when an actual homoglyph is present, so benign Cyrillic/Greek text
 * cannot produce false positives on short Latin words.
 */
export const MIN_HOMOGLYPH_TOKEN_LENGTH = 6;

export const CONFUSABLE_HOMOGLYPHS = Object.freeze({
  // Cyrillic
  а: 'a',
  в: 'b',
  с: 'c',
  е: 'e',
  ѕ: 's',
  і: 'i',
  ј: 'j',
  к: 'k',
  м: 'm',
  н: 'h',
  о: 'o',
  р: 'p',
  т: 't',
  у: 'y',
  х: 'x',
  // Greek
  α: 'a',
  β: 'b',
  ε: 'e',
  ζ: 'z',
  η: 'h',
  ι: 'i',
  κ: 'k',
  μ: 'm',
  ν: 'v',
  ο: 'o',
  ρ: 'p',
  τ: 't',
  υ: 'u',
  χ: 'x',
  γ: 'y',
  // Dash/minus lookalikes
  '\u2010': '-',
  '\u2011': '-',
  '\u2012': '-',
  '\u2013': '-',
  '\u2014': '-',
  '\u2015': '-',
  '\u2212': '-',
});

/** Length-preserving O(n) homoglyph fold on already-lowercased text. */
export function foldConfusableHomoglyphs(text) {
  let out = '';
  for (const ch of String(text || '')) {
    out += CONFUSABLE_HOMOGLYPHS[ch] || ch;
  }
  return out;
}

export function hasConfusableHomoglyph(text) {
  for (const ch of String(text || '')) {
    if (CONFUSABLE_HOMOGLYPHS[ch]) return true;
  }
  return false;
}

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
 * Apply Unicode NFKC normalization and strip invisible BiDi / zero-width control
 * characters so Arabic presentation forms (U+FE70-U+FEFF), compatibility glyphs,
 * and BiDi-wrapped strings cannot evade token leak detection.
 */
export function normalizeForMatching(text) {
  return String(text || '')
    .replace(BIDI_AND_ZERO_WIDTH_REGEX, '')
    .normalize('NFKC')
    .replace(BIDI_AND_ZERO_WIDTH_REGEX, '');
}

/**
 * WinAnsiEncoding (Windows-1252) mapping for bytes 0x80..0x9F.
 * Bytes 0xA0..0xFF already match Unicode U+00A0..U+00FF.
 */
const WINANSI_80_9F = Object.freeze({
  0x80: '\u20AC',
  0x82: '\u201A',
  0x83: '\u0192',
  0x84: '\u201E',
  0x85: '\u2026',
  0x86: '\u2020',
  0x87: '\u2021',
  0x88: '\u02C6',
  0x89: '\u2030',
  0x8A: '\u0160',
  0x8B: '\u2039',
  0x8C: '\u0152',
  0x8E: '\u017D',
  0x91: '\u2018',
  0x92: '\u2019',
  0x93: '\u201C',
  0x94: '\u201D',
  0x95: '\u2022',
  0x96: '\u2013',
  0x97: '\u2014',
  0x98: '\u02DC',
  0x99: '\u2122',
  0x9A: '\u0161',
  0x9B: '\u203A',
  0x9C: '\u0153',
  0x9E: '\u017E',
  0x9F: '\u0178',
});

function decodeWinAnsiBytes(str) {
  let out = '';
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code >= 0x80 && code <= 0x9f && WINANSI_80_9F[code]) {
      out += WINANSI_80_9F[code];
    } else {
      out += str[i];
    }
  }
  return out;
}

/**
 * Decode raw byte-oriented PDF string bytes carrying a UTF-16 BOM
 * (FEFF = UTF-16BE, FFFE = UTF-16LE). Byte-oriented strings without a BOM
 * map WinAnsi 0x80..0x9F bytes (C1 controls never occur in valid text).
 */
function decodeBomTextString(latin1) {
  if (latin1.length >= 2) {
    const b0 = latin1.charCodeAt(0);
    const b1 = latin1.charCodeAt(1);
    const bigEndian = b0 === 0xfe && b1 === 0xff;
    const littleEndian = b0 === 0xff && b1 === 0xfe;
    if (bigEndian || littleEndian) {
      let out = '';
      for (let i = 2; i + 1 < latin1.length; i += 2) {
        const hi = latin1.charCodeAt(i);
        const lo = latin1.charCodeAt(i + 1);
        out += String.fromCharCode(bigEndian ? (hi << 8) | lo : (lo << 8) | hi);
      }
      return out;
    }
  }
  return decodeWinAnsiBytes(latin1);
}

/** Validate and decode strict UTF-16BE code units (no lone surrogates / C0 controls). */
function decodeStrictUtf16Be(buf, start = 0) {
  let out = '';
  for (let i = start; i + 1 < buf.length; i += 2) {
    const code = (buf[i] << 8) | buf[i + 1];
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 3 >= buf.length) return null;
      const low = (buf[i + 2] << 8) | buf[i + 3];
      if (low < 0xdc00 || low > 0xdfff) return null;
      out += String.fromCharCode(code, low);
      i += 2;
      continue;
    }
    if ((code >= 0xdc00 && code <= 0xdfff) || (code < 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d)) {
      return null;
    }
    out += String.fromCharCode(code);
  }
  return out;
}

/**
 * Decode a PDF literal string body (contents between outer '(' and ')').
 * Transparently decodes UTF-16BE/LE BOM-prefixed literal strings.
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
  return decodeBomTextString(out);
}

/**
 * Decode a PDF hex string body (contents between '<' and '>'), supporting
 * UTF-16BE BOM (FEFF), UTF-16LE BOM (FFFE), BOM-less UTF-16BE (Identity-H /
 * ToUnicode text strings, including 2-byte single glyphs and Cyrillic/Arabic/Greek
 * whose UTF-16BE high byte is 0x01..0x06), and UTF-8 / WinAnsi fallback.
 */
export function decodePdfHexString(hexRaw, options = {}) {
  const cleaned = hexRaw.replace(/\s+/g, '');
  if (!cleaned || !/^[0-9a-fA-F]+$/.test(cleaned)) {
    return '';
  }
  const padded = cleaned.length % 2 === 1 ? `${cleaned}0` : cleaned;
  const buf = Buffer.from(padded, 'hex');
  if (options.cmap) {
    const mapped = decodeBufferWithCMap(buf, options.cmap);
    if (mapped !== null) return mapped;
  }
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    return decodeStrictUtf16Be(buf, 2) ?? decodeBomTextString(buf.toString('latin1'));
  }
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    return buf.subarray(2).toString('utf16le');
  }
  if (buf.length >= 2 && buf.length % 2 === 0) {
    if (options.preferUtf16Be) {
      const utf16 = decodeStrictUtf16Be(buf);
      if (utf16 !== null) return utf16;
    } else {
      // BOM-less UTF-16BE text strings contain NUL / C0 control high bytes
      // (Latin 0x00, Latin-Ext 0x01-0x02, Greek 0x03, Cyrillic 0x04, Hebrew 0x05,
      // Arabic 0x06, Thai 0x0E) or invalid UTF-8 byte sequences (CJK / Hangul).
      const utf8 = buf.toString('utf8');
      if (/[\uFFFD\u0000-\u0008\u000B\u000C\u000E-\u001F]/.test(utf8)) {
        const utf16 = decodeStrictUtf16Be(buf);
        if (utf16 !== null) return utf16;
      }
    }
  }
  return buf.toString('utf8');
}

const MAX_CMAP_BFCHAR_ENTRIES = 65_536;
const MAX_CMAP_BFRANGE_ENTRIES = 4_096;

function decodeCMapUnicodeHex(hex) {
  const cleaned = hex.replace(/\s+/g, '');
  if (!cleaned || cleaned.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(cleaned)) {
    return null;
  }
  const buf = Buffer.from(cleaned, 'hex');
  if (buf.length === 1) {
    return String.fromCharCode(buf[0]);
  }
  if (buf.length % 2 === 0) {
    let out = '';
    for (let i = 0; i + 1 < buf.length; i += 2) {
      out += String.fromCharCode((buf[i] << 8) | buf[i + 1]);
    }
    return out;
  }
  return null;
}

/**
 * Parse a PDF `/ToUnicode` CMap stream (`beginbfchar` / `beginbfrange`) in
 * bounded linear time and O(1) memory per range entry.
 *
 * Returns `{ bfchar1, bfchar2, bfrange1, bfrange2, has1Byte, has2Byte }` or `null`
 * if no valid mappings were found.
 */
export function parseToUnicodeCMap(cmapText) {
  if (!cmapText || !cmapText.includes('begincmap')) return null;

  const bfchar1 = new Map();
  const bfchar2 = new Map();
  const bfrange1 = [];
  const bfrange2 = [];
  let charCount = 0;
  let rangeCount = 0;

  // Parse beginbfchar ... endbfchar sections
  const bfcharSectionRegex = /beginbfchar\b([\s\S]*?)\bendbfchar/g;
  let m;
  while ((m = bfcharSectionRegex.exec(cmapText)) !== null) {
    const pairRegex = /<([0-9a-fA-F\s]+)>\s*<([0-9a-fA-F\s]+)>/g;
    let pm;
    while ((pm = pairRegex.exec(m[1])) !== null && charCount < MAX_CMAP_BFCHAR_ENTRIES) {
      const srcHex = pm[1].replace(/\s+/g, '');
      const dstStr = decodeCMapUnicodeHex(pm[2]);
      if (!dstStr || (srcHex.length !== 2 && srcHex.length !== 4)) continue;
      const code = Number.parseInt(srcHex, 16);
      if (srcHex.length === 2) {
        bfchar1.set(code, dstStr);
      } else {
        bfchar2.set(code, dstStr);
      }
      charCount++;
    }
  }

  // Parse beginbfrange ... endbfrange sections (both scalar and array forms)
  const bfrangeSectionRegex = /beginbfrange\b([\s\S]*?)\bendbfrange/g;
  while ((m = bfrangeSectionRegex.exec(cmapText)) !== null) {
    const entryRegex =
      /<([0-9a-fA-F\s]+)>\s*<([0-9a-fA-F\s]+)>\s*(?:<([0-9a-fA-F\s]+)>|\[([^\]]*)\])/g;
    let rm;
    while ((rm = entryRegex.exec(m[1])) !== null && rangeCount < MAX_CMAP_BFRANGE_ENTRIES) {
      const startHex = rm[1].replace(/\s+/g, '');
      const endHex = rm[2].replace(/\s+/g, '');
      if (startHex.length !== endHex.length || (startHex.length !== 2 && startHex.length !== 4)) {
        continue;
      }
      const start = Number.parseInt(startHex, 16);
      const end = Number.parseInt(endHex, 16);
      if (Number.isNaN(start) || Number.isNaN(end) || end < start) continue;

      const targetList = startHex.length === 2 ? bfrange1 : bfrange2;
      if (rm[3] !== undefined) {
        const dstHex = rm[3].replace(/\s+/g, '');
        if (dstHex.length === 2 || dstHex.length === 4) {
          const dstStart = Number.parseInt(dstHex, 16);
          if (!Number.isNaN(dstStart)) {
            targetList.push({ start, end, dstStart, dstArray: null });
            rangeCount++;
          }
        }
      } else if (rm[4] !== undefined) {
        const arr = [];
        const itemRegex = /<([0-9a-fA-F\s]+)>/g;
        let im;
        while ((im = itemRegex.exec(rm[4])) !== null && arr.length < 1024) {
          const decoded = decodeCMapUnicodeHex(im[1]);
          if (decoded !== null) arr.push(decoded);
        }
        if (arr.length > 0) {
          targetList.push({ start, end, dstStart: null, dstArray: arr });
          rangeCount++;
        }
      }
    }
  }

  const has1Byte = bfchar1.size > 0 || bfrange1.length > 0;
  const has2Byte = bfchar2.size > 0 || bfrange2.length > 0;
  if (!has1Byte && !has2Byte) return null;

  return { bfchar1, bfchar2, bfrange1, bfrange2, has1Byte, has2Byte };
}

function lookupCMapCode(code, bfchar, bfrange) {
  const direct = bfchar.get(code);
  if (direct !== undefined) return direct;
  for (let i = 0; i < bfrange.length; i++) {
    const r = bfrange[i];
    if (code >= r.start && code <= r.end) {
      const offset = code - r.start;
      if (r.dstArray) {
        return offset < r.dstArray.length ? r.dstArray[offset] : null;
      }
      const mapped = r.dstStart + offset;
      if (mapped >= 0 && mapped <= 0xffff) {
        return String.fromCharCode(mapped);
      }
      return null;
    }
  }
  return null;
}

/**
 * Decode a byte buffer using a parsed `/ToUnicode` CMap.
 * Returns decoded Unicode string if at least one code mapped cleanly, otherwise `null`.
 */
export function decodeBufferWithCMap(buf, cmap) {
  if (!buf || buf.length === 0 || !cmap) return null;

  // Prefer 2-byte CID mapping when the CMap defines 2-byte codes and buffer has even length
  if (cmap.has2Byte && buf.length >= 2 && buf.length % 2 === 0) {
    let out = '';
    let mappedCount = 0;
    for (let i = 0; i + 1 < buf.length; i += 2) {
      const code = (buf[i] << 8) | buf[i + 1];
      const ch = lookupCMapCode(code, cmap.bfchar2, cmap.bfrange2);
      if (ch !== null) {
        out += ch;
        mappedCount++;
      } else if (cmap.has1Byte) {
        const c1 = lookupCMapCode(buf[i], cmap.bfchar1, cmap.bfrange1);
        const c2 = lookupCMapCode(buf[i + 1], cmap.bfchar1, cmap.bfrange1);
        if (c1 !== null) {
          out += c1;
          mappedCount++;
        }
        if (c2 !== null) {
          out += c2;
          mappedCount++;
        }
      }
    }
    if (mappedCount > 0) return out;
  }

  if (cmap.has1Byte) {
    let out = '';
    let mappedCount = 0;
    for (let i = 0; i < buf.length; i++) {
      const ch = lookupCMapCode(buf[i], cmap.bfchar1, cmap.bfrange1);
      if (ch !== null) {
        out += ch;
        mappedCount++;
      } else if (buf[i] >= 0x20 && buf[i] <= 0x7e) {
        out += String.fromCharCode(buf[i]);
      }
    }
    if (mappedCount > 0) return out;
  }

  return null;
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
function readHexStringLinear(str, start, scanState, decodeOptions = undefined) {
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
  return { value: decodePdfHexString(body, decodeOptions), endIndex: close + 1 };
}

/**
 * Single-pass O(n) text-operator-aware extractor for PDF content streams.
 *
 * Joins adjacent text-showing operators (`Tj`, `TJ`, `'`, `"`) and tight same-line
 * horizontal positioning (`dx 0 Td` / same-Y `Tm`) so tokens split across multiple
 * runs (including CJK / Arabic / Cyrillic `/ToUnicode` or UTF-16BE hex runs and
 * `TJ` kerning arrays) are reconstructed BEFORE token matching. Large negative `TJ`
 * kerning adjustments (`<= -180`) insert a word space, while distinct vertical lines
 * (`Td`/`TD` with `ty != 0`, `T*`, `'`, `"`, `BT`/`ET`) preserve line breaks so
 * unrelated lines cannot accidentally concatenate into a false positive.
 *
 * Guarantees every character is visited at most once — immune to quadratic DoS
 * from repeated unmatched `(`, `[`, or `<` delimiters.
 */
export function extractTextFromContentStream(streamText, options = {}) {
  const maxScanBytes = options.maxScanBytes ?? MAX_CONTENT_STREAM_SCAN_BYTES;
  const fontCMaps = options.fontCMaps || null;
  let scanCapped = false;
  let textToScan = streamText;
  if (textToScan.length > maxScanBytes) {
    textToScan = textToScan.slice(0, maxScanBytes);
    scanCapped = true;
  }

  const chunks = [];
  const scanState = { noMoreCloseAngle: false };
  let lines = [];
  let inArray = false;
  let arrayPieces = [];
  let pendingArray = null;
  let pendingLiteral = null;
  let lastArrayNumber = 0;
  let lastName = null;
  let activeCMap = null;
  let fontSize = 12;
  let curX = 0;
  let curY = 0;
  let hasPosition = false;
  let lastRunChars = 0;
  const numStack = [];
  const n = textToScan.length;

  const isWhitespace = (ch) =>
    ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '\f' || ch === '\0';
  const isDelimiter = (ch) =>
    ch === '(' || ch === ')' || ch === '<' || ch === '>' || ch === '[' || ch === ']' ||
    ch === '{' || ch === '}' || ch === '/';

  const pushNum = (val) => {
    numStack.push(val);
    if (numStack.length > 8) numStack.shift();
  };

  const flushLine = () => {
    if (lines.length === 0) return;
    const joined = lines.join('');
    if (joined) chunks.push(joined);
    lines = [];
    lastRunChars = 0;
  };

  const flushCurrent = (includeUnconsumed) => {
    if (includeUnconsumed) {
      if (pendingLiteral) lines.push(pendingLiteral);
      if (pendingArray && pendingArray.length > 0) lines.push(pendingArray.join(''));
      else if (inArray && arrayPieces.length > 0) lines.push(arrayPieces.join(''));
    }
    pendingLiteral = null;
    pendingArray = null;
    arrayPieces = [];
    inArray = false;
    lastArrayNumber = 0;
    flushLine();
  };

  const pushArrayString = (val) => {
    if (!val) return;
    if (
      arrayPieces.length > 0 &&
      lastArrayNumber <= -180 &&
      !/\s$/.test(arrayPieces[arrayPieces.length - 1]) &&
      !/^\s/.test(val)
    ) {
      arrayPieces.push(' ');
    }
    arrayPieces.push(val);
    lastArrayNumber = 0;
  };

  const decodeLiteralForActiveFont = (rawValue) => {
    if (!activeCMap || !rawValue) return rawValue;
    const mapped = decodeBufferWithCMap(Buffer.from(rawValue, 'latin1'), activeCMap);
    return mapped ?? rawValue;
  };

  let i = 0;
  while (i < n) {
    const ch = textToScan[i];

    if (ch === '%') {
      while (i < n && textToScan[i] !== '\r' && textToScan[i] !== '\n') i++;
      continue;
    }
    if (ch === '/') {
      i++;
      const nameStart = i;
      while (i < n && !isWhitespace(textToScan[i]) && !isDelimiter(textToScan[i])) i++;
      lastName = textToScan.slice(nameStart, i);
      continue;
    }
    if (ch === '(') {
      const lit = readLiteralStringLinear(textToScan, i, n);
      if (lit) {
        const val = decodeLiteralForActiveFont(lit.value);
        if (val) {
          if (inArray) pushArrayString(val);
          else pendingLiteral = val;
        }
        i = lit.endIndex;
        continue;
      }
      i++;
      continue;
    } else if (ch === '<' && textToScan[i + 1] !== '<') {
      const hex = readHexStringLinear(
        textToScan,
        i,
        scanState,
        activeCMap ? { cmap: activeCMap } : undefined
      );
      if (hex) {
        if (hex.value) {
          if (inArray) pushArrayString(hex.value);
          else pendingLiteral = hex.value;
        }
        i = hex.endIndex;
        continue;
      }
      // Malformed/unterminated hex string: skip the delimiter so the scanner always advances.
      i++;
      continue;
    } else if (ch === '[') {
      inArray = true;
      arrayPieces = [];
      pendingArray = null;
      pendingLiteral = null;
      lastArrayNumber = 0;
      numStack.length = 0;
      i++;
      continue;
    } else if (ch === ']') {
      if (inArray) {
        pendingArray = arrayPieces.length > 0 ? arrayPieces : null;
        arrayPieces = [];
        inArray = false;
        lastArrayNumber = 0;
      }
      numStack.length = 0;
      i++;
      continue;
    } else if (isWhitespace(ch) || isDelimiter(ch)) {
      i++;
      continue;
    }

    const opStart = i;
    while (i < n && !isWhitespace(textToScan[i]) && !isDelimiter(textToScan[i])) i++;
    if (i === opStart) {
      i++;
      continue;
    }
    const op = textToScan.slice(opStart, i);

    // Numeric operand (used for Tf font size, TJ kerning, Td/TD/Tm positioning)
    if (/^[+-]?(?:\d+\.?\d*|\.\d+)$/.test(op)) {
      const num = Number(op);
      if (Number.isFinite(num)) {
        if (inArray) lastArrayNumber = num;
        else pushNum(num);
      }
      continue;
    }

    switch (op) {
      case 'BT':
        flushCurrent(true);
        hasPosition = false;
        curX = 0;
        curY = 0;
        numStack.length = 0;
        break;
      case 'ET':
        flushCurrent(true);
        hasPosition = false;
        numStack.length = 0;
        break;
      case 'Tf':
        if (numStack.length >= 1) {
          const sz = Math.abs(numStack[numStack.length - 1]);
          if (sz > 0 && sz < 1000) fontSize = sz;
        }
        if (fontCMaps && lastName) {
          activeCMap = fontCMaps.get(lastName) || null;
        }
        numStack.length = 0;
        break;
      case 'Tj':
        if (pendingLiteral) {
          lines.push(pendingLiteral);
          lastRunChars = pendingLiteral.length;
        } else if (inArray && arrayPieces.length > 0) {
          // Graceful recovery for malformed streams with unmatched '[' before '(...) Tj'
          const recovered = arrayPieces.join('');
          lines.push(recovered);
          lastRunChars = recovered.length;
          arrayPieces = [];
          inArray = false;
        }
        pendingLiteral = null;
        pendingArray = null;
        numStack.length = 0;
        break;
      case "'":
      case '"':
        flushLine();
        if (pendingLiteral) {
          lines.push(pendingLiteral);
          lastRunChars = pendingLiteral.length;
        } else if (inArray && arrayPieces.length > 0) {
          const recovered = arrayPieces.join('');
          lines.push(recovered);
          lastRunChars = recovered.length;
          arrayPieces = [];
          inArray = false;
        }
        pendingLiteral = null;
        pendingArray = null;
        numStack.length = 0;
        break;
      case 'TJ': {
        const pieces = pendingArray || (inArray ? arrayPieces : null);
        if (pieces && pieces.length > 0) {
          const joined = pieces.join('');
          lines.push(joined);
          lastRunChars = joined.length;
        }
        pendingArray = null;
        arrayPieces = [];
        inArray = false;
        pendingLiteral = null;
        lastArrayNumber = 0;
        numStack.length = 0;
        break;
      }
      case 'Td':
      case 'TD': {
        if (numStack.length >= 2) {
          const tx = numStack[numStack.length - 2];
          const ty = numStack[numStack.length - 1];
          const sameLine = hasPosition && Math.abs(ty) < 0.01 && lines.length > 0;
          if (sameLine) {
            const tightLimit = Math.max(fontSize * 0.9, lastRunChars * fontSize * 0.95);
            if (tx > tightLimit || tx < -fontSize * 0.5) {
              if (!/\s$/.test(lines[lines.length - 1])) lines.push(' ');
            }
          } else {
            flushCurrent(true);
          }
          curX = hasPosition ? curX + tx : tx;
          curY = hasPosition ? curY + ty : ty;
          hasPosition = true;
        } else {
          flushCurrent(true);
        }
        numStack.length = 0;
        break;
      }
      case 'Tm': {
        if (numStack.length >= 6) {
          const e = numStack[numStack.length - 2];
          const f = numStack[numStack.length - 1];
          const sameLine = hasPosition && Math.abs(f - curY) < 0.5 && lines.length > 0;
          if (sameLine) {
            const dx = e - curX;
            const tightLimit = Math.max(fontSize * 0.9, lastRunChars * fontSize * 0.95);
            if (dx > tightLimit || dx < -fontSize * 0.5) {
              if (!/\s$/.test(lines[lines.length - 1])) lines.push(' ');
            }
          } else {
            flushCurrent(true);
          }
          curX = e;
          curY = f;
          hasPosition = true;
        } else {
          flushCurrent(true);
        }
        numStack.length = 0;
        break;
      }
      case 'T*':
        flushCurrent(true);
        numStack.length = 0;
        break;
      default:
        // Non-positioning operators (Tc, Tw, q, Q, rg, d, ...) do NOT break the
        // current line, so split runs across style/color changes still join.
        // Clear pendingArray on non-TJ operators like `[3 3] 0 d` so non-text arrays
        // never leak into subsequent text state.
        pendingArray = null;
        numStack.length = 0;
        break;
    }
  }

  flushCurrent(true);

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
 * Conservative homoglyph-aware substring check. Only fires for tokens >=
 * MIN_HOMOGLYPH_TOKEN_LENGTH when a Cyrillic/Greek lookalike actually occurs
 * in the matched region (or in the token itself). Bounded match attempts keep
 * the check strictly O(n) on hostile repeated input.
 */
function matchWithConfusableHomoglyphs(haystack, foldedHaystack, needle, foldedNeedle) {
  if (needle.length < MIN_HOMOGLYPH_TOKEN_LENGTH) return false;
  if (foldedHaystack === haystack && foldedNeedle === needle) return false;
  if (!foldedHaystack.includes(foldedNeedle)) return false;
  if (hasConfusableHomoglyph(needle)) return true;

  let idx = foldedHaystack.indexOf(foldedNeedle);
  for (let checks = 0; idx !== -1 && checks < 256; checks++, idx = foldedHaystack.indexOf(foldedNeedle, idx + 1)) {
    if (hasConfusableHomoglyph(haystack.slice(idx, idx + needle.length))) return true;
  }
  return false;
}

/**
 * Check which literal tokens match a candidate text (case-insensitive, matching
 * exact raw + whitespace-normalized text, Unicode NFKC + BiDi/zero-width
 * stripped text, and a conservative Cyrillic/Greek homoglyph view).
 */
export function findTokenMatches(text, tokens) {
  if (!text || tokens.length === 0) return [];
  const lowerRaw = text.toLowerCase();
  const lowerRawWs = normalizeWhitespace(lowerRaw);
  const lowerNorm = normalizeForMatching(text).toLowerCase();
  const lowerNormWs = normalizeWhitespace(lowerNorm);
  const foldedNorm = foldConfusableHomoglyphs(lowerNorm);
  const foldedNormWs = foldConfusableHomoglyphs(lowerNormWs);

  const matched = [];
  for (const token of tokens) {
    const needleRaw = token.toLowerCase();
    const needleRawWs = normalizeWhitespace(needleRaw);
    const needleNorm = normalizeForMatching(token).toLowerCase();
    const needleNormWs = normalizeWhitespace(needleNorm);
    if (!needleRaw && !needleNorm) continue;

    const directMatch =
      (needleRaw && lowerRaw.includes(needleRaw)) ||
      (needleRawWs && lowerRawWs.includes(needleRawWs)) ||
      (needleNorm && lowerNorm.includes(needleNorm)) ||
      (needleNormWs && lowerNormWs.includes(needleNormWs));

    const homoglyphMatch =
      !directMatch &&
      needleNorm.length >= MIN_HOMOGLYPH_TOKEN_LENGTH &&
      (matchWithConfusableHomoglyphs(lowerNorm, foldedNorm, needleNorm, foldConfusableHomoglyphs(needleNorm)) ||
        (needleNormWs !== needleNorm &&
          matchWithConfusableHomoglyphs(
            lowerNormWs,
            foldedNormWs,
            needleNormWs,
            foldConfusableHomoglyphs(needleNormWs)
          )));

    if (directMatch || homoglyphMatch) {
      matched.push(token);
    }
  }
  return matched;
}

/**
 * Check built-in safe PII patterns against a candidate text (normalized via NFKC
 * with invisible BiDi/zero-width control characters stripped).
 */
export function findBuiltinPatternMatches(text) {
  if (!text) return [];
  const normalized = normalizeForMatching(text);
  const matches = [];
  for (const pat of BUILTIN_PATTERNS) {
    pat.regex.lastIndex = 0;
    const found = normalized.match(pat.regex);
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
 * Detect incremental saves / multiple PDF revisions by counting line-bounded
 * `%%EOF` markers and `startxref <offset>` entries outside stream payloads.
 */
export function detectIncrementalUpdates(nonStreamLatin1) {
  const eofMatches = nonStreamLatin1.match(/(?:^|[\r\n])[ \t]*%%EOF[ \t]*(?=[\r\n]|$)/g) || [];
  const startxrefMatches =
    nonStreamLatin1.match(/(?:^|[\r\n])[ \t]*startxref\s+\d+(?=[\r\n\s]|$)/g) || [];
  const eofCount = eofMatches.length;
  const startxrefCount = startxrefMatches.length;
  return {
    detected: eofCount > 1 || startxrefCount > 1,
    eofCount,
    startxrefCount,
  };
}

function extractNamesArrayStrings(snippet) {
  const names = [];
  const arrMatch = snippet.match(/\/Names\s*\[/);
  if (!arrMatch) return names;
  const start = arrMatch.index + arrMatch[0].length;
  const limit = Math.min(snippet.length, start + 2048);
  const scanState = { noMoreCloseAngle: false };
  let i = start;
  while (i < limit && snippet[i] !== ']') {
    const ch = snippet[i];
    if (ch === '(') {
      const lit = readLiteralStringLinear(snippet, i, limit);
      if (lit) {
        if (lit.value.trim()) names.push(lit.value.trim());
        i = lit.endIndex;
        continue;
      }
    } else if (ch === '<' && snippet[i + 1] !== '<') {
      const hex = readHexStringLinear(snippet, i, scanState);
      if (hex) {
        if (hex.value.trim()) names.push(hex.value.trim());
        i = hex.endIndex;
        continue;
      }
    }
    i++;
  }
  return names;
}

/**
 * Strip PDF `% ...` comments outside literal strings `(...)` in linear O(n) time,
 * preserving line breaks so adjacent tokens remain separated.
 */
export function stripPdfComments(text) {
  let out = '';
  let parenDepth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (parenDepth > 0) {
      if (ch === '\\' && i + 1 < text.length) {
        out += ch + text[i + 1];
        i++;
        continue;
      }
      if (ch === '(') parenDepth++;
      else if (ch === ')') parenDepth--;
      out += ch;
      continue;
    }
    if (ch === '(') {
      parenDepth = 1;
      out += ch;
    } else if (ch === '%') {
      while (i < text.length && text[i] !== '\r' && text[i] !== '\n') {
        i++;
      }
      if (i < text.length) {
        out += text[i];
      }
    } else {
      out += ch;
    }
  }
  return out;
}

/**
 * Extract the enclosing `<< ... >>` stream dictionary immediately ending at `dictCloseIndex`
 * (the index of `>>`), stripping PDF comments first and matching nested `<<`/`>>` pairs in
 * bounded O(1) time (max 4096-char lookback).
 */
function extractStreamDictionary(latin1, dictCloseIndex) {
  const windowStart = Math.max(0, dictCloseIndex - 4096);
  const rawWindow = latin1.slice(windowStart, dictCloseIndex + 2);
  const cleaned = stripPdfComments(rawWindow);

  // Locate the final closing `>>` and walk backward to its balanced opening `<<`
  const closePos = cleaned.lastIndexOf('>>');
  if (closePos === -1) return cleaned;

  let depth = 1;
  for (let i = closePos - 1; i >= 1; i--) {
    if (cleaned[i] === '>' && cleaned[i - 1] === '>') {
      depth++;
      i--;
    } else if (cleaned[i] === '<' && cleaned[i - 1] === '<') {
      depth--;
      if (depth === 0) {
        return cleaned.slice(i - 1, closePos + 2);
      }
      i--;
    }
  }

  const lastDictStart = cleaned.lastIndexOf('<<');
  return lastDictStart !== -1 ? cleaned.slice(lastDictStart, closePos + 2) : cleaned;
}

/**
 * Detect embedded file attachments (`/EmbeddedFiles`, `/FileAttachment`, `/Filespec`,
 * and PDF 2.0 `/EF` embedded-file dictionaries) and perform strictly O(n) bounded
 * best-effort extraction of attachment names from `/UF`, `/F`, `/T`, and `/Names [...]`.
 */
export function detectAttachments(structuralText) {
  const embeddedFilesRegex = /\/EmbeddedFiles\b/g;
  const fileAttachmentRegex = /\/FileAttachment\b/g;
  const filespecRegex = /\/Filespec\b/g;
  const efDictRegex = /\/EF(?=\s*(?:<<|\d+\s+\d+\s+R))/g;

  const embeddedFilesMatches = [...structuralText.matchAll(embeddedFilesRegex)];
  const fileAttachmentMatches = [...structuralText.matchAll(fileAttachmentRegex)];
  const filespecMatches = [...structuralText.matchAll(filespecRegex)];
  const efMatches = [...structuralText.matchAll(efDictRegex)];
  const hasEmbeddedFileType = /\/Type\s*\/EmbeddedFile\b/.test(structuralText);

  const seenNames = new Set();
  const names = [];
  const addName = (val) => {
    const cleaned = String(val || '').trim();
    if (!cleaned || seenNames.has(cleaned)) return;
    seenNames.add(cleaned);
    names.push(cleaned);
  };

  // Bounded O(n) extraction around /Filespec, /FileAttachment, and /EF dictionaries
  const MAX_MARKERS_TO_SCAN = 1000;
  const specAndAnnotMarkers = [...filespecMatches, ...fileAttachmentMatches, ...efMatches].slice(
    0,
    MAX_MARKERS_TO_SCAN
  );
  for (const match of specAndAnnotMarkers) {
    const winStart = Math.max(0, match.index - 512);
    const winEnd = Math.min(structuralText.length, match.index + 1024);
    const snippet = structuralText.slice(winStart, winEnd);
    for (const key of ['UF', 'F', 'T']) {
      for (const val of extractDictionaryValues(snippet, key)) {
        addName(val);
      }
    }
  }

  // Bounded O(n) extraction around /EmbeddedFiles:
  // collect unique referenced object IDs and resolve them in ONE single O(n) pass.
  const referencedObjNums = new Set();
  for (const match of embeddedFilesMatches.slice(0, MAX_MARKERS_TO_SCAN)) {
    const winStart = Math.max(0, match.index);
    const winEnd = Math.min(structuralText.length, match.index + 2048);
    const snippet = structuralText.slice(winStart, winEnd);
    for (const name of extractNamesArrayStrings(snippet)) {
      addName(name);
    }

    const refMatch = snippet.match(/^\/EmbeddedFiles\s+(\d+)\s+\d+\s+R\b/);
    if (refMatch) {
      referencedObjNums.add(refMatch[1]);
    }
  }

  if (referencedObjNums.size > 0) {
    const objHeaderRegex = /(?:^|[\r\n])(\d+)\s+\d+\s+obj\b/g;
    let om;
    while ((om = objHeaderRegex.exec(structuralText)) !== null) {
      if (!referencedObjNums.has(om[1])) continue;
      const objSnippet = structuralText.slice(
        om.index,
        Math.min(structuralText.length, om.index + 2048)
      );
      for (const name of extractNamesArrayStrings(objSnippet)) {
        addName(name);
      }
    }
  }

  const markerCount = Math.max(
    filespecMatches.length,
    fileAttachmentMatches.length,
    efMatches.length,
    embeddedFilesMatches.length > 0 || hasEmbeddedFileType ? 1 : 0
  );
  const count = Math.max(names.length, markerCount);
  const detected =
    count > 0 ||
    embeddedFilesMatches.length > 0 ||
    fileAttachmentMatches.length > 0 ||
    filespecMatches.length > 0 ||
    efMatches.length > 0 ||
    hasEmbeddedFileType;

  return {
    detected,
    count,
    names,
  };
}

/**
 * Detect Optional Content Groups / hidden layers (`/OCProperties`, `/OCGs`, `/Type /OCG`, `/Type /OCMD`).
 */
export function detectOptionalContentLayers(structuralText) {
  const markersFound = [];
  if (/\/OCProperties(?=[\/\s<\[\r\n]|$)/.test(structuralText)) {
    markersFound.push('/OCProperties');
  }
  if (/\/OCGs(?=[\/\s<\[\r\n]|$)/.test(structuralText)) {
    markersFound.push('/OCGs');
  }
  if (/\/Type\s*\/OCG\b/.test(structuralText)) {
    markersFound.push('/Type /OCG');
  }
  if (/\/Type\s*\/OCMD\b/.test(structuralText)) {
    markersFound.push('/Type /OCMD');
  }
  return {
    detected: markersFound.length > 0,
    markersFound,
  };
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
 * Resolve the indirect object number (`N` from `N G obj`) enclosing a stream dictionary
 * within a bounded O(1) lookback window.
 */
function findEnclosingObjectNumber(latin1, dictCloseIndex) {
  const winStart = Math.max(0, dictCloseIndex - 4096);
  const snippet = latin1.slice(winStart, dictCloseIndex);
  let lastObjNum = null;
  const objRegex = /(?:^|[\r\n])(\d+)\s+\d+\s+obj\b/g;
  let m;
  while ((m = objRegex.exec(snippet)) !== null) {
    lastObjNum = m[1];
  }
  return lastObjNum;
}

/**
 * Build a Map<fontResourceName, parsedCMap> in bounded O(n) time from structural PDF text
 * and parsed CMap streams keyed by object number (`Map<objNum, cmap>`).
 */
function buildFontCMapTable(structuralCorpus, cmapsByObjNum) {
  const fontCMaps = new Map();
  if (!cmapsByObjNum || cmapsByObjNum.size === 0) return fontCMaps;

  // Step 1: Map font object number -> ToUnicode CMap object number in one linear pass
  const fontObjToCMap = new Map();
  const objHeaderRegex = /(?:^|[\r\n])(\d+)\s+\d+\s+obj\b/g;
  const objPositions = [];
  let om;
  while ((om = objHeaderRegex.exec(structuralCorpus)) !== null) {
    objPositions.push({ num: om[1], index: om.index });
  }

  for (let idx = 0; idx < objPositions.length; idx++) {
    const cur = objPositions[idx];
    const nextIdx =
      idx + 1 < objPositions.length
        ? Math.min(objPositions[idx + 1].index, cur.index + 4096)
        : Math.min(structuralCorpus.length, cur.index + 4096);
    const body = structuralCorpus.slice(cur.index, nextIdx);
    const tuMatch = body.match(/\/ToUnicode\s+(\d+)\s+\d+\s+R\b/);
    if (tuMatch && cmapsByObjNum.has(tuMatch[1])) {
      fontObjToCMap.set(cur.num, cmapsByObjNum.get(tuMatch[1]));
    }
  }

  if (fontObjToCMap.size === 0) return fontCMaps;

  // Step 2: Map resource font names (/F1 -> 4 0 R) in /Font << ... >> dictionaries
  const fontDictRegex = /\/Font\s*<<([^>]{1,4096})>>/g;
  let fm;
  while ((fm = fontDictRegex.exec(structuralCorpus)) !== null) {
    const refRegex = /\/([A-Za-z0-9_+.-]+)\s+(\d+)\s+\d+\s+R\b/g;
    let rm;
    while ((rm = refRegex.exec(fm[1])) !== null) {
      const cmap = fontObjToCMap.get(rm[2]);
      if (cmap && !fontCMaps.has(rm[1])) {
        fontCMaps.set(rm[1], cmap);
      }
    }
  }

  // Also support indirect `/Font 12 0 R` resource dictionaries
  const indirectFontDictRegex = /\/Font\s+(\d+)\s+\d+\s+R\b/g;
  const fontDictObjNums = new Set();
  while ((fm = indirectFontDictRegex.exec(structuralCorpus)) !== null) {
    fontDictObjNums.add(fm[1]);
  }
  if (fontDictObjNums.size > 0) {
    for (let idx = 0; idx < objPositions.length; idx++) {
      const cur = objPositions[idx];
      if (!fontDictObjNums.has(cur.num)) continue;
      const nextIdx =
        idx + 1 < objPositions.length
          ? Math.min(objPositions[idx + 1].index, cur.index + 4096)
          : Math.min(structuralCorpus.length, cur.index + 4096);
      const body = structuralCorpus.slice(cur.index, nextIdx);
      const refRegex = /\/([A-Za-z0-9_+.-]+)\s+(\d+)\s+\d+\s+R\b/g;
      let rm;
      while ((rm = refRegex.exec(body)) !== null) {
        const cmap = fontObjToCMap.get(rm[2]);
        if (cmap && !fontCMaps.has(rm[1])) {
          fontCMaps.set(rm[1], cmap);
        }
      }
    }
  }

  return fontCMaps;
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
  const nonImageStreamUtf8Texts = [];
  const contentStreamCandidates = [];
  const cmapsByObjNum = new Map();
  const extractedContentTexts = [];
  const objectStreamTexts = [];
  const objectStreamUtf8Texts = [];
  const nonStreamRanges = [];
  let lastNonStreamPos = 0;

  // Locate `>> ... stream` ... `endstream` blocks anchored to a stream dictionary close `>>`
  // so `stream\n` inside comments or literal strings cannot swallow revisions or bypass filters.
  const streamToken = />>(?:[ \t\r\n]|%[^\r\n]*(?:\r\n|\n|\r))*stream(?:\r\n|\n|\r)/g;
  let m;
  while ((m = streamToken.exec(latin1)) !== null) {
    const dataStart = m.index + m[0].length;
    const endIdx = latin1.indexOf('endstream', dataStart);
    if (endIdx === -1) {
      corruptReasons.push('Unterminated PDF stream (missing endstream)');
      break;
    }

    nonStreamRanges.push([lastNonStreamPos, dataStart]);
    lastNonStreamPos = endIdx;

    streamsInspected++;
    const dictText = extractStreamDictionary(latin1, m.index);
    const objNum = findEnclosingObjectNumber(latin1, m.index);

    const isImage = /\/Subtype\s*\/Image\b/.test(dictText);
    const isObjStm = /\/Type\s*\/ObjStm\b/.test(dictText);
    const isMetadataStream =
      /\/Type\s*\/Metadata\b/.test(dictText) || /\/Subtype\s*\/XML\b/.test(dictText);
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
    let streamBuf = null;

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
            streamBuf = decoded.buffer;
          }
        }
      }
    } else {
      streamBuf = rawSlice;
    }

    if (streamBuf && streamBuf.length > 0) {
      const streamText = streamBuf.toString('latin1');
      const streamTextUtf8 = streamBuf.toString('utf8');
      nonImageStreamTexts.push(streamText);
      if (streamTextUtf8 !== streamText) {
        nonImageStreamUtf8Texts.push(streamTextUtf8);
      }
      if (isObjStm) {
        objectStreamTexts.push(streamText);
        if (streamTextUtf8 !== streamText) {
          objectStreamUtf8Texts.push(streamTextUtf8);
        }
      } else if (streamText.includes('begincmap') && streamText.includes('endcmap')) {
        const parsedCMap = parseToUnicodeCMap(streamText);
        if (parsedCMap && objNum) {
          cmapsByObjNum.set(objNum, parsedCMap);
        }
      } else if (!isMetadataStream) {
        const preferredStreamText =
          streamTextUtf8 !== streamText && !streamTextUtf8.includes('\uFFFD')
            ? streamTextUtf8
            : streamText;
        contentStreamCandidates.push(preferredStreamText);
      }
    }

    streamToken.lastIndex = endIdx + 'endstream'.length;
  }

  nonStreamRanges.push([lastNonStreamPos, pdfBuffer.length]);
  const nonStreamLatin1 = nonStreamRanges.map(([s, e]) => latin1.slice(s, e)).join('\n');
  const nonStreamUtf8 = Buffer.concat(
    nonStreamRanges.map(([s, e]) => pdfBuffer.subarray(s, e))
  ).toString('utf8');

  // Combine non-stream PDF structure + decompressed object streams for structural inspection
  const structuralCorpus = [nonStreamLatin1, ...objectStreamTexts].join('\n');
  const structuralCorpusUtf8 = [nonStreamUtf8, ...objectStreamUtf8Texts].join('\n');
  const fullStreamCorpus = [...nonImageStreamTexts, ...nonImageStreamUtf8Texts].join('\n');

  // Resolve `/ToUnicode` CMap tables to font resource names, then extract text from content streams
  const fontCMaps = buildFontCMapTable(structuralCorpus, cmapsByObjNum);
  for (const preferredStreamText of contentStreamCandidates) {
    const extracted = extractTextFromContentStream(preferredStreamText, {
      maxScanBytes: maxScan,
      fontCMaps: fontCMaps.size > 0 ? fontCMaps : null,
    });
    if (extracted.scanCapped) scanCapped = true;
    if (extracted.text) extractedContentTexts.push(extracted.text);
  }
  const extractedText = extractedContentTexts.join('\n').trim();

  // Incremental saves / multiple revisions, attachments, and optional content layers
  const incrementalUpdates = detectIncrementalUpdates(nonStreamLatin1);
  const attachments = detectAttachments(structuralCorpus);
  const optionalContentLayers = detectOptionalContentLayers(structuralCorpus);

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
      const utf8Values = extractDictionaryValues(structuralCorpusUtf8, key).filter(
        (v) => v.trim().length > 0
      );
      const joined = [...values, ...utf8Values].join(' ');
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

  // 2. XMP metadata packets (prefer UTF-8 decode for international text)
  const xmpBlocks = extractXmpBlocks(
    [nonStreamUtf8, ...nonImageStreamUtf8Texts, ...nonImageStreamTexts].join('\n')
  );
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
      /\/Subtype\s*\/(?:Text|FreeText|Highlight|Underline|Squiggly|StrikeOut|Stamp|Caret|Ink|Popup|Redact|Link|Widget|FileAttachment)\b/g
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
    ...extractDictionaryValues(structuralCorpusUtf8, 'Contents'),
    ...extractDictionaryValues(structuralCorpusUtf8, 'T'),
    ...extractDictionaryValues(structuralCorpusUtf8, 'Subj'),
    ...extractDictionaryValues(structuralCorpusUtf8, 'RC'),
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
  const rawObjectParts = [structuralCorpus];
  if (structuralCorpusUtf8 !== structuralCorpus) {
    rawObjectParts.push(structuralCorpusUtf8);
  }
  if (decodedHexStrings.length > 0) {
    rawObjectParts.push(decodedHexStrings.join('\n'));
  }
  const rawObjectCorpus = rawObjectParts.join('\n');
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
    ...SENSITIVE_INFO_KEYS.flatMap((k) => extractDictionaryValues(structuralCorpusUtf8, k)),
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
    incrementalUpdates,
    attachments,
    optionalContentLayers,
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
