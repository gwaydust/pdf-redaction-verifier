#!/usr/bin/env node
/**
 * Deterministic, zero-dependency synthetic PDF fixture generator.
 *
 * Produces three reproducible PDF 1.4 files containing ONLY obviously fake dummy PII
 * (RFC 2606 .invalid domain, fictional 555-01xx phone, invalid 000-00-0001 SSN):
 *   1. fixture-unredacted.pdf           -> MUST FAIL (exit 1)
 *   2. fixture-fake-blackbox-overlay.pdf -> MUST FAIL (exit 1)
 *   3. fixture-flattened-redacted.pdf    -> MUST PASS (exit 0)
 *
 * Also writes fixtures/tokens.json and fixtures/tokens.txt.
 */

import { deflateSync } from 'node:zlib';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const FIXTURES_DIR = join(__dirname, '..', 'fixtures');

export const DUMMY_TOKENS = [
  'Jane Example',
  '000-00-0001',
  'jane.example@example.invalid',
  '(555) 010-0199',
  'CONFIDENTIAL-TOKEN-99',
];

export const DUMMY_ARABIC_BASE_TOKEN = '\u0645\u062B\u0627\u0644'; // "مثال" ("Example")
export const DUMMY_ARABIC_PRESENTATION_FORM = '\uFEE3\uFE9C\uFE8E\uFEDD'; // U+FE70-U+FEFF shaped forms
export const DUMMY_BIDI_OBFUSCATED_TOKEN = 'CONFIDENTIAL\u200E-\u202ETOKEN-99';

function encodeUtf16BeHex(str) {
  let hex = 'FEFF';
  for (let i = 0; i < str.length; i++) {
    hex += str.charCodeAt(i).toString(16).toUpperCase().padStart(4, '0');
  }
  return hex;
}

/**
 * Assemble a deterministic, spec-compliant PDF 1.4 Buffer with exact xref byte offsets.
 *
 * @param {Array<string | Buffer>} objects - 1-indexed PDF object bodies (without `N 0 obj` / `endobj`).
 * @param {object} trailer - `{ rootObjNum, infoObjNum? }`.
 */
function buildPdf(objects, trailer) {
  const chunks = [];
  let offset = 0;

  const push = (part) => {
    const buf = Buffer.isBuffer(part) ? part : Buffer.from(part, 'latin1');
    chunks.push(buf);
    offset += buf.length;
  };

  // Standard PDF 1.4 binary header
  push(Buffer.from([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x34, 0x0a, 0x25, 0xe2, 0xe3, 0xcf, 0xd3, 0x0a]));

  const offsets = [0]; // object 0
  for (let i = 0; i < objects.length; i++) {
    const objNum = i + 1;
    offsets.push(offset);
    push(`${objNum} 0 obj\n`);
    push(objects[i]);
    push('\nendobj\n');
  }

  const xrefOffset = offset;
  push(`xref\n0 ${objects.length + 1}\n`);
  push('0000000000 65535 f \n');
  for (let i = 1; i < offsets.length; i++) {
    push(`${String(offsets[i]).padStart(10, '0')} 00000 n \n`);
  }

  const infoEntry = trailer.infoObjNum ? ` /Info ${trailer.infoObjNum} 0 R` : '';
  push(
    `trailer\n<< /Size ${objects.length + 1} /Root ${trailer.rootObjNum} 0 R${infoEntry} >>\nstartxref\n${xrefOffset}\n%%EOF\n`
  );

  return Buffer.concat(chunks);
}

/**
 * Create a PDF stream object body (`<< dict >>\nstream\n<bytes>\nendstream`).
 */
function makeStreamObject(dictEntries, rawBytes, { compress = true } = {}) {
  const inputBuf = Buffer.isBuffer(rawBytes) ? rawBytes : Buffer.from(rawBytes, 'latin1');
  const payload = compress ? deflateSync(inputBuf, { level: 9 }) : inputBuf;
  const entries = [...dictEntries];
  if (compress) {
    entries.push('/Filter /FlateDecode');
  }
  entries.push(`/Length ${payload.length}`);
  const head = Buffer.from(`<< ${entries.join(' ')} >>\nstream\n`, 'latin1');
  const tail = Buffer.from('\nendstream', 'latin1');
  return Buffer.concat([head, payload, tail]);
}

function pdfEscape(str) {
  return str.replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)');
}

/**
 * 1. fixture-unredacted.pdf
 *    Live text (including TJ kerning split), sensitive /Info metadata, XMP packet, and /Annots.
 */
function generateUnredactedPdf() {
  const contentStream = [
    'BT',
    '/F1 14 Tf',
    '72 720 Td',
    '(SYNTHETIC TEST DOCUMENT - UNREDACTED FIXTURE) Tj',
    '/F1 11 Tf',
    '0 -28 Td',
    '[(Client Name: ) 0 (Ja) -10 (ne Exa) 5 (mple)] TJ',
    '0 -20 Td',
    '(SSN: 000-00-0001) Tj',
    '0 -20 Td',
    '(Email: jane.example@example.invalid) Tj',
    '0 -20 Td',
    `(Phone: ${pdfEscape('(555) 010-0199')}) Tj`,
    '0 -20 Td',
    '(Matter Ref: CONFIDENTIAL-TOKEN-99) Tj',
    'ET',
    '',
  ].join('\n');

  const xmpXml = [
    '<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>',
    '<x:xmpmeta xmlns:x="adobe:ns:meta/">',
    '  <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">',
    '    <rdf:Description xmlns:dc="http://purl.org/dc/elements/1.1/">',
    '      <dc:title><rdf:Alt><rdf:li xml:lang="x-default">Matter File CONFIDENTIAL-TOKEN-99</rdf:li></rdf:Alt></dc:title>',
    '      <dc:creator><rdf:Seq><rdf:li>Jane Example</rdf:li></rdf:Seq></dc:creator>',
    '    </rdf:Description>',
    '  </rdf:RDF>',
    '</x:xmpmeta>',
    '<?xpacket end="w"?>',
    '',
  ].join('\n');

  const objects = [
    // 1: Catalog (with XMP Metadata reference)
    '<< /Type /Catalog /Pages 2 0 R /Metadata 7 0 R >>',
    // 2: Pages
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    // 3: Page 1 (with /Font and /Annots)
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R /Annots [6 0 R] >>',
    // 4: Font
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    // 5: FlateDecode content stream
    makeStreamObject([], contentStream, { compress: true }),
    // 6: Annotation containing dummy PII
    '<< /Type /Annot /Subtype /Text /Rect [480 650 500 670] /T (Reviewer Note) /Contents (Verify redaction of CONFIDENTIAL-TOKEN-99 and jane.example@example.invalid) >>',
    // 7: Uncompressed XMP metadata stream
    makeStreamObject(['/Type /Metadata', '/Subtype /XML'], xmpXml, { compress: false }),
    // 8: /Info metadata dictionary with sensitive keys
    [
      '<<',
      '  /Author (Jane Example)',
      '  /Creator (Synthetic Fixture Generator)',
      '  /Producer (pdf-redaction-verifier fixture builder)',
      '  /Title (Intake Record CONFIDENTIAL-TOKEN-99)',
      '  /Subject (Dummy Client 000-00-0001)',
      '  /Keywords (Jane Example, CONFIDENTIAL-TOKEN-99, dummy)',
      '>>',
    ].join('\n'),
  ];

  return buildPdf(objects, { rootObjNum: 1, infoObjNum: 8 });
}

/**
 * 2. fixture-fake-blackbox-overlay.pdf
 *    Classic "fake redaction" bug: opaque black filled rectangles drawn directly ON TOP
 *    of live underlying text, plus surviving sensitive /Info metadata.
 */
function generateFakeBlackboxOverlayPdf() {
  const contentStream = [
    // Underlying live text (still 100% selectable and extractable!)
    'BT',
    '/F1 14 Tf',
    '72 720 Td',
    '(SYNTHETIC TEST DOCUMENT - FAKE BLACK-BOX OVERLAY) Tj',
    '/F1 11 Tf',
    '0 -28 Td',
    '(Client Name: Jane Example) Tj',
    '0 -20 Td',
    '(SSN: 000-00-0001) Tj',
    '0 -20 Td',
    '(Email: jane.example@example.invalid) Tj',
    '0 -20 Td',
    `(Phone: ${pdfEscape('(555) 010-0199')}) Tj`,
    '0 -20 Td',
    '(Matter Ref: CONFIDENTIAL-TOKEN-99) Tj',
    'ET',
    // Opaque black rectangles painted directly over the live text coordinates
    'q',
    '0 0 0 rg',
    '135 688 180 15 re f',
    '100 668 150 15 re f',
    '105 648 220 15 re f',
    '105 628 160 15 re f',
    '130 608 200 15 re f',
    'Q',
    '',
  ].join('\n');

  const objects = [
    // 1: Catalog
    '<< /Type /Catalog /Pages 2 0 R >>',
    // 2: Pages
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    // 3: Page 1
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
    // 4: Font
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    // 5: FlateDecode content stream
    makeStreamObject([], contentStream, { compress: true }),
    // 6: Surviving /Info metadata dictionary
    [
      '<<',
      '  /Author (Jane Example)',
      '  /Creator (Naive Black-Box Overlay Tool)',
      '  /Producer (Synthetic Fixture Builder)',
      '  /Title (Overlay Redacted - CONFIDENTIAL-TOKEN-99)',
      '  /Subject (000-00-0001)',
      '  /Keywords (Jane Example, overlay)',
      '>>',
    ].join('\n'),
  ];

  return buildPdf(objects, { rootObjNum: 1, infoObjNum: 6 });
}

/**
 * 3. fixture-flattened-redacted.pdf
 *    Genuine rasterized/flattened PDF page: RGB bitmap image only.
 *    NO text operators, NO /Font, NO /Annots, NO XMP, NO /Info metadata.
 */
function generateFlattenedRedactedPdf() {
  const width = 240;
  const height = 310;
  const rgb = Buffer.alloc(width * height * 3, 255); // solid white page

  const fillRect = (x0, y0, w, h, r, g, b) => {
    for (let y = y0; y < Math.min(height, y0 + h); y++) {
      for (let x = x0; x < Math.min(width, x0 + w); x++) {
        const idx = (y * width + x) * 3;
        rgb[idx] = r;
        rgb[idx + 1] = g;
        rgb[idx + 2] = b;
      }
    }
  };

  // Subtle top header rule (light slate)
  fillRect(24, 24, 192, 10, 210, 215, 222);

  // Simulated non-sensitive grey line labels + solid black redaction bars
  const rows = [52, 74, 96, 118, 140];
  for (const y of rows) {
    fillRect(24, y, 42, 8, 175, 182, 190); // label placeholder
    fillRect(74, y - 2, 118, 12, 0, 0, 0); // solid burned-in black redaction bar
  }

  // Simulated footer rule
  fillRect(24, 280, 192, 2, 225, 228, 232);

  const imageStreamObj = makeStreamObject(
    [
      '/Type /XObject',
      '/Subtype /Image',
      `/Width ${width}`,
      `/Height ${height}`,
      '/ColorSpace /DeviceRGB',
      '/BitsPerComponent 8',
    ],
    rgb,
    { compress: true }
  );

  const pageContentStream = 'q\n612 0 0 792 0 0 cm\n/Im0 Do\nQ\n';

  const objects = [
    // 1: Catalog (no /Metadata)
    '<< /Type /Catalog /Pages 2 0 R >>',
    // 2: Pages
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    // 3: Page 1 (no /Font, no /Annots)
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im0 4 0 R >> >> /Contents 5 0 R >>',
    // 4: Rasterized RGB page image
    imageStreamObj,
    // 5: Image paint-only content stream
    makeStreamObject([], pageContentStream, { compress: false }),
  ];

  // No /Info dictionary at all
  return buildPdf(objects, { rootObjNum: 1 });
}

/**
 * 4. fixture-incremental-save.pdf
 *    Two-revision PDF (%%EOF=2, startxref=2) where Revision 1 contains a dummy token
 *    (`CONFIDENTIAL-TOKEN-99`) and Revision 2 appends a clean replacement stream for obj 5.
 *    `pdftotext` only renders Revision 2, while raw/pure-JS inspection catches Revision 1.
 */
export function generateIncrementalSavePdf() {
  const rev1Content = [
    'BT',
    '/F1 12 Tf',
    '72 720 Td',
    '(SYNTHETIC REVISION 1 - CONFIDENTIAL-TOKEN-99) Tj',
    'ET',
    '',
  ].join('\n');

  const rev1Objects = [
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    makeStreamObject([], rev1Content, { compress: true }),
  ];

  const rev1Buf = buildPdf(rev1Objects, { rootObjNum: 1 });
  const rev1Str = rev1Buf.toString('latin1');
  const prevMatch = rev1Str.match(/startxref\n(\d+)\n%%EOF/);
  const prevXrefOffset = Number.parseInt(prevMatch[1], 10);

  // Append Revision 2 superseding object 5 with clean content (no CONFIDENTIAL-TOKEN-99)
  const rev2Content = [
    'BT',
    '/F1 12 Tf',
    '72 720 Td',
    '(SYNTHETIC REVISION 2 - CLEAN) Tj',
    'ET',
    '',
  ].join('\n');

  const chunks = [rev1Buf];
  let offset = rev1Buf.length;
  const push = (part) => {
    const buf = Buffer.isBuffer(part) ? part : Buffer.from(part, 'latin1');
    chunks.push(buf);
    offset += buf.length;
  };

  const rev2Obj5Offset = offset;
  push('5 0 obj\n');
  push(makeStreamObject([], rev2Content, { compress: true }));
  push('\nendobj\n');

  const rev2XrefOffset = offset;
  push('xref\n5 1\n');
  push(`${String(rev2Obj5Offset).padStart(10, '0')} 00000 n \n`);
  push(
    `trailer\n<< /Size 6 /Root 1 0 R /Prev ${prevXrefOffset} >>\nstartxref\n${rev2XrefOffset}\n%%EOF\n`
  );

  return Buffer.concat(chunks);
}

/**
 * 5. fixture-embedded-attachment.pdf
 *    Clean page with an embedded file attachment (`/EmbeddedFiles` + `/Filespec`).
 */
export function generateEmbeddedAttachmentPdf() {
  const objects = [
    // 1: Catalog referencing /EmbeddedFiles name tree
    '<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles 6 0 R >> >>',
    // 2: Pages
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    // 3: Page 1
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << >> /Contents 4 0 R >>',
    // 4: Clean empty content stream
    makeStreamObject([], 'q\nQ\n', { compress: false }),
    // 5: EmbeddedFile stream
    makeStreamObject(
      ['/Type /EmbeddedFile', '/Subtype /text#2Fplain'],
      'Synthetic dummy attachment content (zero real PII).\n',
      { compress: true }
    ),
    // 6: /EmbeddedFiles Names tree
    '<< /Names [(dummy-attachment.txt) 7 0 R] >>',
    // 7: /Filespec referencing embedded file stream
    '<< /Type /Filespec /F (dummy-attachment.txt) /UF (dummy-attachment.txt) /EF << /F 5 0 R >> >>',
  ];

  return buildPdf(objects, { rootObjNum: 1 });
}

/**
 * 6. fixture-ocg-layer.pdf
 *    Clean page with Optional Content Groups (`/OCProperties` + `/OCGs` + `/Type /OCG`).
 */
export function generateOcgLayerPdf() {
  const contentStream = '/OC /OC1 BDC\nq\n0 0 0 rg\n72 700 100 12 re f\nQ\nEMC\n';
  const objects = [
    // 1: Catalog with /OCProperties and /OCGs
    '<< /Type /Catalog /Pages 2 0 R /OCProperties << /OCGs [5 0 R] /D << /BaseState /OFF /OFF [5 0 R] >> >> >>',
    // 2: Pages
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    // 3: Page 1 referencing OC1 property
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Properties << /OC1 5 0 R >> >> /Contents 4 0 R >>',
    // 4: Content stream with marked optional content
    makeStreamObject([], contentStream, { compress: false }),
    // 5: Optional Content Group object
    '<< /Type /OCG /Name (Synthetic Hidden Layer) >>',
  ];

  return buildPdf(objects, { rootObjNum: 1 });
}

/**
 * 7. fixture-unicode-bidi-arabic.pdf
 *    Contains a synthetic Arabic dummy word stored in Arabic Presentation Forms-B (U+FE70-U+FEFF)
 *    plus a dummy token obfuscated with invisible BiDi control characters (\u200E, \u202E).
 */
export function generateUnicodeBidiArabicPdf() {
  const arabicHex = encodeUtf16BeHex(DUMMY_ARABIC_PRESENTATION_FORM);
  const bidiHex = encodeUtf16BeHex(DUMMY_BIDI_OBFUSCATED_TOKEN);
  const xmpXml = Buffer.from(
    [
      '<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>',
      '<x:xmpmeta xmlns:x="adobe:ns:meta/">',
      '  <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">',
      '    <rdf:Description xmlns:dc="http://purl.org/dc/elements/1.1/">',
      `      <dc:description><rdf:Alt><rdf:li xml:lang="x-default">${DUMMY_ARABIC_PRESENTATION_FORM} / ${DUMMY_BIDI_OBFUSCATED_TOKEN}</rdf:li></rdf:Alt></dc:description>`,
      '    </rdf:Description>',
      '  </rdf:RDF>',
      '</x:xmpmeta>',
      '<?xpacket end="w"?>',
      '',
    ].join('\n'),
    'utf8'
  );

  const objects = [
    // 1: Catalog with XMP metadata
    '<< /Type /Catalog /Pages 2 0 R /Metadata 6 0 R >>',
    // 2: Pages
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    // 3: Page 1 with clean body and UTF-16BE annotation
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << >> /Contents 4 0 R /Annots [5 0 R] >>',
    // 4: Clean content stream
    makeStreamObject([], 'q\nQ\n', { compress: false }),
    // 5: Annotation with UTF-16BE shaped Arabic presentation forms + BiDi-wrapped token
    `<< /Type /Annot /Subtype /Text /Rect [72 700 92 720] /T <${arabicHex}> /Contents <${bidiHex}> >>`,
    // 6: UTF-8 XMP stream
    makeStreamObject(['/Type /Metadata', '/Subtype /XML'], xmpXml, { compress: false }),
  ];

  return buildPdf(objects, { rootObjNum: 1 });
}

export function generateAllFixtures(targetDir = FIXTURES_DIR) {
  mkdirSync(targetDir, { recursive: true });

  const files = {
    unredacted: join(targetDir, 'fixture-unredacted.pdf'),
    fakeBlackbox: join(targetDir, 'fixture-fake-blackbox-overlay.pdf'),
    flattened: join(targetDir, 'fixture-flattened-redacted.pdf'),
    incrementalSave: join(targetDir, 'fixture-incremental-save.pdf'),
    embeddedAttachment: join(targetDir, 'fixture-embedded-attachment.pdf'),
    ocgLayer: join(targetDir, 'fixture-ocg-layer.pdf'),
    unicodeBidiArabic: join(targetDir, 'fixture-unicode-bidi-arabic.pdf'),
    tokensJson: join(targetDir, 'tokens.json'),
    tokensTxt: join(targetDir, 'tokens.txt'),
  };

  writeFileSync(files.unredacted, generateUnredactedPdf());
  writeFileSync(files.fakeBlackbox, generateFakeBlackboxOverlayPdf());
  writeFileSync(files.flattened, generateFlattenedRedactedPdf());
  writeFileSync(files.incrementalSave, generateIncrementalSavePdf());
  writeFileSync(files.embeddedAttachment, generateEmbeddedAttachmentPdf());
  writeFileSync(files.ocgLayer, generateOcgLayerPdf());
  writeFileSync(files.unicodeBidiArabic, generateUnicodeBidiArabicPdf());

  writeFileSync(
    files.tokensJson,
    `${JSON.stringify(
      {
        description: 'Synthetic dummy PII tokens for automated redaction verification fixtures (zero real PII).',
        tokens: DUMMY_TOKENS,
      },
      null,
      2
    )}\n`,
    'utf8'
  );

  writeFileSync(
    files.tokensTxt,
    [
      '# Synthetic dummy PII tokens for automated redaction verification fixtures',
      '# Blank lines and # comments are ignored by --tokens-file.',
      '',
      ...DUMMY_TOKENS,
      '',
    ].join('\n'),
    'utf8'
  );

  return files;
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  const out = generateAllFixtures();
  console.log('Generated deterministic synthetic fixtures:');
  for (const [key, filePath] of Object.entries(out)) {
    console.log(`  - ${key}: ${filePath}`);
  }
}
