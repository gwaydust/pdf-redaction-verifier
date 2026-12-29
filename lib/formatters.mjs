/**
 * Report formatters for Terminal (plain text), Markdown, and JSON outputs.
 */

export function formatJson(report) {
  return `${JSON.stringify(report, null, 2)}\n`;
}

function formatEngineStatus(status) {
  return status || 'UNKNOWN';
}

function formatBytes(val) {
  return typeof val === 'number' ? `${val} bytes` : 'N/A';
}

/**
 * Safely render an untrusted string (e.g. embedded attachment filename) as a
 * single-line Markdown inline code span, escaping newlines and using a backtick
 * fence strictly longer than any contained backtick run to prevent Markdown injection.
 */
function formatMarkdownCode(value) {
  const sanitized = String(value || '')
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n')
    .replace(/\|/g, '\\|');
  const runs = sanitized.match(/`+/g);
  const maxRun = runs ? Math.max(...runs.map((r) => r.length)) : 0;
  const fence = '`'.repeat(maxRun + 1);
  const needsPad = sanitized.startsWith('`') || sanitized.endsWith('`');
  return needsPad ? `${fence} ${sanitized} ${fence}` : `${fence}${sanitized}${fence}`;
}

export function formatMarkdown(report) {
  const lines = [];
  const verdictBadge = report.verdict || 'ERROR';

  lines.push(`# PDF Redaction Verification Report — ${verdictBadge}`);
  lines.push('');
  lines.push(`- **File:** \`${report.file.basename}\` (${report.file.bytes} bytes)`);
  lines.push(`- **SHA-256:** \`${report.file.sha256}\``);
  lines.push(`- **Verdict:** **${verdictBadge}** (exit code \`${report.exitCode}\`)`);
  lines.push(`- **Timestamp:** \`${report.timestamp}\``);
  lines.push(`- **Tool:** \`${report.tool.name}@${report.tool.version}\` (${report.tool.license})`);
  lines.push(`- **Summary:** ${report.summary}`);
  lines.push('');

  lines.push('## Verification Engines');
  lines.push('');
  lines.push('| Engine | Role | Status | Version | Extractable Text | Matched Tokens |');
  lines.push('| --- | --- | --- | --- | --- | --- |');

  const pt = report.engines.external_pdftotext;
  lines.push(
    `| \`external_pdftotext\` | External text-layer extractor | **${formatEngineStatus(pt.status)}** | ${pt.version ? `\`${pt.version}\`` : '—'} | ${formatBytes(pt.extractableBytes)} | ${pt.matchedTokens.length} |`
  );

  const qp = report.engines.external_qpdf;
  lines.push(
    `| \`external_qpdf\` | External QDF stream decompressor | **${formatEngineStatus(qp.status)}** | ${qp.version ? `\`${qp.version}\`` : '—'} | ${formatBytes(qp.extractableBytes)} | ${qp.matchedTokens.length} |`
  );

  if (report.engines.external_pdfdetach) {
    const pd = report.engines.external_pdfdetach;
    const attSummary =
      typeof pd.attachmentsCount === 'number' ? `${pd.attachmentsCount} attachment(s)` : 'N/A';
    lines.push(
      `| \`external_pdfdetach\` | External embedded-attachment lister | **${formatEngineStatus(pd.status)}** | ${pd.version ? `\`${pd.version}\`` : '—'} | ${attSummary} | — |`
    );
  }

  const js = report.engines.fallback_pure_js;
  lines.push(
    `| \`fallback_pure_js\` | Built-in zero-dep structural inspector | **${formatEngineStatus(js.status)}** | \`${js.version}\` | ${formatBytes(js.extractableBytes)} | ${js.matchedTokens.length} |`
  );
  lines.push('');

  if (report.warnings.length > 0) {
    lines.push('## Notices & Warnings');
    lines.push('');
    for (const w of report.warnings) {
      lines.push(`- ${w}`);
    }
    lines.push('');
  }

  lines.push('## Token Leak Checks');
  lines.push('');
  if (report.tokenChecks.length === 0) {
    lines.push('_No literal tokens were supplied for this run._');
  } else {
    lines.push('| Token | Status | Found Locations |');
    lines.push('| --- | --- | --- |');
    for (const check of report.tokenChecks) {
      const escapedToken = check.token.replace(/\|/g, '\\|');
      const locations =
        check.foundIn.length > 0 ? check.foundIn.map((l) => `\`${l}\``).join(', ') : '—';
      lines.push(`| \`${escapedToken}\` | **${check.status}** | ${locations} |`);
    }
  }
  lines.push('');

  if (report.policy.builtinPatterns) {
    lines.push('## Built-in PII Pattern Scan');
    lines.push('');
    if (report.patternChecks.length === 0) {
      lines.push('_No built-in PII patterns matched._');
    } else {
      lines.push('| Pattern | Label | Match Count | Engines |');
      lines.push('| --- | --- | --- | --- |');
      for (const p of report.patternChecks) {
        lines.push(
          `| \`${p.id}\` | ${p.label} | ${p.count} | ${p.engines.map((e) => `\`${e}\``).join(', ')} |`
        );
      }
    }
    lines.push('');
  }

  lines.push('## Metadata & Annotations');
  lines.push('');
  const meta = report.metadata;
  const infoKeys =
    meta.sensitiveInfoKeyNames.length > 0
      ? meta.sensitiveInfoKeyNames.map((k) => `\`${k}\``).join(', ')
      : 'None detected';
  lines.push(`- **Sensitive \`/Info\` keys detected:** ${infoKeys}`);
  lines.push(`- **XMP metadata packet present:** ${meta.xmpPresent ? 'Yes' : 'No'}`);
  if (meta.xmpTokenLeaks.length > 0) {
    lines.push(
      `- **XMP token leaks:** ${meta.xmpTokenLeaks.map((t) => `\`${t}\``).join(', ')}`
    );
  }
  lines.push(`- **Annotations detected:** ${meta.annotationCount}`);
  if (meta.annotationTokenLeaks.length > 0) {
    lines.push(
      `- **Annotation token leaks:** ${meta.annotationTokenLeaks.map((t) => `\`${t}\``).join(', ')}`
    );
  }
  if (report.policy.failOnMetadata) {
    lines.push('- **Policy `--fail-on-metadata`:** Enabled');
  }
  if (report.policy.failOnText) {
    lines.push('- **Policy `--fail-on-text`:** Enabled');
  }
  if (report.policy.strict) {
    lines.push(
      '- **Policy `--strict`:** Enabled (`--fail-on-metadata`, `--fail-on-incremental`, `--fail-on-attachments`, `--fail-on-ocg`)'
    );
  }
  lines.push('');

  lines.push('## Structural Security Checks');
  lines.push('');
  const inc = report.incrementalUpdates;
  lines.push(
    `- **Incremental updates / multiple revisions:** ${inc.detected ? 'Detected' : 'None detected'} (\`eofCount=${inc.eofCount}\`, \`startxrefCount=${inc.startxrefCount}\`)` +
      (report.policy.failOnIncremental ? ' — policy `--fail-on-incremental` enabled' : '')
  );
  const att = report.attachments;
  const attNames =
    att.names.length > 0 ? att.names.map((n) => formatMarkdownCode(n)).join(', ') : 'None';
  lines.push(
    `- **Embedded attachments:** ${att.detected ? 'Detected' : 'None detected'} (count: \`${att.count}\`, names: ${attNames}, \`pdfdetach\`: **${att.externalPdfdetachStatus}**)` +
      (report.policy.failOnAttachments ? ' — policy `--fail-on-attachments` enabled' : '')
  );
  const ocg = report.optionalContentLayers;
  const ocgMarkers =
    ocg.markersFound.length > 0 ? ocg.markersFound.map((m) => `\`${m}\``).join(', ') : 'None';
  lines.push(
    `- **Optional Content Layers (OCG):** ${ocg.detected ? 'Detected' : 'None detected'} (markers: ${ocgMarkers})` +
      (report.policy.failOnOcg ? ' — policy `--fail-on-ocg` enabled' : '')
  );
  lines.push('');

  lines.push('## Comparison & Normalization Config');
  lines.push('');
  const cmp = report.comparisonConfig;
  lines.push(`- **Unicode normalization:** \`${cmp.unicodeNormalization}\``);
  lines.push(
    `- **Stripped BiDi & zero-width control characters:** ${cmp.strippedBidiAndZeroWidthChars ? 'Yes' : 'No'} (${cmp.strippedCodePoints.map((c) => `\`${c}\``).join(', ')})`
  );
  if (cmp.confusableHomoglyphFolding) {
    lines.push(
      `- **Confusable Cyrillic/Greek homoglyph folding:** Yes (tokens >= ${cmp.minTokenLengthForHomoglyphFolding ?? 6} chars, only when a homoglyph is present)`
    );
  }
  if (cmp.adjacentTextRunsJoined) {
    lines.push('- **Adjacent same-line text runs joined:** Yes (`Tj` / `TJ` / `\'` / `"` / same-line `Td`/`Tm`)');
  }
  if (cmp.toUnicodeCMapDecoding) {
    lines.push('- **`/ToUnicode` CMap decoding:** Yes (`beginbfchar` / `beginbfrange`)');
  }
  lines.push(`- **Tokens checked:** ${cmp.tokensCheckedCount}`);
  lines.push('');

  lines.push('## Limitations');
  lines.push('');
  for (const lim of report.limitations) {
    lines.push(`- ${lim}`);
  }
  lines.push('');

  return `${lines.join('\n')}`;
}

export function formatTerminal(report) {
  const lines = [];
  const bar = '='.repeat(68);
  const sub = '-'.repeat(68);

  lines.push(bar);
  lines.push(`PDF REDACTION VERIFIER  |  VERDICT: ${report.verdict} (exit ${report.exitCode})`);
  lines.push(bar);
  lines.push(`File      : ${report.file.basename} (${report.file.bytes} bytes)`);
  lines.push(`SHA-256   : ${report.file.sha256}`);
  lines.push(`Timestamp : ${report.timestamp}`);
  lines.push(`Summary   : ${report.summary}`);
  lines.push(sub);

  lines.push('Engines:');
  const pt = report.engines.external_pdftotext;
  lines.push(
    `  [external_pdftotext] ${pt.status}` +
      (pt.version ? ` | ${pt.version}` : '') +
      (pt.status === 'VERIFIED'
        ? ` | extractable=${pt.extractableBytes} bytes | leaks=${pt.matchedTokens.length}`
        : '') +
      (pt.error ? ` | error=${pt.error}` : '')
  );

  const qp = report.engines.external_qpdf;
  lines.push(
    `  [external_qpdf]      ${qp.status}` +
      (qp.version ? ` | ${qp.version}` : '') +
      (qp.status === 'VERIFIED'
        ? ` | extractable=${qp.extractableBytes} bytes | leaks=${qp.matchedTokens.length}`
        : '') +
      (qp.error ? ` | error=${qp.error}` : '')
  );

  if (report.engines.external_pdfdetach) {
    const pd = report.engines.external_pdfdetach;
    lines.push(
      `  [external_pdfdetach] ${pd.status}` +
        (pd.version ? ` | ${pd.version}` : '') +
        (pd.status === 'VERIFIED' ? ` | attachments=${pd.attachmentsCount}` : '') +
        (pd.error ? ` | error=${pd.error}` : '')
    );
  }

  const js = report.engines.fallback_pure_js;
  const jsExtras = [];
  if (js.encrypted) jsExtras.push('encrypted=YES');
  if (js.corrupt) jsExtras.push('corrupt=YES');
  if (Array.isArray(js.unsupportedFilters) && js.unsupportedFilters.length > 0) {
    jsExtras.push(`unsupportedFilters=${js.unsupportedFilters.join(',')}`);
  }
  lines.push(
    `  [fallback_pure_js]   ${js.status} | ${js.version} | streams=${js.streamsInspected} (decoded=${js.decodedFilterStreams ?? js.flateStreamsInflated}, imagesSkipped=${js.imageStreamsSkipped}) | extractable=${js.extractableBytes} bytes | leaks=${js.matchedTokens.length}` +
      (jsExtras.length > 0 ? ` | ${jsExtras.join(', ')}` : '')
  );

  if (report.warnings.length > 0) {
    lines.push(sub);
    lines.push('Notices:');
    for (const w of report.warnings) {
      lines.push(`  ! ${w}`);
    }
  }

  lines.push(sub);
  lines.push(`Token Checks (${report.tokenChecks.length}):`);
  if (report.tokenChecks.length === 0) {
    lines.push('  (none supplied)');
  } else {
    for (const c of report.tokenChecks) {
      const loc = c.foundIn.length > 0 ? ` -> ${c.foundIn.join(', ')}` : '';
      lines.push(`  [${c.status.padEnd(6)}] ${c.token}${loc}`);
    }
  }

  if (report.policy.builtinPatterns) {
    lines.push(sub);
    lines.push(`Built-in PII Pattern Checks (${report.patternChecks.length} matched):`);
    if (report.patternChecks.length === 0) {
      lines.push('  (none matched)');
    } else {
      for (const p of report.patternChecks) {
        lines.push(`  [LEAKED] ${p.id} (${p.label}): ${p.count} match(es) via ${p.engines.join(', ')}`);
      }
    }
  }

  lines.push(sub);
  const meta = report.metadata;
  lines.push('Metadata & Annotations:');
  lines.push(
    `  Sensitive /Info keys : ${
      meta.sensitiveInfoKeyNames.length > 0 ? meta.sensitiveInfoKeyNames.join(', ') : 'None'
    }`
  );
  lines.push(
    `  XMP metadata present : ${meta.xmpPresent ? 'YES' : 'No'}` +
      (meta.xmpTokenLeaks.length > 0 ? ` (token leaks: ${meta.xmpTokenLeaks.join(', ')})` : '')
  );
  lines.push(
    `  Annotations detected : ${meta.annotationCount}` +
      (meta.annotationTokenLeaks.length > 0
        ? ` (token leaks: ${meta.annotationTokenLeaks.join(', ')})`
        : '')
  );

  lines.push(sub);
  const inc = report.incrementalUpdates;
  const att = report.attachments;
  const ocg = report.optionalContentLayers;
  lines.push('Structural Security Checks:');
  lines.push(
    `  Incremental updates  : ${inc.detected ? 'YES' : 'No'} (%%EOF=${inc.eofCount}, startxref=${inc.startxrefCount})`
  );
  lines.push(
    `  Embedded attachments : ${att.detected ? 'YES' : 'No'} (count=${att.count}, names=${att.names.length > 0 ? att.names.join(', ') : 'None'}, pdfdetach=${att.externalPdfdetachStatus})`
  );
  lines.push(
    `  Optional Content OCG : ${ocg.detected ? 'YES' : 'No'}` +
      (ocg.markersFound.length > 0 ? ` (${ocg.markersFound.join(', ')})` : '')
  );

  lines.push(sub);
  const cmp = report.comparisonConfig;
  lines.push('Comparison Config:');
  lines.push(
    `  Unicode normalization: ${cmp.unicodeNormalization} | BiDi/ZW stripped: ${cmp.strippedBidiAndZeroWidthChars ? 'YES' : 'No'} (${cmp.strippedCodePoints.join(', ')}) | homoglyphFolding: ${cmp.confusableHomoglyphFolding ? 'YES' : 'No'} | adjacentRunsJoined: ${cmp.adjacentTextRunsJoined ? 'YES' : 'No'} | toUnicodeCMap: ${cmp.toUnicodeCMapDecoding ? 'YES' : 'No'} | tokensChecked=${cmp.tokensCheckedCount}`
  );

  lines.push(sub);
  lines.push('Limitations:');
  for (const lim of report.limitations) {
    lines.push(`  * ${lim}`);
  }
  lines.push(bar);

  return `${lines.join('\n')}\n`;
}
