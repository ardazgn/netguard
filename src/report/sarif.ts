import { createHash } from 'node:crypto';
import type { ScanResult, Severity } from '../types.js';
import { RULES } from '../rules.js';
import { version, INFORMATION_URI } from '../version.js';

/** GitHub code scanning reads `security-severity` (0-10) to bucket alerts. */
const SECURITY_SEVERITY: Record<Severity, string> = { critical: '9.5', high: '8.0', medium: '5.5', low: '3.0' };
const LEVEL: Record<Severity, 'error' | 'warning' | 'note'> = { critical: 'error', high: 'error', medium: 'warning', low: 'note' };

export interface SarifOptions {
  /** Prefix prepended to every file path (e.g. the scanned sub-directory relative to the repository root). */
  uriPrefix?: string;
}

let prefix = '';
function encodeUri(file: string): string {
  const full = prefix ? prefix.replace(/\/+$/, '') + '/' + file : file;
  return full.split('/').map(encodeURIComponent).join('/');
}

export function buildSarif(result: ScanResult, opts: SarifOptions = {}): object {
  prefix = (opts.uriPrefix ?? '').replace(/\\/g, '/').replace(/^\.(\/|$)/, '');
  const rules = RULES.map((r) => ({
    id: r.id,
    name: r.name,
    shortDescription: { text: r.title },
    fullDescription: { text: r.description },
    help: { text: `${r.description}\n\nFix: ${r.fix}`, markdown: `${r.description}\n\n**Fix:** ${r.fix}` },
    helpUri: `${INFORMATION_URI}#${r.id.toLowerCase()}`,
    defaultConfiguration: { level: LEVEL[r.defaultSeverity] },
    properties: {
      tags: r.tags,
      precision: r.id === 'NG003' ? 'low' : r.id === 'NG002' || r.id === 'NG004' ? 'medium' : 'high',
      'security-severity': SECURITY_SEVERITY[r.defaultSeverity],
      'problem.severity': LEVEL[r.defaultSeverity] === 'note' ? 'recommendation' : LEVEL[r.defaultSeverity],
    },
  }));
  const ruleIndex = new Map(RULES.map((r, i) => [r.id, i]));

  const results = result.findings.map((f) => {
    const fp = createHash('sha256').update(`${f.ruleId}|${f.file}|${f.snippet}|${f.event ?? ''}`).digest('hex').slice(0, 32);
    return {
      ruleId: f.ruleId,
      ruleIndex: ruleIndex.get(f.ruleId) ?? 0,
      level: LEVEL[f.severity],
      message: { text: `${f.message}\nFix: ${f.fix}` },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: encodeUri(f.file), uriBaseId: '%SRCROOT%' },
            region: {
              startLine: f.line,
              startColumn: f.column,
              endLine: Math.max(f.endLine, f.line),
              endColumn: f.endLine === f.line ? Math.max(f.endColumn, f.column + 1) : f.endColumn,
              snippet: { text: f.snippet },
            },
          },
        },
      ],
      ...(f.related?.length
        ? {
            relatedLocations: f.related.map((r, i) => ({
              id: i + 1,
              physicalLocation: {
                artifactLocation: { uri: encodeUri(r.file), uriBaseId: '%SRCROOT%' },
                region: { startLine: r.line, startColumn: r.column },
              },
              message: { text: r.message },
            })),
          }
        : {}),
      partialFingerprints: { 'netguard/v1': fp },
      properties: {
        severity: f.severity,
        confidence: f.confidence,
        'security-severity': SECURITY_SEVERITY[f.severity],
        ...(f.event ? { event: f.event } : {}),
      },
    };
  });

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'netguard',
            version: version(),
            semanticVersion: version(),
            informationUri: INFORMATION_URI,
            rules,
          },
        },
        results,
        invocations: [
          {
            executionSuccessful: true,
            toolExecutionNotifications: result.warnings.map((w) => ({
              level: 'warning',
              message: { text: `Parse error, file skipped: ${w.message}` },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: encodeUri(w.file), uriBaseId: '%SRCROOT%' },
                    region: { startLine: Math.max(1, w.line) },
                  },
                },
              ],
            })),
          },
        ],
      },
    ],
  };
}

export function formatSarif(result: ScanResult, opts: SarifOptions = {}): string {
  return JSON.stringify(buildSarif(result, opts), null, 2) + '\n';
}
