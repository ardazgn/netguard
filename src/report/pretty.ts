import type { Finding, ScanResult, Severity } from '../types.js';
import { RULES_BY_ID } from '../rules.js';

const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  magenta: '\x1b[35m',
  cyan: '\x1b[36m',
  gray: '\x1b[90m',
  bgRed: '\x1b[41m',
};

export interface PrettyOptions {
  color: boolean;
  /** Lines of source context around each finding (needs `sources`). */
  sources?: Map<string, string[]>;
  showWarnings?: boolean;
}

function paint(on: boolean, codes: string, s: string): string {
  return on ? codes + s + ANSI.reset : s;
}

const SEV_STYLE: Record<Severity, string> = {
  critical: ANSI.bold + ANSI.bgRed,
  high: ANSI.bold + ANSI.red,
  medium: ANSI.bold + ANSI.yellow,
  low: ANSI.bold + ANSI.blue,
};

function formatFinding(f: Finding, o: PrettyOptions): string {
  const c = o.color;
  const sev = paint(c, SEV_STYLE[f.severity], ` ${f.severity.toUpperCase()} `);
  const loc = paint(c, ANSI.bold, `${f.file}:${f.line}:${f.column}`);
  const rule = paint(c, ANSI.magenta, `${f.ruleId} ${RULES_BY_ID[f.ruleId]?.name ?? ''}`);
  const conf = paint(c, ANSI.gray, `confidence: ${f.confidence}`);
  const lines: string[] = [];
  lines.push(`${sev} ${loc}  ${rule}  ${conf}`);
  lines.push(`  ${f.message}`);
  const src = o.sources?.get(f.file);
  if (src) {
    const from = Math.max(1, f.line - 1);
    const to = Math.min(src.length, f.line + 1);
    const width = String(to).length;
    for (let n = from; n <= to; n++) {
      const text = (src[n - 1] ?? '').replace(/\t/g, '  ');
      const shown = text.length > 160 ? text.slice(0, 157) + '...' : text;
      const gutter = `${n === f.line ? '>' : ' '} ${String(n).padStart(width)} | `;
      lines.push(n === f.line ? paint(c, ANSI.bold, '  ' + gutter + shown) : paint(c, ANSI.gray, '  ' + gutter) + paint(c, ANSI.dim, shown));
    }
  } else if (f.snippet) {
    lines.push(paint(c, ANSI.gray, `  > ${f.line} | `) + f.snippet);
  }
  for (const r of f.related ?? []) {
    const msg = r.message.length > 140 ? r.message.slice(0, 137) + '...' : r.message;
    lines.push(paint(c, ANSI.cyan, `  ↳ ${r.file}:${r.line}`) + paint(c, ANSI.gray, `  ${msg}`));
  }
  lines.push(paint(c, ANSI.green, '  fix: ') + f.fix);
  return lines.join('\n');
}

function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? '' : 's'}`;
}

export function formatPretty(result: ScanResult, o: PrettyOptions): string {
  const c = o.color;
  const out: string[] = [];
  out.push(paint(c, ANSI.bold, 'netguard') + paint(c, ANSI.gray, ` — scanned ${plural(result.stats.filesScanned, 'Lua file')} (${result.stats.serverFiles} server, ${result.stats.clientFiles} client), ${plural(result.stats.netHandlers, 'net event handler')}, ${plural(result.stats.callbackHandlers, 'callback')}`));
  out.push('');
  for (const f of result.findings) {
    out.push(formatFinding(f, o));
    out.push('');
  }
  if (o.showWarnings !== false && result.warnings.length) {
    out.push(paint(c, ANSI.yellow, `${result.warnings.length} file(s) could not be parsed and were skipped:`));
    for (const w of result.warnings.slice(0, 20)) out.push(paint(c, ANSI.gray, `  ${w.file}:${w.line}:${w.column}  ${w.message}`));
    if (result.warnings.length > 20) out.push(paint(c, ANSI.gray, `  ... and ${result.warnings.length - 20} more`));
    out.push('');
  }
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of result.findings) counts[f.severity]++;
  if (result.findings.length === 0) {
    out.push(paint(c, ANSI.green + ANSI.bold, '✔ No issues found.') + (result.stats.suppressed ? paint(c, ANSI.gray, ` (${result.stats.suppressed} suppressed)`) : ''));
  } else {
    const parts = (['critical', 'high', 'medium', 'low'] as Severity[])
      .filter((s) => counts[s] > 0)
      .map((s) => paint(c, SEV_STYLE[s], `${counts[s]} ${s}`));
    out.push(
      paint(c, ANSI.bold, `✖ ${result.findings.length} finding${result.findings.length === 1 ? '' : 's'}: `) +
        parts.join(', ') +
        (result.stats.suppressed ? paint(c, ANSI.gray, ` (${result.stats.suppressed} suppressed)`) : ''),
    );
  }
  return out.join('\n') + '\n';
}
