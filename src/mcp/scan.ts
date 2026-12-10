/**
 * Pure (transport independent) implementation of the MCP tools. Everything here only reads files; nothing is
 * written to disk, no scanned code is executed and no network access happens.
 */
import { existsSync, statSync } from 'node:fs';
import { resolve, extname } from 'node:path';
import { scanPath, scanSources, type VirtualFile } from '../scanner.js';
import { loadConfig } from '../config.js';
import { RULES, RULES_BY_ID } from '../rules.js';
import { RULE_EXAMPLES } from '../rule-examples.js';
import { SEVERITY_ORDER, type Finding, type ScanResult, type Severity, type Confidence } from '../types.js';

export const MAX_FINDINGS = 50;
export const MAX_RELATED = 10;
export const MAX_PARSE_ERRORS = 20;
const MAX_SNIPPET = 200;

export type Side = 'server' | 'client' | 'shared';

export interface Location {
  file: string;
  line: number;
  column: number;
}

export interface McpFinding {
  rule: string;
  ruleName: string;
  severity: Severity;
  confidence: Confidence;
  file: string;
  line: number;
  column: number;
  endLine: number;
  endColumn: number;
  event?: string;
  message: string;
  fix: string;
  snippet: string;
  /** NG004: the client TriggerServerEvent / callback call (same as file/line/column). */
  clientTrigger?: Location;
  /** NG004: the server findings the client call reaches. */
  linkedServerFindings?: Array<Location & { message: string }>;
  /** NG001/NG002/NG005/NG006: client calls (NG004) that reach this handler. */
  triggeredFromClient?: Location[];
}

export interface ScanReport {
  verdict: 'fail' | 'review' | 'pass';
  summary: string;
  root: string;
  counts: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    returned: number;
    truncated: boolean;
    hiddenBelowMinSeverity: number;
    suppressed: number;
  };
  stats: {
    filesScanned: number;
    filesParsed: number;
    serverFiles: number;
    clientFiles: number;
    netHandlers: number;
    callbackHandlers: number;
  };
  findings: McpFinding[];
  parseErrors: Array<Location & { message: string }>;
}

/** Thrown for problems the calling agent should fix (bad path, empty code, ...). Reported as a tool error. */
export class ToolInputError extends Error {}

function clip(s: string, n: number): string {
  const one = s.replace(/\s+/g, ' ').trim();
  return one.length > n ? one.slice(0, n - 1) + '…' : one;
}

function locKey(file: string, line: number, column: number): string {
  return `${file}:${line}:${column}`;
}

/** Convert a scan result into the capped, LLM-friendly report. */
export function buildReport(result: ScanResult, opts: { minSeverity?: Severity; root: string; rename?: (f: string) => string }): ScanReport {
  const rename = opts.rename ?? ((f: string) => f);
  const min = SEVERITY_ORDER[opts.minSeverity ?? 'low'];
  const visible = result.findings.filter((f) => SEVERITY_ORDER[f.severity] >= min);

  // Reverse NG004 links: server finding location -> client trigger locations.
  const triggers = new Map<string, Location[]>();
  for (const f of result.findings) {
    if (f.ruleId !== 'NG004') continue;
    for (const r of f.related ?? []) {
      const k = locKey(r.file, r.line, r.column);
      const list = triggers.get(k) ?? [];
      list.push({ file: rename(f.file), line: f.line, column: f.column });
      triggers.set(k, list);
    }
  }

  const findings: McpFinding[] = visible.slice(0, MAX_FINDINGS).map((f: Finding) => {
    const out: McpFinding = {
      rule: f.ruleId,
      ruleName: RULES_BY_ID[f.ruleId]?.name ?? f.ruleId,
      severity: f.severity,
      confidence: f.confidence,
      file: rename(f.file),
      line: f.line,
      column: f.column,
      endLine: f.endLine,
      endColumn: f.endColumn,
      message: f.message,
      fix: f.fix,
      snippet: clip(f.snippet ?? '', MAX_SNIPPET),
    };
    if (f.event) out.event = f.event;
    if (f.ruleId === 'NG004') {
      out.clientTrigger = { file: out.file, line: f.line, column: f.column };
      out.linkedServerFindings = (f.related ?? [])
        .slice(0, MAX_RELATED)
        .map((r) => ({ file: rename(r.file), line: r.line, column: r.column, message: r.message }));
    } else {
      const t = triggers.get(locKey(f.file, f.line, f.column));
      if (t?.length) out.triggeredFromClient = t.slice(0, MAX_RELATED);
    }
    return out;
  });

  const count = (s: Severity) => visible.filter((f) => f.severity === s).length;
  const counts = {
    total: visible.length,
    critical: count('critical'),
    high: count('high'),
    medium: count('medium'),
    low: count('low'),
    returned: findings.length,
    truncated: visible.length > findings.length,
    hiddenBelowMinSeverity: result.findings.length - visible.length,
    suppressed: result.stats.suppressed,
  };
  const verdict: ScanReport['verdict'] = counts.critical + counts.high > 0 ? 'fail' : counts.total > 0 ? 'review' : 'pass';
  const parseErrors = result.warnings
    .slice(0, MAX_PARSE_ERRORS)
    .map((w) => ({ file: rename(w.file), line: w.line, column: w.column, message: w.message }));
  const s = result.stats;
  const stats = {
    filesScanned: s.filesScanned,
    filesParsed: s.filesParsed,
    serverFiles: s.serverFiles,
    clientFiles: s.clientFiles,
    netHandlers: s.netHandlers,
    callbackHandlers: s.callbackHandlers,
  };

  const parts = (['critical', 'high', 'medium', 'low'] as const).filter((k) => counts[k] > 0).map((k) => `${counts[k]} ${k}`);
  let summary =
    counts.total === 0
      ? `No findings`
      : `${counts.total} finding${counts.total === 1 ? '' : 's'} (${parts.join(', ')})`;
  summary +=
    ` — scanned ${s.filesScanned} Lua file${s.filesScanned === 1 ? '' : 's'} (${s.serverFiles} server, ${s.clientFiles} client), ` +
    `${s.netHandlers} net event handler${s.netHandlers === 1 ? '' : 's'}, ${s.callbackHandlers} callback${s.callbackHandlers === 1 ? '' : 's'}.`;
  if (verdict === 'fail') summary += ' Fix the critical/high findings before handing this code to the user.';
  else if (verdict === 'review') summary += ' Review the medium/low findings; they may be acceptable.';
  if (counts.hiddenBelowMinSeverity) summary += ` ${counts.hiddenBelowMinSeverity} finding(s) below minSeverity hidden.`;
  if (counts.truncated) summary += ` Only the first ${findings.length} (most severe) are listed.`;
  if (result.warnings.length) summary += ` ${result.warnings.length} file(s) could not be parsed and were skipped.`;

  return { verdict, summary, root: opts.root, counts, stats, findings, parseErrors };
}

/** Human-readable text for the tool result `content`. Carries the same information as the structured report. */
export function reportText(r: ScanReport): string {
  const lines: string[] = [`netguard: ${r.summary}`, `root: ${r.root}`];
  r.findings.forEach((f, i) => {
    lines.push('');
    lines.push(`${i + 1}. [${f.severity.toUpperCase()}] ${f.rule} ${f.ruleName} at ${f.file}:${f.line}:${f.column} (confidence ${f.confidence})`);
    lines.push(`   ${f.message}`);
    if (f.snippet) lines.push(`   code: ${f.snippet}`);
    for (const l of f.linkedServerFindings ?? []) lines.push(`   linked server finding: ${l.file}:${l.line} ${clip(l.message, 240)}`);
    for (const t of f.triggeredFromClient ?? []) lines.push(`   reached from client trigger: ${t.file}:${t.line}:${t.column}`);
    lines.push(`   fix: ${f.fix}`);
  });
  if (r.counts.truncated) {
    lines.push('');
    lines.push(`(${r.counts.total - r.counts.returned} more finding(s) not shown — narrow the scan with minSeverity, rules, or a smaller path.)`);
  }
  if (r.parseErrors.length) {
    lines.push('');
    lines.push('Parse errors (these files were NOT analysed):');
    for (const p of r.parseErrors) lines.push(`  ${p.file}:${p.line}:${p.column} ${p.message}`);
  }
  if (r.verdict === 'pass') {
    lines.push('');
    lines.push('netguard is a heuristic static analyser: no findings is not proof the code is safe.');
  }
  return lines.join('\n');
}

export interface ScanSecurityInput {
  path: string;
  minSeverity?: Severity;
  rules?: string[];
}

/** Scan a file or folder on disk. Relative paths resolve against `cwd` (the MCP server's working directory). */
export function scanSecurity(input: ScanSecurityInput, cwd: string = process.cwd()): ScanReport {
  const raw = (input.path ?? '').trim();
  if (!raw) throw new ToolInputError('`path` is empty. Pass the FiveM resource folder or a .lua file (absolute path preferred).');
  const abs = resolve(cwd, raw);
  if (!existsSync(abs)) {
    throw new ToolInputError(`Path not found: ${abs} (resolved from "${raw}" against the server working directory ${cwd}). Pass an absolute path.`);
  }
  const st = statSync(abs);
  if (st.isFile() && extname(abs).toLowerCase() !== '.lua') {
    throw new ToolInputError(`Not a Lua file: ${abs}. Pass a .lua file or a resource folder.`);
  }
  if (!st.isFile() && !st.isDirectory()) throw new ToolInputError(`Not a file or directory: ${abs}`);
  const rules = normaliseRules(input.rules);
  let config;
  try {
    config = loadConfig(abs).config;
  } catch (e) {
    throw new ToolInputError(`Invalid netguard config: ${(e as Error).message}`);
  }
  const result = scanPath(abs, { config, only: rules });
  return buildReport(result, { minSeverity: input.minSeverity, root: result.root });
}

function normaliseRules(rules?: string[]): string[] | undefined {
  if (!rules || rules.length === 0) return undefined;
  const ids = rules.map((r) => r.trim().toUpperCase()).filter(Boolean);
  for (const id of ids) {
    if (!RULES_BY_ID[id]) throw new ToolInputError(`Unknown rule "${id}". Valid rules: ${RULES.map((r) => r.id).join(', ')}.`);
  }
  return ids.length ? ids : undefined;
}

export interface ScanCodeInput {
  code: string;
  side: Side;
  filename?: string;
  clientCode?: string;
  clientFilename?: string;
}

const MANIFEST_KEY: Record<Side, string> = { server: 'server_script', client: 'client_script', shared: 'shared_script' };
const CODE_PATH = 'netguard_snippet_code.lua';
const CLIENT_PATH = 'netguard_snippet_client.lua';

function displayName(name: string | undefined, fallback: string): string {
  const n = (name ?? '').trim().replace(/\\/g, '/');
  return n || fallback;
}

/** Scan an in-memory Lua snippet (and optionally the client code that triggers it). */
export function scanCode(input: ScanCodeInput): ScanReport {
  if (typeof input.code !== 'string' || input.code.trim() === '') {
    throw new ToolInputError('`code` is empty. Pass the Lua source you want to check.');
  }
  const codeName = displayName(input.filename, `${input.side}.lua`);
  let clientName = displayName(input.clientFilename, 'client.lua');
  if (clientName === codeName) clientName = `client_${clientName.split('/').pop()}`;

  // A virtual fxmanifest pins the role of each snippet so path/content heuristics cannot guess wrong.
  const manifest = [`fx_version 'cerulean'`, `game 'gta5'`, `${MANIFEST_KEY[input.side]} '${CODE_PATH}'`];
  const files: VirtualFile[] = [{ path: CODE_PATH, source: input.code }];
  const hasClient = typeof input.clientCode === 'string' && input.clientCode.trim() !== '';
  if (hasClient) {
    manifest.push(`client_script '${CLIENT_PATH}'`);
    files.push({ path: CLIENT_PATH, source: input.clientCode! });
  }
  files.push({ path: 'fxmanifest.lua', source: manifest.join('\n') + '\n' });

  const result = scanSources(files);
  const rename = (f: string) => (f === CODE_PATH ? codeName : f === CLIENT_PATH ? clientName : f);

  const codeError = result.warnings.find((w) => w.file === CODE_PATH);
  if (codeError) {
    throw new ToolInputError(
      `Lua parse error in ${codeName} at line ${codeError.line}, column ${codeError.column}: ${codeError.message}. ` +
        'netguard could not analyse this code; fix the syntax and call scan_code again.',
    );
  }
  return buildReport(result, { root: '(in-memory snippet)', rename });
}

export interface RuleInfo {
  id: string;
  name: string;
  title: string;
  defaultSeverity: Severity;
  description: string;
  fix: string;
  example: {
    side: 'server' | 'client';
    vulnerable: string;
    safe: string;
    serverContext?: { vulnerable: string; safe: string };
  };
}

export function listRules(): RuleInfo[] {
  return RULES.map((r) => {
    const ex = RULE_EXAMPLES[r.id];
    return {
      id: r.id,
      name: r.name,
      title: r.title,
      defaultSeverity: r.defaultSeverity,
      description: r.description,
      fix: r.fix,
      example: { side: ex.side, vulnerable: ex.vulnerable, safe: ex.safe, ...(ex.serverContext ? { serverContext: ex.serverContext } : {}) },
    };
  });
}

export function rulesText(rules: RuleInfo[]): string {
  const out: string[] = [];
  for (const r of rules) {
    out.push(`${r.id} ${r.name} (default severity: ${r.defaultSeverity})`);
    out.push(`  ${r.title}. ${r.description}`);
    out.push(`  fix: ${r.fix}`);
    if (r.example.serverContext) {
      out.push('  vulnerable server handler:', indent(r.example.serverContext.vulnerable));
      out.push(`  vulnerable (${r.example.side}):`, indent(r.example.vulnerable));
      out.push('  safe server handler:', indent(r.example.serverContext.safe));
      out.push(`  safe (${r.example.side}):`, indent(r.example.safe));
    } else {
      out.push(`  vulnerable (${r.example.side}):`, indent(r.example.vulnerable));
      out.push(`  safe (${r.example.side}):`, indent(r.example.safe));
    }
    out.push('');
  }
  return out.join('\n').trimEnd();
}

function indent(s: string): string {
  return s
    .split('\n')
    .map((l) => '    ' + l)
    .join('\n');
}
