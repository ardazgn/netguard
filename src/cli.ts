#!/usr/bin/env node
import { writeFileSync, existsSync, readFileSync } from 'node:fs';
import { relative, resolve, join, isAbsolute } from 'node:path';
import { scanPath, shouldFail } from './scanner.js';
import { loadConfig, type NetguardConfig } from './config.js';
import { formatPretty } from './report/pretty.js';
import { formatJson } from './report/json.js';
import { formatSarif } from './report/sarif.js';
import { RULES } from './rules.js';
import { version } from './version.js';
import type { ScanResult, Severity } from './types.js';

const HELP = `netguard ${version()} — static security scanner for FiveM Lua resources

Usage:
  netguard [options] [path ...]        (default path: .)
  netguard mcp                         Start an MCP server on stdio for AI coding agents

Options:
  -f, --format <pretty|json|sarif>    Output format (default: pretty)
  -o, --output <file>                 Write the report to a file instead of stdout
  -c, --config <file>                 Config file (default: netguard.config.json / .netguard.json in the scan root)
      --fail-on <severity|none>       Exit 1 when a finding of this severity or higher exists (default: high)
      --rules <ids>                   Only run these rules, comma separated (e.g. NG001,NG005)
      --min-confidence <low|medium|high>  Hide findings below this confidence (default: low)
      --no-color                      Disable ANSI colors
      --list-rules                    Print the rule table and exit
  -v, --version                       Print version
  -h, --help                          Show this help

Exit codes: 0 = no finding at/above --fail-on, 1 = findings at/above --fail-on, 2 = usage or runtime error.
Suppress a finding with a Lua comment on the same or previous line:  -- netguard-ignore NG001`;

interface Args {
  paths: string[];
  format: 'pretty' | 'json' | 'sarif';
  output?: string;
  config?: string;
  failOn?: NetguardConfig['failOn'];
  rules?: string[];
  minConfidence?: NetguardConfig['minConfidence'];
  color: boolean;
  listRules: boolean;
}

class UsageError extends Error {}

function parseArgs(argv: string[]): Args | 'help' | 'version' {
  const a: Args = { paths: [], format: 'pretty', color: !process.env.NO_COLOR && !!process.stdout.isTTY, listRules: false };
  for (let i = 0; i < argv.length; i++) {
    let arg = argv[i];
    let inline: string | undefined;
    if (arg.startsWith('--') && arg.includes('=')) {
      inline = arg.slice(arg.indexOf('=') + 1);
      arg = arg.slice(0, arg.indexOf('='));
    }
    const value = () => {
      if (inline !== undefined) return inline;
      const v = argv[++i];
      if (v === undefined) throw new UsageError(`missing value for ${arg}`);
      return v;
    };
    switch (arg) {
      case '-h':
      case '--help':
        return 'help';
      case '-v':
      case '--version':
        return 'version';
      case '-f':
      case '--format': {
        const v = value();
        if (!['pretty', 'json', 'sarif'].includes(v)) throw new UsageError(`unknown format "${v}"`);
        a.format = v as Args['format'];
        break;
      }
      case '-o':
      case '--output':
        a.output = value();
        break;
      case '-c':
      case '--config':
        a.config = value();
        break;
      case '--fail-on': {
        const v = value();
        if (!['critical', 'high', 'medium', 'low', 'none'].includes(v)) throw new UsageError(`invalid --fail-on "${v}"`);
        a.failOn = v as Args['failOn'];
        break;
      }
      case '--rules': {
        const ids = value()
          .split(',')
          .map((s) => s.trim().toUpperCase())
          .filter(Boolean);
        for (const id of ids) if (!RULES.some((r) => r.id === id)) throw new UsageError(`unknown rule "${id}"`);
        a.rules = ids;
        break;
      }
      case '--min-confidence': {
        const v = value();
        if (!['low', 'medium', 'high'].includes(v)) throw new UsageError(`invalid --min-confidence "${v}"`);
        a.minConfidence = v as Args['minConfidence'];
        break;
      }
      case '--no-color':
        a.color = false;
        break;
      case '--color':
        a.color = true;
        break;
      case '--list-rules':
        a.listRules = true;
        break;
      default:
        if (arg.startsWith('-') && arg !== '-') throw new UsageError(`unknown option ${arg}`);
        a.paths.push(arg);
    }
  }
  if (a.paths.length === 0) a.paths.push('.');
  return a;
}

function listRules(): string {
  const rows = RULES.map((r) => `${r.id}  ${r.defaultSeverity.padEnd(8)}  ${r.title}`);
  return rows.join('\n') + '\n';
}

function merge(results: ScanResult[], roots: string[]): ScanResult {
  if (results.length === 1) return results[0];
  const cwd = process.cwd();
  const out: ScanResult = {
    root: cwd,
    findings: [],
    warnings: [],
    stats: { filesScanned: 0, filesParsed: 0, serverFiles: 0, clientFiles: 0, netHandlers: 0, callbackHandlers: 0, suppressed: 0, durationMs: 0 },
  };
  results.forEach((r, i) => {
    const prefix = relative(cwd, roots[i]).split('\\').join('/');
    const fix = (p: string) => (prefix ? `${prefix}/${p}` : p);
    for (const f of r.findings) {
      out.findings.push({ ...f, file: fix(f.file), related: f.related?.map((x) => ({ ...x, file: fix(x.file) })) });
    }
    for (const w of r.warnings) out.warnings.push({ ...w, file: fix(w.file) });
    for (const k of Object.keys(out.stats) as Array<keyof ScanResult['stats']>) out.stats[k] += r.stats[k];
  });
  return out;
}

function main(argv: string[]): number {
  let args: ReturnType<typeof parseArgs>;
  try {
    args = parseArgs(argv);
  } catch (e) {
    process.stderr.write(`netguard: ${(e as Error).message}\nRun "netguard --help" for usage.\n`);
    return 2;
  }
  if (args === 'help') {
    process.stdout.write(HELP + '\n');
    return 0;
  }
  if (args === 'version') {
    process.stdout.write(version() + '\n');
    return 0;
  }
  if (args.listRules) {
    process.stdout.write(listRules());
    return 0;
  }

  const results: ScanResult[] = [];
  const roots: string[] = [];
  let failOn: NetguardConfig['failOn'] = 'high';
  for (const p of args.paths) {
    const abs = resolve(p);
    if (!existsSync(abs)) {
      process.stderr.write(`netguard: path not found: ${p}\n`);
      return 2;
    }
    let config: NetguardConfig;
    try {
      config = loadConfig(abs, args.config).config;
    } catch (e) {
      process.stderr.write(`netguard: ${(e as Error).message}\n`);
      return 2;
    }
    if (args.failOn) config.failOn = args.failOn;
    if (args.minConfidence) config.minConfidence = args.minConfidence;
    failOn = config.failOn;
    const r = scanPath(abs, { config, only: args.rules });
    results.push(r);
    roots.push(r.root);
  }
  const result = merge(results, roots);

  let text: string;
  if (args.format === 'json') {
    text = formatJson(result);
  } else if (args.format === 'sarif') {
    // Make URIs relative to the current directory (normally the repository root in CI).
    const rel = relative(process.cwd(), result.root).split('\\').join('/');
    const uriPrefix = rel && !rel.startsWith('..') && !isAbsolute(rel) ? rel : '';
    text = formatSarif(result, { uriPrefix });
  } else {
    const sources = new Map<string, string[]>();
    for (const f of result.findings) {
      if (sources.has(f.file)) continue;
      try {
        const base = results.length === 1 ? result.root : process.cwd();
        sources.set(f.file, readFileSync(join(base, f.file), 'utf8').split(/\r?\n/));
      } catch {
        /* snippet fallback */
      }
    }
    text = formatPretty(result, { color: args.output ? false : args.color, sources });
  }

  if (args.output) {
    writeFileSync(args.output, text);
    if (args.format !== 'pretty') {
      const counts = result.findings.reduce<Record<Severity, number>>(
        (m, f) => ((m[f.severity] += 1), m),
        { critical: 0, high: 0, medium: 0, low: 0 },
      );
      process.stderr.write(
        `netguard: ${result.findings.length} finding(s) (${counts.critical} critical, ${counts.high} high, ${counts.medium} medium, ${counts.low} low) written to ${args.output}\n`,
      );
    }
  } else {
    process.stdout.write(text);
  }
  return shouldFail(result, failOn) ? 1 : 0;
}

const argv = process.argv.slice(2);
if (argv[0] === 'mcp') {
  if (argv.length > 1) {
    const extra = argv.slice(1);
    if (extra.includes('-h') || extra.includes('--help')) {
      process.stdout.write('Usage: netguard mcp\n\nStarts a Model Context Protocol server on stdin/stdout (tools: scan_security, scan_code, list_rules).\nTo scan a folder named "mcp" use: netguard ./mcp\n');
    } else {
      process.stderr.write(`netguard: "netguard mcp" takes no arguments (got ${extra.join(' ')})\n`);
      process.exitCode = 2;
    }
  } else {
    import('./mcp/server.js')
      .then((m) => m.runStdioServer())
      .catch((e) => {
        process.stderr.write(`netguard: failed to start MCP server: ${(e as Error).stack ?? e}\n`);
        process.exit(2);
      });
  }
} else {
  try {
    process.exitCode = main(argv);
  } catch (e) {
    process.stderr.write(`netguard: internal error: ${(e as Error).stack ?? e}\n`);
    process.exitCode = 2;
  }
}
