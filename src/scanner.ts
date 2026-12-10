import { readdirSync, readFileSync, statSync, lstatSync } from 'node:fs';
import { join, relative, resolve, dirname, basename } from 'node:path';
import { parseLua } from './lua/parse.js';
import { buildUnit, type FileUnit } from './analysis/unit.js';
import { analyze } from './analysis/engine.js';
import { parseManifest, roleFor, type ResourceManifest } from './manifest.js';
import { parseSuppressions, isSuppressed } from './suppress.js';
import { matchGlob } from './glob.js';
import { defaultConfig, DEFAULT_IGNORES, type NetguardConfig } from './config.js';
import { defaultFrameworks, buildFrameworkSet, loadFrameworkFiles, type FrameworkSet } from './frameworks.js';
import type { Finding, ParseWarning, ScanResult, Severity } from './types.js';
import { SEVERITY_ORDER } from './types.js';

export interface ScanOptions {
  config?: NetguardConfig;
  /** Override the framework set (tests). */
  frameworks?: FrameworkSet;
  /** Only run these rules. */
  only?: string[];
}

export interface VirtualFile {
  /** Path relative to the virtual root, forward slashes. */
  path: string;
  source: string;
}

const MANIFEST_NAMES = new Set(['fxmanifest.lua', '__resource.lua']);
const MAX_FILE_BYTES = 4 * 1024 * 1024;
const CONFIDENCE_ORDER = { low: 1, medium: 2, high: 3 } as const;

function toPosix(p: string): string {
  return p.split('\\').join('/');
}

/** Recursively list .lua files under `root`, honouring ignore globs. */
export function collectFiles(root: string, ignore: string[]): string[] {
  const out: string[] = [];
  const patterns = [...DEFAULT_IGNORES, ...ignore];
  const ignored = (rel: string) => patterns.some((g) => matchGlob(rel, g));
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop()!;
    let entries: string[];
    try {
      entries = readdirSync(dir);
    } catch {
      continue;
    }
    for (const name of entries) {
      const full = join(dir, name);
      const rel = toPosix(relative(root, full));
      let st;
      try {
        st = lstatSync(full);
      } catch {
        continue;
      }
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) {
        if (!ignored(rel) && !ignored(rel + '/')) stack.push(full);
      } else if (st.isFile() && name.toLowerCase().endsWith('.lua') && !ignored(rel) && st.size <= MAX_FILE_BYTES) {
        out.push(full);
      }
    }
  }
  return out.sort();
}

/** Scan a directory or a single file on disk. */
export function scanPath(target: string, opts: ScanOptions = {}): ScanResult {
  const abs = resolve(target);
  const st = statSync(abs);
  const root = st.isDirectory() ? abs : dirname(abs);
  const config = opts.config ?? defaultConfig();
  const files = st.isDirectory() ? collectFiles(root, config.ignore) : [abs];
  const vfiles: VirtualFile[] = [];
  for (const f of files) {
    let source: string;
    try {
      source = readFileSync(f, 'utf8');
    } catch {
      continue;
    }
    vfiles.push({ path: toPosix(relative(root, f)), source });
  }
  // A single file scan still benefits from a sibling manifest.
  if (!st.isDirectory()) {
    for (const m of MANIFEST_NAMES) {
      try {
        vfiles.push({ path: m, source: readFileSync(join(root, m), 'utf8') });
      } catch {
        /* none */
      }
    }
  }
  const result = scanSources(vfiles, { ...opts, config });
  result.root = root;
  return result;
}

/** Scan in-memory files (used by scanPath and the tests). */
export function scanSources(files: VirtualFile[], opts: ScanOptions = {}): ScanResult {
  const started = Date.now();
  const config = opts.config ?? defaultConfig();
  const fw =
    opts.frameworks ?? (config.frameworks.length ? buildFrameworkSet(loadFrameworkFiles(config.frameworks)) : defaultFrameworks());

  const manifests: ResourceManifest[] = [];
  for (const f of files) {
    if (MANIFEST_NAMES.has(basename(f.path).toLowerCase())) {
      const dir = f.path.includes('/') ? f.path.slice(0, f.path.lastIndexOf('/')) : '';
      manifests.push(parseManifest(dir, f.source));
    }
  }

  const warnings: ParseWarning[] = [];
  const units: FileUnit[] = [];
  const suppressions = new Map<string, ReturnType<typeof parseSuppressions>>();
  let scanned = 0;
  for (const f of files) {
    if (MANIFEST_NAMES.has(basename(f.path).toLowerCase())) continue;
    scanned++;
    const res = parseLua(f.source);
    if (!res.ok) {
      warnings.push({ file: f.path, line: res.line, column: res.column, message: res.message.replace(/^\[\d+:\d+\]\s*/, '') });
      continue;
    }
    const role = roleFor(f.path, manifests, f.source);
    units.push(buildUnit(f.path, f.source, res.code, res.ast, role.server, role.client));
    suppressions.set(f.path, parseSuppressions(f.source));
  }

  let findings: Finding[] = [];
  let netHandlers = 0;
  let callbackHandlers = 0;
  try {
    const res = analyze(units, fw);
    findings = res.findings;
    netHandlers = res.handlers.filter((h) => h.kind === 'net').length;
    callbackHandlers = res.handlers.filter((h) => h.kind === 'callback').length;
  } catch (e) {
    warnings.push({ file: '<analysis>', line: 1, column: 1, message: `internal analysis error: ${(e as Error).message}` });
  }

  // Rule selection, severity overrides, confidence filter, suppressions.
  let suppressed = 0;
  const kept: Finding[] = [];
  for (const f of findings) {
    if (opts.only && !opts.only.includes(f.ruleId)) continue;
    const setting = config.rules[f.ruleId];
    if (setting === 'off') continue;
    if (setting) f.severity = setting as Severity;
    if (CONFIDENCE_ORDER[f.confidence] < CONFIDENCE_ORDER[config.minConfidence]) continue;
    const s = suppressions.get(f.file);
    if (s && isSuppressed(s, f.ruleId, f.line, f.handlerLine)) {
      suppressed++;
      continue;
    }
    kept.push(f);
  }

  // Deduplicate identical findings (same rule + location).
  const seen = new Set<string>();
  const unique = kept.filter((f) => {
    const k = `${f.ruleId}|${f.file}|${f.line}|${f.column}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });

  unique.sort(
    (a, b) =>
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
      a.file.localeCompare(b.file) ||
      a.line - b.line ||
      a.ruleId.localeCompare(b.ruleId),
  );

  return {
    root: '.',
    findings: unique,
    warnings,
    stats: {
      filesScanned: scanned,
      filesParsed: units.length,
      serverFiles: units.filter((u) => u.isServer).length,
      clientFiles: units.filter((u) => u.isClient).length,
      netHandlers,
      callbackHandlers,
      suppressed,
      durationMs: Date.now() - started,
    },
  };
}

export function shouldFail(result: ScanResult, failOn: NetguardConfig['failOn']): boolean {
  if (failOn === 'none') return false;
  return result.findings.some((f) => SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[failOn]);
}
