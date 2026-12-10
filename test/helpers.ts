import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { scanPath, scanSources, type VirtualFile } from '../src/scanner.js';
import type { Finding, ScanResult } from '../src/types.js';

export const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), 'fixtures');

export function scanFixture(rule: string, kind: 'vulnerable' | 'safe'): ScanResult {
  return scanPath(join(FIXTURES, rule, kind));
}

export function byRule(result: ScanResult, rule: string): Finding[] {
  return result.findings.filter((f) => f.ruleId === rule);
}

/** Scan a single in-memory server file. */
export function scanServer(source: string, extra: VirtualFile[] = []): ScanResult {
  return scanSources([{ path: 'server/main.lua', source }, ...extra]);
}

export function summary(result: ScanResult): string[] {
  return result.findings.map((f) => `${f.ruleId}@${f.file}:${f.line}`);
}
