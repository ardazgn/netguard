import { existsSync, readFileSync, statSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import type { Severity } from './types.js';
import { RULES_BY_ID } from './rules.js';

export type RuleSetting = 'off' | Severity;

export interface NetguardConfig {
  /** Glob patterns (relative to the scan root) to skip. */
  ignore: string[];
  /** Per-rule override: "off" or a severity. */
  rules: Record<string, RuleSetting>;
  /** Extra framework definition files (JSON), relative to the config file. */
  frameworks: string[];
  /** Exit with code 1 when a finding at or above this severity exists ("none" to never fail). */
  failOn: Severity | 'none';
  /** Hide findings below this confidence. */
  minConfidence: 'low' | 'medium' | 'high';
}

export const CONFIG_FILES = ['netguard.config.json', '.netguard.json', '.netguardrc.json', '.netguardrc'];

export const DEFAULT_IGNORES = ['**/node_modules/**', '**/.git/**', '**/.github/**', '**/*.min.lua'];

export function defaultConfig(): NetguardConfig {
  return { ignore: [], rules: {}, frameworks: [], failOn: 'high', minConfidence: 'low' };
}

const SEVERITIES = ['critical', 'high', 'medium', 'low'];

export function validateConfig(raw: unknown, origin: string): NetguardConfig {
  const cfg = defaultConfig();
  if (!raw || typeof raw !== 'object') throw new Error(`${origin}: config must be a JSON object`);
  const r = raw as Record<string, unknown>;
  if (r.ignore !== undefined) {
    if (!Array.isArray(r.ignore) || !r.ignore.every((x) => typeof x === 'string')) throw new Error(`${origin}: "ignore" must be an array of glob strings`);
    cfg.ignore = r.ignore as string[];
  }
  if (r.rules !== undefined) {
    if (typeof r.rules !== 'object' || r.rules === null) throw new Error(`${origin}: "rules" must be an object`);
    for (const [id, v] of Object.entries(r.rules as Record<string, unknown>)) {
      if (!RULES_BY_ID[id]) throw new Error(`${origin}: unknown rule id "${id}"`);
      if (v !== 'off' && !SEVERITIES.includes(String(v))) throw new Error(`${origin}: rule ${id} must be "off" or one of ${SEVERITIES.join(', ')}`);
      cfg.rules[id] = v as RuleSetting;
    }
  }
  if (r.frameworks !== undefined) {
    if (!Array.isArray(r.frameworks)) throw new Error(`${origin}: "frameworks" must be an array of file paths`);
    cfg.frameworks = r.frameworks as string[];
  }
  if (r.failOn !== undefined) {
    if (r.failOn !== 'none' && !SEVERITIES.includes(String(r.failOn))) throw new Error(`${origin}: "failOn" must be "none" or a severity`);
    cfg.failOn = r.failOn as NetguardConfig['failOn'];
  }
  if (r.minConfidence !== undefined) {
    if (!['low', 'medium', 'high'].includes(String(r.minConfidence))) throw new Error(`${origin}: "minConfidence" must be low, medium or high`);
    cfg.minConfidence = r.minConfidence as NetguardConfig['minConfidence'];
  }
  return cfg;
}

/** Load an explicit config file, or look for one in `root`. */
export function loadConfig(root: string, explicit?: string): { config: NetguardConfig; path: string | null } {
  let path: string | null = null;
  if (explicit) {
    path = resolve(explicit);
    if (!existsSync(path)) throw new Error(`config file not found: ${explicit}`);
  } else {
    const base = existsSync(root) && statSync(root).isDirectory() ? root : dirname(root);
    for (const name of CONFIG_FILES) {
      const p = join(base, name);
      if (existsSync(p)) {
        path = p;
        break;
      }
    }
  }
  if (!path) return { config: defaultConfig(), path: null };
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'));
  } catch (e) {
    throw new Error(`${path}: invalid JSON (${(e as Error).message})`);
  }
  const config = validateConfig(raw, path);
  config.frameworks = config.frameworks.map((f) => resolve(dirname(path!), f));
  return { config, path };
}
