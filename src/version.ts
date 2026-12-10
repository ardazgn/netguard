import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

let cached: string | null = null;

export function version(): string {
  if (cached) return cached;
  try {
    const pkg = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'package.json');
    cached = String(JSON.parse(readFileSync(pkg, 'utf8')).version ?? '0.0.0');
  } catch {
    cached = '0.0.0';
  }
  return cached;
}

export const INFORMATION_URI = 'https://github.com/ardazgn/netguard';
