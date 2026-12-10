/**
 * Inline suppression comments:
 *   -- netguard-ignore            (all rules, this line or the next line)
 *   -- netguard-ignore NG001 NG003
 *   -- netguard-ignore-file NG003 (anywhere in the file)
 * C-style comments work too: /* netguard-ignore NG001 *\/
 */
export interface Suppressions {
  /** line → set of rule ids ('*' = all) */
  lines: Map<number, Set<string>>;
  file: Set<string>;
}

const RE = /netguard-ignore(-file)?\b([^\r\n]*)/;

export function parseSuppressions(source: string): Suppressions {
  const lines = new Map<number, Set<string>>();
  const file = new Set<string>();
  const all = source.split(/\r?\n/);
  for (let i = 0; i < all.length; i++) {
    const text = all[i];
    if (!text.includes('netguard-ignore')) continue;
    // Only inside a comment.
    const idx = text.indexOf('netguard-ignore');
    const before = text.slice(0, idx);
    if (!before.includes('--') && !before.includes('/*')) continue;
    const m = RE.exec(text.slice(idx));
    if (!m) continue;
    const ids = (m[2].match(/NG\d{3}/gi) ?? []).map((s) => s.toUpperCase());
    const set = ids.length ? new Set(ids) : new Set(['*']);
    if (m[1]) {
      for (const id of set) file.add(id);
    } else {
      lines.set(i + 1, set);
    }
  }
  return { lines, file };
}

function hit(set: Set<string> | undefined, ruleId: string): boolean {
  return !!set && (set.has('*') || set.has(ruleId));
}

/**
 * A finding is suppressed by a comment on its own line, the line above it,
 * or (for handler-level findings) on/above the handler registration line.
 */
export function isSuppressed(s: Suppressions, ruleId: string, line: number, handlerLine?: number): boolean {
  if (hit(s.file, ruleId)) return true;
  if (hit(s.lines.get(line), ruleId) || hit(s.lines.get(line - 1), ruleId)) return true;
  if (handlerLine !== undefined && (hit(s.lines.get(handlerLine), ruleId) || hit(s.lines.get(handlerLine - 1), ruleId))) return true;
  return false;
}
