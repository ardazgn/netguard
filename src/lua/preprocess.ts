/**
 * CfxLua → plain Lua 5.3 source rewriting.
 *
 * FiveM's Lua runtime (CfxLua, based on Lua 5.4) adds syntax that standard
 * parsers reject. We rewrite those constructs into equivalent (or, for analysis
 * purposes, close enough) Lua 5.3 code while preserving line numbers exactly.
 * Column positions are preserved for every rewrite except compound assignment,
 * which inserts a copy of the assignment target on the same line.
 *
 * Handled extensions:
 *   - compound assignment     a += 1, a.b -= c, t[k] *= 2, s ..= "x", <<=, >>=, &=, |=, ^=, %=, /=
 *   - backtick hash literals  `WEAPON_PISTOL`         → "WEAPON_PISTOL"
 *   - safe navigation         a?.b  a?[k]  a?:m()      → a .b  a [k]  a :m()
 *   - in-unpacking            local a, b in t          → local a, b =  t
 *   - C-style comments        /* ... *\/               → blanked (newlines kept)
 *   - Lua 5.4 attributes      local x <const> = 1      → local x         = 1
 *   - inequality alias        a != b                   → a ~= b
 *   - set constructors        { .a, .b }               → {  a,  b }
 */

import { tokenize, type Token } from './lexer.js';

export interface PreprocessResult {
  code: string;
  /** Extensions that were rewritten (for diagnostics / tests). */
  rewrites: string[];
}

const COMPOUND_OPS: Record<string, string> = {
  '+=': '+',
  '-=': '-',
  '*=': '*',
  '/=': '/',
  '%=': '%',
  '^=': '^',
  '..=': '..',
  '<<=': '<<',
  '>>=': '>>',
  '&=': '&',
  '|=': '|',
};

function blank(text: string): string {
  return text.replace(/[^\r\n]/g, ' ');
}

export function preprocess(src: string): PreprocessResult {
  const tokens = tokenize(src);
  const rewrites = new Set<string>();
  // Replacement text per token index. Default: original text.
  const out: string[] = tokens.map((t) => t.value);
  // Indices of significant (non-trivia) tokens.
  const sig: number[] = [];
  tokens.forEach((t, i) => {
    if (t.kind !== 'ws' && t.kind !== 'comment' && t.kind !== 'ccomment') sig.push(i);
  });
  const sigPos = new Map<number, number>(); // token index → position in sig
  sig.forEach((ti, p) => sigPos.set(ti, p));

  const tok = (p: number): Token | undefined => (p >= 0 && p < sig.length ? tokens[sig[p]] : undefined);
  const isOp = (p: number, v: string) => {
    const t = tok(p);
    return !!t && t.kind === 'op' && t.value === v;
  };

  for (let ti = 0; ti < tokens.length; ti++) {
    const t = tokens[ti];
    if (t.kind === 'ccomment') {
      out[ti] = blank(t.value);
      rewrites.add('c-comment');
      continue;
    }
    if (t.kind === 'backtick') {
      const inner = t.value.replace(/^`|`$/g, '');
      if (!/["\\]/.test(inner) && t.value.endsWith('`') && t.value.length >= 2) {
        out[ti] = '"' + inner + '"';
      } else {
        out[ti] = '0'.padEnd(t.value.length, ' ');
      }
      rewrites.add('backtick');
      continue;
    }
  }

  for (let p = 0; p < sig.length; p++) {
    const ti = sig[p];
    const t = tokens[ti];
    if (t.kind !== 'op' && t.kind !== 'name') continue;

    // safe navigation: `?` followed by . [ : (
    if (t.kind === 'op' && t.value === '?') {
      const next = tokens[ti + 1];
      if (next && next.kind === 'op' && ['.', '[', ':', '('].includes(next.value)) {
        out[ti] = ' ';
        rewrites.add('safe-navigation');
      }
      continue;
    }

    if (t.kind === 'op' && t.value === '!=') {
      out[ti] = '~=';
      rewrites.add('not-equal');
      continue;
    }

    // set constructor: `{ .a` or `, .a` inside braces
    if (t.kind === 'op' && t.value === '.') {
      const prev = tok(p - 1);
      const next = tok(p + 1);
      if (
        prev &&
        prev.kind === 'op' &&
        (prev.value === '{' || prev.value === ',' || prev.value === ';') &&
        next &&
        next.kind === 'name' &&
        insideBraces(p)
      ) {
        out[ti] = ' ';
        rewrites.add('set-constructor');
      }
      continue;
    }

    // Lua 5.4 attributes: local x <const>, y <close> = ...
    if (t.kind === 'op' && t.value === '<') {
      const name = tok(p + 1);
      if (name && name.kind === 'name' && (name.value === 'const' || name.value === 'close') && isOp(p + 2, '>')) {
        if (inLocalNameList(p - 1)) {
          out[ti] = ' ';
          out[sig[p + 1]] = blank(name.value);
          out[sig[p + 2]] = ' ';
          rewrites.add('attribute');
        }
      }
      continue;
    }

    // in-unpacking: local a, b in t
    if (t.kind === 'name' && t.value === 'in') {
      if (inLocalNameList(p - 1)) {
        out[ti] = '= ';
        rewrites.add('in-unpacking');
      }
      continue;
    }

    // compound assignment
    if (t.kind === 'op' && COMPOUND_OPS[t.value]) {
      const lhsStart = findLhsStart(p - 1);
      if (lhsStart !== -1) {
        // Use the already-rewritten text of the target (e.g. safe navigation removed),
        // without comments, and flattened onto one line so line numbers are kept.
        let lhsText = '';
        for (let k = sig[lhsStart]; k <= sig[p - 1]; k++) {
          const kind = tokens[k].kind;
          lhsText += kind === 'comment' || kind === 'ccomment' ? ' ' : out[k];
        }
        lhsText = lhsText.replace(/[\r\n]+/g, ' ');
        out[ti] = '= ' + lhsText + ' ' + COMPOUND_OPS[t.value];
        rewrites.add('compound-assignment');
      }
      continue;
    }
  }

  return { code: out.join(''), rewrites: [...rewrites] };

  /** Walk backwards from sig position `p` over a suffixed expression; return its first sig position. */
  function findLhsStart(p: number): number {
    let start = -1;
    let q = p;
    while (q >= 0) {
      const t = tok(q)!;
      if (t.kind === 'name') {
        if (KEYWORDS.has(t.value)) return start;
        start = q;
        if (isOp(q - 1, '.') || isOp(q - 1, ':')) {
          q = q - 2;
          continue;
        }
        return start;
      }
      if (t.kind === 'op' && (t.value === ']' || t.value === ')')) {
        const open = matchOpen(q);
        if (open === -1) return -1;
        start = open;
        const before = tok(open - 1);
        if (
          before &&
          ((before.kind === 'name' && !KEYWORDS.has(before.value)) ||
            (before.kind === 'op' && (before.value === ']' || before.value === ')')) ||
            before.kind === 'string')
        ) {
          q = open - 1;
          continue;
        }
        return start;
      }
      if (t.kind === 'string' && start !== -1) {
        // f"x" call syntax as part of prefix: treat like a call arg
        start = q;
        q = q - 1;
        continue;
      }
      return start;
    }
    return start;
  }

  function matchOpen(q: number): number {
    const close = tok(q)!.value;
    const open = close === ']' ? '[' : '(';
    let depth = 0;
    for (let k = q; k >= 0; k--) {
      const t = tok(k)!;
      if (t.kind !== 'op') continue;
      if (t.value === close) depth++;
      else if (t.value === open) {
        depth--;
        if (depth === 0) return k;
      }
    }
    return -1;
  }

  /** True when sig position `p` ends a `local name [, name]*` list (possibly with attributes). */
  function inLocalNameList(p: number): boolean {
    let q = p;
    for (;;) {
      // skip attribute already seen: name <const>
      if (isOp(q, '>') && tok(q - 1)?.kind === 'name' && isOp(q - 2, '<')) q -= 3;
      const t = tok(q);
      if (!t || t.kind !== 'name' || KEYWORDS.has(t.value)) return false;
      const prev = tok(q - 1);
      if (!prev) return false;
      if (prev.kind === 'name' && prev.value === 'local') return true;
      if (prev.kind === 'op' && prev.value === ',') {
        q -= 2;
        continue;
      }
      return false;
    }
  }

  function insideBraces(p: number): boolean {
    let depth = 0;
    for (let k = p - 1; k >= 0; k--) {
      const t = tok(k)!;
      if (t.kind !== 'op') continue;
      if (t.value === '}' || t.value === ')' || t.value === ']') depth++;
      else if (t.value === '{' || t.value === '(' || t.value === '[') {
        if (depth === 0) return t.value === '{';
        depth--;
      }
    }
    return false;
  }
}

const KEYWORDS = new Set([
  'and', 'break', 'do', 'else', 'elseif', 'end', 'false', 'for', 'function', 'goto', 'if', 'in',
  'local', 'nil', 'not', 'or', 'repeat', 'return', 'then', 'true', 'until', 'while',
]);
