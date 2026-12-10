/**
 * A small, forgiving Lua/CfxLua tokenizer. It is only used by the preprocessor
 * to locate CfxLua syntax extensions outside of strings and comments, so it
 * never throws: unknown characters become single-character "op" tokens.
 */

export type TokenKind =
  | 'name'
  | 'number'
  | 'string'
  | 'longstring'
  | 'backtick'
  | 'comment'
  | 'ccomment'
  | 'op'
  | 'ws';

export interface Token {
  kind: TokenKind;
  value: string;
  start: number; // inclusive offset
  end: number; // exclusive offset
}

const OPS = [
  // longest first
  '<<=', '>>=', '...', '..=',
  '==', '~=', '!=', '<=', '>=', '<<', '>>', '//', '::', '..',
  '+=', '-=', '*=', '/=', '%=', '^=', '&=', '|=',
];

function isNameStart(c: string): boolean {
  return /[A-Za-z_]/.test(c);
}
function isNameChar(c: string): boolean {
  return /[A-Za-z0-9_]/.test(c);
}

/** Returns the level of a long bracket starting at `i` (`[[` → 0, `[==[` → 2) or -1. */
function longBracketLevel(src: string, i: number): number {
  if (src[i] !== '[') return -1;
  let j = i + 1;
  let level = 0;
  while (src[j] === '=') {
    level++;
    j++;
  }
  return src[j] === '[' ? level : -1;
}

function findLongClose(src: string, from: number, level: number): number {
  const close = ']' + '='.repeat(level) + ']';
  const idx = src.indexOf(close, from);
  return idx === -1 ? src.length : idx + close.length;
}

export function tokenize(src: string): Token[] {
  const tokens: Token[] = [];
  let i = 0;
  const n = src.length;
  const push = (kind: TokenKind, start: number, end: number) => {
    tokens.push({ kind, value: src.slice(start, end), start, end });
  };

  while (i < n) {
    const c = src[i];
    const start = i;

    // whitespace
    if (c === ' ' || c === '\t' || c === '\r' || c === '\n' || c === '\f' || c === '\v') {
      while (i < n && /[ \t\r\n\f\v]/.test(src[i])) i++;
      push('ws', start, i);
      continue;
    }

    // shebang on first line
    if (i === 0 && c === '#' && src[1] === '!') {
      while (i < n && src[i] !== '\n') i++;
      push('comment', start, i);
      continue;
    }

    // Lua comments
    if (c === '-' && src[i + 1] === '-') {
      const lvl = longBracketLevel(src, i + 2);
      if (lvl >= 0) {
        i = findLongClose(src, i + 2 + lvl + 2, lvl);
      } else {
        while (i < n && src[i] !== '\n') i++;
      }
      push('comment', start, i);
      continue;
    }

    // CfxLua C-style comments
    if (c === '/' && src[i + 1] === '*') {
      const idx = src.indexOf('*/', i + 2);
      i = idx === -1 ? n : idx + 2;
      push('ccomment', start, i);
      continue;
    }

    // long strings
    if (c === '[') {
      const lvl = longBracketLevel(src, i);
      if (lvl >= 0) {
        i = findLongClose(src, i + lvl + 2, lvl);
        push('longstring', start, i);
        continue;
      }
    }

    // quoted strings
    if (c === '"' || c === "'") {
      i++;
      while (i < n) {
        const d = src[i];
        if (d === '\\') {
          i += 2;
          continue;
        }
        if (d === c) {
          i++;
          break;
        }
        if (d === '\n') break; // unterminated; let the parser complain
        i++;
      }
      push('string', start, Math.min(i, n));
      continue;
    }

    // backtick hash literal
    if (c === '`') {
      i++;
      while (i < n && src[i] !== '`' && src[i] !== '\n') i++;
      if (src[i] === '`') i++;
      push('backtick', start, i);
      continue;
    }

    // numbers
    if (/[0-9]/.test(c) || (c === '.' && /[0-9]/.test(src[i + 1] ?? ''))) {
      if (c === '0' && (src[i + 1] === 'x' || src[i + 1] === 'X')) {
        i += 2;
        while (i < n && /[0-9a-fA-F.]/.test(src[i])) i++;
        if (src[i] === 'p' || src[i] === 'P') {
          i++;
          if (src[i] === '+' || src[i] === '-') i++;
          while (i < n && /[0-9]/.test(src[i])) i++;
        }
      } else {
        while (i < n && /[0-9.]/.test(src[i])) i++;
        if (src[i] === 'e' || src[i] === 'E') {
          i++;
          if (src[i] === '+' || src[i] === '-') i++;
          while (i < n && /[0-9]/.test(src[i])) i++;
        }
      }
      push('number', start, i);
      continue;
    }

    if (isNameStart(c)) {
      while (i < n && isNameChar(src[i])) i++;
      push('name', start, i);
      continue;
    }

    // operators
    let matched = false;
    for (const op of OPS) {
      if (src.startsWith(op, i)) {
        i += op.length;
        push('op', start, i);
        matched = true;
        break;
      }
    }
    if (matched) continue;

    // any other single char (including non-ASCII bytes outside strings)
    i++;
    push('op', start, i);
  }
  return tokens;
}
