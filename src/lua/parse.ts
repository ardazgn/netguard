import luaparse from 'luaparse';
import { preprocess } from './preprocess.js';
import type { LuaNode } from './ast.js';

export interface ParseOk {
  ok: true;
  ast: LuaNode;
  /** The preprocessed code that was parsed (AST ranges refer to it). */
  code: string;
  rewrites: string[];
}
export interface ParseFail {
  ok: false;
  message: string;
  line: number;
  column: number;
}
export type ParseResult = ParseOk | ParseFail;

const OPTIONS = {
  luaVersion: '5.3' as const,
  locations: true,
  ranges: true,
  comments: false,
  scope: false,
};

/** Parse CfxLua source. Never throws. */
export function parseLua(source: string): ParseResult {
  let code = source;
  let rewrites: string[] = [];
  // Strip a UTF-8 BOM without shifting line numbers.
  if (code.charCodeAt(0) === 0xfeff) code = ' ' + code.slice(1);
  try {
    const pre = preprocess(code);
    code = pre.code;
    rewrites = pre.rewrites;
  } catch (e) {
    // Preprocessing is best effort; fall back to raw source.
    rewrites = [];
  }
  try {
    const ast = (luaparse as unknown as { parse: (c: string, o: object) => LuaNode }).parse(code, OPTIONS);
    return { ok: true, ast, code, rewrites };
  } catch (e) {
    const err = e as { message?: string; line?: number; column?: number };
    return {
      ok: false,
      message: String(err.message ?? e),
      line: typeof err.line === 'number' ? err.line : 1,
      column: typeof err.column === 'number' ? err.column + 1 : 1,
    };
  }
}
