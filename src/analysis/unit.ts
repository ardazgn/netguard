import { walk, exprPath, stringValue, type LuaNode } from '../lua/ast.js';

/** A parsed Lua file plus the bits of context the rules need. */
export interface FileUnit {
  /** Path relative to the scan root, forward slashes. */
  rel: string;
  source: string;
  /** Preprocessed (plain Lua) code; AST ranges refer to this text. */
  code: string;
  lines: string[];
  ast: LuaNode;
  isServer: boolean;
  isClient: boolean;
  /** File-level string constants: local EVENT = 'shop:buy'. */
  constants: Map<string, string>;
  /** Function definitions by dotted path (local function buy / function Shop.buy / Shop.buy = function). */
  functions: Map<string, LuaNode>;
}

export function buildUnit(rel: string, source: string, code: string, ast: LuaNode, isServer: boolean, isClient: boolean): FileUnit {
  const unit: FileUnit = {
    rel,
    source,
    code,
    lines: source.split(/\r?\n/),
    ast,
    isServer,
    isClient,
    constants: new Map(),
    functions: new Map(),
  };
  // Top-level string constants.
  for (const st of ast.body ?? []) {
    if (st.type === 'LocalStatement' || st.type === 'AssignmentStatement') {
      st.variables.forEach((v: LuaNode, i: number) => {
        const p = exprPath(v);
        const val = constString(st.init?.[i], unit.constants);
        if (p && val !== null) unit.constants.set(p, val);
      });
    }
  }
  walk(ast, (node) => {
    if (node.type === 'FunctionDeclaration' && node.identifier) {
      const p = exprPath(node.identifier);
      if (p) unit.functions.set(p, node);
    } else if (node.type === 'LocalStatement' || node.type === 'AssignmentStatement') {
      node.variables.forEach((v: LuaNode, i: number) => {
        const init = node.init?.[i];
        if (init?.type === 'FunctionDeclaration') {
          const p = exprPath(v);
          if (p) unit.functions.set(p, init);
        }
      });
    }
  });
  return unit;
}

/** Evaluate a string expression made of literals, known constants and `..`. */
export function constString(node: LuaNode | undefined, constants: Map<string, string>): string | null {
  if (!node) return null;
  const lit = stringValue(node);
  if (lit !== null) return lit;
  if (node.type === 'Identifier' || node.type === 'MemberExpression') {
    const p = exprPath(node);
    if (p && constants.has(p)) return constants.get(p)!;
    return null;
  }
  if (node.type === 'BinaryExpression' && node.operator === '..') {
    const l = constString(node.left, constants);
    const r = constString(node.right, constants);
    if (l !== null && r !== null) return l + r;
  }
  return null;
}

export interface EventName {
  /** Stable key used to match registrations, handlers and triggers. */
  key: string;
  /** Human readable name. */
  display: string;
}

export function eventName(node: LuaNode | undefined, unit: FileUnit): EventName | null {
  if (!node) return null;
  const s = constString(node, unit.constants);
  if (s !== null) return { key: 'lit:' + s, display: s };
  if (!node.range) return null;
  const text = unit.code.slice(node.range[0], node.range[1]);
  return { key: 'expr:' + text.replace(/\s+/g, '').replace(/"/g, "'"), display: text.replace(/\s+/g, ' ') };
}

export function snippetAt(unit: FileUnit, line: number): string {
  const raw = unit.lines[line - 1] ?? '';
  const t = raw.trim();
  return t.length > 200 ? t.slice(0, 197) + '...' : t;
}
