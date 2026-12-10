/** Loose typing for luaparse AST nodes plus small helpers. */

export interface Loc {
  start: { line: number; column: number };
  end: { line: number; column: number };
}

export interface LuaNode {
  type: string;
  loc?: Loc;
  range?: [number, number];
  // luaparse nodes carry many different fields; keep this permissive.
  [key: string]: any;
}

export function isNode(x: unknown): x is LuaNode {
  return !!x && typeof x === 'object' && typeof (x as LuaNode).type === 'string';
}

const SKIP_KEYS = new Set(['loc', 'range', 'type', 'raw', 'isLocal', 'indexer', 'operator']);

/** Child nodes in source order. */
export function children(node: LuaNode): LuaNode[] {
  const out: LuaNode[] = [];
  for (const key of Object.keys(node)) {
    if (SKIP_KEYS.has(key)) continue;
    const v = node[key];
    if (Array.isArray(v)) {
      for (const c of v) if (isNode(c)) out.push(c);
    } else if (isNode(v)) {
      out.push(v);
    }
  }
  out.sort((a, b) => (a.range?.[0] ?? 0) - (b.range?.[0] ?? 0));
  return out;
}

/**
 * Depth-first walk. Return `false` from the visitor to skip a node's children.
 */
export function walk(
  node: LuaNode,
  visit: (node: LuaNode, parent: LuaNode | null) => boolean | void,
  parent: LuaNode | null = null,
): void {
  if (visit(node, parent) === false) return;
  for (const c of children(node)) walk(c, visit, node);
}

export function isFunction(node: LuaNode): boolean {
  return node.type === 'FunctionDeclaration';
}

export function isCall(node: LuaNode): boolean {
  return node.type === 'CallExpression' || node.type === 'StringCallExpression' || node.type === 'TableCallExpression';
}

/** Normalised argument list for all three call node types. */
export function callArgs(node: LuaNode): LuaNode[] {
  if (node.type === 'CallExpression') return node.arguments ?? [];
  if (node.type === 'StringCallExpression') return node.argument ? [node.argument] : [];
  if (node.type === 'TableCallExpression') return node.arguments ? [node.arguments] : [];
  return [];
}

/** Decode a luaparse StringLiteral (luaparse leaves `value` null unless asked otherwise). */
export function decodeStringRaw(raw: string): string {
  if (raw.startsWith('[')) {
    const m = /^\[(=*)\[\n?([\s\S]*)\]\1\]$/.exec(raw);
    return m ? m[2] : raw;
  }
  const q = raw[0];
  let body = raw.slice(1, raw.endsWith(q) && raw.length > 1 ? -1 : undefined);
  body = body.replace(/\\(\d{1,3}|x[0-9a-fA-F]{2}|z\s*|u\{[0-9a-fA-F]+\}|.|\n)/g, (_m, e: string) => {
    if (/^\d/.test(e)) return String.fromCharCode(parseInt(e, 10));
    if (e[0] === 'x') return String.fromCharCode(parseInt(e.slice(1), 16));
    if (e[0] === 'z') return '';
    if (e[0] === 'u') return String.fromCodePoint(parseInt(e.slice(2, -1), 16));
    switch (e) {
      case 'n':
        return '\n';
      case 't':
        return '\t';
      case 'r':
        return '\r';
      case 'a':
        return '\x07';
      case 'b':
        return '\b';
      case 'f':
        return '\f';
      case 'v':
        return '\v';
      case '\n':
        return '\n';
      default:
        return e;
    }
  });
  return body;
}

export function stringValue(node: LuaNode | undefined): string | null {
  if (!node) return null;
  if (node.type === 'StringLiteral') return decodeStringRaw(node.raw as string);
  if (node.type === 'BinaryExpression' && node.operator === '..') {
    const l = stringValue(node.left);
    const r = stringValue(node.right);
    if (l !== null && r !== null) return l + r;
  }
  return null;
}

/**
 * Dotted path of a callee / member expression, e.g. `xPlayer.addMoney`,
 * `exports.ox_inventory.AddItem`, `ESX.GetPlayerFromId().addMoney`.
 * Method calls (`a:b`) are normalised to `a.b`. Returns null for anything else.
 */
export function exprPath(node: LuaNode | undefined): string | null {
  if (!node) return null;
  switch (node.type) {
    case 'Identifier':
      return node.name as string;
    case 'MemberExpression': {
      const base = exprPath(node.base);
      return base === null ? null : `${base}.${node.identifier.name}`;
    }
    case 'IndexExpression': {
      const base = exprPath(node.base);
      const key = stringValue(node.index);
      if (base === null) return null;
      return key !== null ? `${base}.${key}` : `${base}[]`;
    }
    case 'CallExpression':
    case 'StringCallExpression':
    case 'TableCallExpression': {
      const base = exprPath(node.base);
      return base === null ? null : `${base}()`;
    }
    default:
      return null;
  }
}

/** Root identifier of a member/index/call chain (`data` for `data.amount`). */
export function rootIdentifier(node: LuaNode | undefined): string | null {
  let n = node;
  while (n) {
    if (n.type === 'Identifier') return n.name as string;
    if (n.type === 'MemberExpression' || n.type === 'IndexExpression') n = n.base;
    else return null;
  }
  return null;
}

/** Convert a framework pattern like `*.Functions.AddMoney` to a RegExp. */
export function patternToRegExp(pattern: string): RegExp {
  const esc = pattern
    .split('*')
    .map((s) => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&'))
    .join('.+');
  return new RegExp(`^${esc}$`);
}

export function lineOf(node: LuaNode): number {
  return node.loc?.start.line ?? 1;
}
export function columnOf(node: LuaNode): number {
  return (node.loc?.start.column ?? 0) + 1;
}
