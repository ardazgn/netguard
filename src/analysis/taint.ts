/**
 * Intra-function taint analysis for a single handler.
 *
 * Sources:  handler parameters that are sent by the client (and `...`).
 * Flow:     local/global assignments, multiple assignment, generic-for
 *           iteration, field access on tainted tables, arithmetic/concat,
 *           "transparent" builtins (tonumber, string.*, :lower() ...).
 * Not flow: `source` (set by the runtime), results of arbitrary function calls,
 *           lookups into server tables with a tainted key (Config.Items[item]).
 * Validation: comparisons against a server-side bound or value, equality
 *           against a constant, and table lookups keyed by the value mark that
 *           value as validated (heuristic, flow-insensitive).
 *
 * The analysis is deliberately flow-insensitive and name-based: a variable is
 * tainted if any of its definitions in the handler is tainted.
 */
import { walk, exprPath, callArgs, isCall, type LuaNode } from '../lua/ast.js';
import type { FrameworkSet } from '../frameworks.js';

const ARITH_OPS = new Set(['+', '-', '*', '/', '//', '%', '^', '..', '&', '|', '~', '<<', '>>']);
const REL_OPS = new Set(['<', '<=', '>', '>=']);
const EQ_OPS = new Set(['==', '~=']);
const GETTER = /^(get|search|find|has|can|check|valid|verify|is)/i;
const NUMERIC_SANITIZERS = /^(tonumber|math\.(floor|ceil|tointeger|abs|round|min|max)|ESX\.Math\.Round|lib\.math\.round)$/;

type Origins = Set<number>;
const EMPTY: Origins = new Set();

export interface TaintOptions {
  /** Treat number conversions as sanitizing (used for SQL injection). */
  numericSafe?: boolean;
}

export class FunctionTaint {
  readonly fn: LuaNode;
  readonly fw: FrameworkSet;
  /** param name → client payload position */
  readonly paramOrigin = new Map<string, number>();
  readonly varargOrigin: number | null;
  readonly sourceAliases = new Set<string>(['source']);
  private readonly defs = new Map<string, LuaNode[]>();
  private readonly validated = new Set<string>();
  private readonly memo = new Map<string, Origins>();
  private readonly visiting = new Set<string>();
  /** Nodes that are assignment targets (writes, not reads). */
  private readonly targets = new Set<LuaNode>();
  /**
   * Variables overwritten at the top level of the handler with a value that is
   * not client-controlled (amount = getValidCount(amount)). Reads after that
   * offset only see later definitions.
   */
  private readonly killedAt = new Map<string, number>();

  constructor(fn: LuaNode, fw: FrameworkSet, clientParamsFrom: number, sourceParam?: number) {
    this.fn = fn;
    this.fw = fw;
    const params: LuaNode[] = fn.parameters ?? [];
    let varargAt: number | null = null;
    params.forEach((p, i) => {
      if (p.type === 'Identifier') {
        if (i >= clientParamsFrom) this.paramOrigin.set(p.name, i - clientParamsFrom);
        if (sourceParam !== undefined && i === sourceParam) this.sourceAliases.add(p.name);
      } else if (p.type === 'VarargLiteral' && i >= clientParamsFrom) {
        varargAt = i - clientParamsFrom;
      }
    });
    this.varargOrigin = varargAt;
    this.collectDefs();
    this.collectSourceAliases();
    this.collectKills();
    this.collectValidation();
  }

  private collectKills() {
    for (const st of this.fn.body ?? []) {
      if (st.type !== 'AssignmentStatement' && st.type !== 'LocalStatement') continue;
      const vars: LuaNode[] = st.variables ?? [];
      const init: LuaNode[] = st.init ?? [];
      vars.forEach((v, i) => {
        if (v.type !== 'Identifier' || this.killedAt.has(v.name)) return;
        const value = init[i];
        if (!value || !st.range) return;
        const wasTainted = this.paramOrigin.has(v.name) || (this.defs.get(v.name) ?? []).some((d) => d.range && d.range[0] < st.range[0]);
        if (!wasTainted) return;
        if (this.origins(value).size === 0) this.killedAt.set(v.name, st.range[1]);
      });
    }
    this.memo.clear();
  }

  // ---------------------------------------------------------------- defs

  private addDef(key: string | null, value: LuaNode | undefined) {
    if (!key || !value) return;
    const list = this.defs.get(key);
    if (list) list.push(value);
    else this.defs.set(key, [value]);
  }

  private collectDefs() {
    walk(this.fn, (node) => {
      if (node === this.fn) return;
      switch (node.type) {
        case 'LocalStatement':
        case 'AssignmentStatement': {
          const vars: LuaNode[] = node.variables ?? [];
          const init: LuaNode[] = node.init ?? [];
          vars.forEach((v, i) => {
            this.targets.add(v);
            const value = i < init.length ? init[i] : init.length && isMulti(init[init.length - 1]) ? init[init.length - 1] : undefined;
            this.addDef(exprPath(v), value);
          });
          break;
        }
        case 'ForGenericStatement': {
          for (const v of node.variables ?? []) {
            for (const it of node.iterators ?? []) this.addDef(exprPath(v), it);
          }
          break;
        }
        case 'FunctionDeclaration': {
          if (node.identifier) this.targets.add(node.identifier);
          break;
        }
      }
    });
  }

  private collectSourceAliases() {
    // local src = source / local _source = source (and chains of those)
    let changed = true;
    while (changed) {
      changed = false;
      for (const [name, values] of this.defs) {
        if (this.sourceAliases.has(name)) continue;
        if (
          values.length > 0 &&
          values.every((v) => {
            if (v.type === 'Identifier') return this.sourceAliases.has(v.name);
            if (isCall(v) && exprPath(v.base) === 'tonumber') {
              const a = callArgs(v)[0];
              return a?.type === 'Identifier' && this.sourceAliases.has(a.name);
            }
            return false;
          })
        ) {
          this.sourceAliases.add(name);
          changed = true;
        }
      }
    }
  }

  // ---------------------------------------------------------------- taint

  /** Client payload positions that flow into `expr`. Empty set = not client-controlled. */
  origins(expr: LuaNode | undefined, opts: TaintOptions = {}): Origins {
    if (!expr) return EMPTY;
    switch (expr.type) {
      case 'Identifier': {
        const k = this.killedAt.get(expr.name);
        return this.nameOrigins(expr.name, opts, false, k !== undefined && (expr.range?.[0] ?? 0) >= k ? k : undefined);
      }
      case 'VarargLiteral':
        return this.varargOrigin === null ? EMPTY : new Set([this.varargOrigin]);
      case 'MemberExpression':
      case 'IndexExpression': {
        const out = new Set(this.origins(expr.base, opts));
        const p = exprPath(expr);
        if (p && p !== exprPath(expr.base)) for (const o of this.nameOrigins(p, opts, true)) out.add(o);
        return out;
      }
      case 'CallExpression':
      case 'StringCallExpression':
      case 'TableCallExpression': {
        const path = exprPath(expr.base);
        if (!path) return EMPTY;
        const args = callArgs(expr);
        if (expr.base.type === 'MemberExpression' && expr.base.indexer === ':') args.unshift(expr.base.base);
        if (opts.numericSafe && NUMERIC_SANITIZERS.test(path)) return EMPTY;
        if (this.fw.sanitizers.test(path)) {
          if (args.some((a) => this.origins(a, opts).size === 0)) return EMPTY;
        } else if (!this.fw.transparent.test(path)) {
          return EMPTY;
        }
        return union(args.map((a) => this.origins(a, opts)));
      }
      case 'BinaryExpression':
        if (!ARITH_OPS.has(expr.operator)) return EMPTY;
        if (opts.numericSafe && expr.operator !== '..') return EMPTY;
        return union([this.origins(expr.left, opts), this.origins(expr.right, opts)]);
      case 'LogicalExpression':
        return union([this.origins(expr.left, opts), this.origins(expr.right, opts)]);
      case 'UnaryExpression':
        if (expr.operator === 'not') return EMPTY;
        if (opts.numericSafe) return EMPTY;
        return this.origins(expr.argument, opts);
      case 'TableConstructorExpression':
        return union((expr.fields ?? []).map((f: LuaNode) => this.origins(f.value, opts)));
      default:
        return EMPTY;
    }
  }

  private nameOrigins(name: string, opts: TaintOptions, defsOnly = false, killedAfter?: number): Origins {
    if (this.sourceAliases.has(name)) return EMPTY;
    const memoKey = (opts.numericSafe ? 'n:' : 't:') + name + (defsOnly ? ':d' : '') + (killedAfter !== undefined ? ':k' : '');
    const cached = this.memo.get(memoKey);
    if (cached) return cached;
    if (this.visiting.has(memoKey)) return EMPTY;
    this.visiting.add(memoKey);
    const out = new Set<number>();
    if (!defsOnly && killedAfter === undefined) {
      const p = this.paramOrigin.get(name);
      if (p !== undefined) out.add(p);
    }
    for (const d of this.defs.get(name) ?? []) {
      if (killedAfter !== undefined && (d.range?.[0] ?? 0) < killedAfter) continue;
      for (const o of this.origins(d, opts)) out.add(o);
    }
    this.visiting.delete(memoKey);
    this.memo.set(memoKey, out);
    return out;
  }

  isTainted(expr: LuaNode | undefined, opts: TaintOptions = {}): boolean {
    return this.origins(expr, opts).size > 0;
  }

  // ---------------------------------------------------------------- validation

  /** Strip transparent wrappers (tonumber(x) → x) and return the reference path. */
  private refPath(expr: LuaNode | undefined): string | null {
    let e = expr;
    for (let guard = 0; e && guard < 8; guard++) {
      if (isCall(e)) {
        const path = exprPath(e.base);
        if (!path || !this.fw.transparent.test(path)) return null;
        const args = callArgs(e);
        if (e.base.type === 'MemberExpression' && e.base.indexer === ':') args.unshift(e.base.base);
        const tainted = args.filter((a) => this.isTainted(a));
        if (tainted.length !== 1) return null;
        e = tainted[0];
        continue;
      }
      if (e.type === 'Identifier' || e.type === 'MemberExpression' || e.type === 'IndexExpression') {
        return exprPath(e);
      }
      return null;
    }
    return null;
  }

  private collectValidation() {
    walk(this.fn, (node) => {
      if (node.type === 'BinaryExpression' && (REL_OPS.has(node.operator) || EQ_OPS.has(node.operator))) {
        this.checkComparison(node.left, node.right, node.operator);
        this.checkComparison(node.right, node.left, node.operator);
      } else if (isCall(node)) {
        // inventory.getItem(itemName), xPlayer.canCarryItem(item, count), exports.ox_inventory:Search(src, 'count', item):
        // passing a client value to a lookup/check method is treated as validating it.
        const path = exprPath(node.base);
        if (path && path.includes('.') && GETTER.test(path.split('.').pop()!) && !this.fw.playerGetters.some((g) => g.re.test(path))) {
          for (const a of callArgs(node)) {
            const p = this.refPath(a);
            if (p && this.isTainted(a)) this.validated.add(p);
          }
        }
      } else if (node.type === 'IndexExpression' && !this.targets.has(node)) {
        // Config.Items[item]: lookup of a client value in a server-side table.
        if (!this.isTainted(node.base) && node.index && node.index.type !== 'StringLiteral' && node.index.type !== 'NumericLiteral') {
          const p = this.refPath(node.index);
          if (p && this.isTainted(node.index)) this.validated.add(p);
        }
      }
    });
  }

  private checkComparison(side: LuaNode, other: LuaNode, op: string) {
    if (!this.isTainted(side)) return;
    const p = this.refPath(side);
    if (!p) return;
    if (this.isTainted(other)) return;
    if (other.type === 'NilLiteral' || other.type === 'BooleanLiteral') return;
    if (other.type === 'NumericLiteral') {
      const v = Number(other.value);
      // `amount > 0`, `amount < 1`, `amount == 0` are sign/presence checks, not bounds.
      if (REL_OPS.has(op) && Math.abs(v) <= 1) return;
      if (EQ_OPS.has(op) && v === 0) return;
    }
    if (other.type === 'UnaryExpression' && other.operator === '-') return; // amount < -1 etc.
    this.validated.add(p);
  }

  /** True when every client-controlled part of `expr` was validated somewhere in the handler. */
  isValidated(expr: LuaNode | undefined, depth = 0, seen: Set<string> = new Set()): boolean {
    if (!expr || depth > 16) return false;
    if (!this.isTainted(expr)) return true;
    const p = this.refPath(expr);
    if (p && this.validated.has(p)) return true;
    switch (expr.type) {
      case 'Identifier': {
        // Self-referential definitions (payment = payment - tax) add no new client input.
        if (seen.has(expr.name)) return true;
        const k = this.killedAt.get(expr.name);
        const killed = k !== undefined && (expr.range?.[0] ?? 0) >= k;
        if (this.paramOrigin.has(expr.name) && !killed) return false; // a raw parameter that was never checked
        const defs = (this.defs.get(expr.name) ?? []).filter(
          (d) => (!killed || (d.range?.[0] ?? 0) >= k!) && this.isTainted(d),
        );
        if (defs.length === 0) return false;
        const next = new Set(seen).add(expr.name);
        return defs.every((d) => this.isValidated(d, depth + 1, next));
      }
      case 'MemberExpression':
      case 'IndexExpression': {
        const defs = p ? (this.defs.get(p) ?? []).filter((d) => this.isTainted(d)) : [];
        if (defs.length > 0 && !this.isTainted(expr.base)) return defs.every((d) => this.isValidated(d, depth + 1, seen));
        return false;
      }
      case 'CallExpression':
      case 'StringCallExpression':
      case 'TableCallExpression': {
        const args = callArgs(expr);
        if (expr.base.type === 'MemberExpression' && expr.base.indexer === ':') args.unshift(expr.base.base);
        return args.every((a) => this.isValidated(a, depth + 1, seen));
      }
      case 'BinaryExpression':
      case 'LogicalExpression':
        return this.isValidated(expr.left, depth + 1, seen) && this.isValidated(expr.right, depth + 1, seen);
      case 'UnaryExpression':
        return this.isValidated(expr.argument, depth + 1, seen);
      case 'TableConstructorExpression':
        return (expr.fields ?? []).every((f: LuaNode) => this.isValidated(f.value, depth + 1, seen));
      default:
        return false;
    }
  }

  /** Has the handler compared/looked up *any* client value against server data? */
  hasAnyValidation(): boolean {
    return this.validated.size > 0;
  }

  /** Definitions recorded for a variable name (used to find player objects). */
  defsOf(name: string): LuaNode[] {
    return this.defs.get(name) ?? [];
  }

  isAssignmentTarget(node: LuaNode): boolean {
    return this.targets.has(node);
  }

  /** Names of client parameters that reach `expr` without having been validated. */
  describeUnvalidated(expr: LuaNode | undefined, seen: Set<string> = new Set()): string[] {
    if (!expr || !this.isTainted(expr) || this.isValidated(expr)) return [];
    const uniq = (xs: string[]) => [...new Set(xs)];
    switch (expr.type) {
      case 'Identifier': {
        if (seen.has(expr.name)) return [];
        const k = this.killedAt.get(expr.name);
        const killed = k !== undefined && (expr.range?.[0] ?? 0) >= k;
        const out: string[] = [];
        if (this.paramOrigin.has(expr.name) && !killed) out.push(expr.name);
        const next = new Set(seen).add(expr.name);
        for (const d of this.defs.get(expr.name) ?? []) {
          if (killed && (d.range?.[0] ?? 0) < k!) continue;
          out.push(...this.describeUnvalidated(d, next));
        }
        return uniq(out);
      }
      case 'CallExpression':
      case 'StringCallExpression':
      case 'TableCallExpression': {
        const args = callArgs(expr);
        if (expr.base.type === 'MemberExpression' && expr.base.indexer === ':') args.unshift(expr.base.base);
        return uniq(args.flatMap((a) => this.describeUnvalidated(a, seen)));
      }
      case 'BinaryExpression':
      case 'LogicalExpression':
        return uniq([...this.describeUnvalidated(expr.left, seen), ...this.describeUnvalidated(expr.right, seen)]);
      case 'UnaryExpression':
        return this.describeUnvalidated(expr.argument, seen);
      case 'TableConstructorExpression':
        return uniq((expr.fields ?? []).flatMap((f: LuaNode) => this.describeUnvalidated(f.value, seen)));
      default: {
        const names = this.describeOrigins(expr);
        return names;
      }
    }
  }

  /** Human readable names of the client parameters that reach `expr`. */
  describeOrigins(expr: LuaNode): string[] {
    const names: string[] = [];
    const o = this.origins(expr);
    for (const [name, pos] of this.paramOrigin) if (o.has(pos)) names.push(name);
    if (this.varargOrigin !== null && o.has(this.varargOrigin)) names.push('...');
    return names;
  }
}

function isMulti(node: LuaNode): boolean {
  return isCall(node) || node.type === 'VarargLiteral';
}

function union(sets: Origins[]): Origins {
  const nonEmpty = sets.filter((s) => s.size > 0);
  if (nonEmpty.length === 0) return EMPTY;
  if (nonEmpty.length === 1) return nonEmpty[0];
  const out = new Set<number>();
  for (const s of nonEmpty) for (const v of s) out.add(v);
  return out;
}
