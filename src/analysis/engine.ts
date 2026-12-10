/**
 * Rule engine: finds net event / callback handlers in server files, runs the
 * taint analysis on each, emits NG001/NG002/NG003/NG005/NG006, then links
 * client-side triggers to flagged handlers (NG004).
 */
import { walk, exprPath, callArgs, isCall, lineOf, columnOf, rootIdentifier, type LuaNode } from '../lua/ast.js';
import type { FrameworkSet, SinkDef } from '../frameworks.js';
import type { Finding, Severity, Confidence } from '../types.js';
import { SEVERITY_ORDER } from '../types.js';
import { RULES_BY_ID } from '../rules.js';
import { FunctionTaint } from './taint.js';
import { eventName, snippetAt, type FileUnit, type EventName } from './unit.js';

export interface Handler {
  kind: 'net' | 'callback';
  event: EventName;
  /** File + node of the registration call. */
  regUnit: FileUnit;
  regNode: LuaNode;
  /** File + node of the handler function (may differ for named handlers). */
  fnUnit: FileUnit;
  fn: LuaNode;
  clientParamsFrom: number;
  sourceParam?: number;
}

interface PendingHandle {
  unit: FileUnit;
  call: LuaNode;
  event: EventName;
  fnArg: LuaNode | undefined;
}

export interface EngineResult {
  findings: Finding[];
  handlers: Handler[];
}

const REWARD_KINDS = new Set(['reward', 'privilege', 'state', 'charge']);
/** Sinks that give the player something (used by NG002 / NG003). */
const GIVES_KINDS = new Set(['reward', 'privilege']);

export function analyze(units: FileUnit[], fw: FrameworkSet): EngineResult {
  const serverUnits = units.filter((u) => u.isServer);
  const clientUnits = units.filter((u) => u.isClient);

  // ------------------------------------------------------------ pass 1: registrations
  const netEvents = new Set<string>();
  const handlers: Handler[] = [];
  const pending: PendingHandle[] = [];
  const globalFunctions = new Map<string, { unit: FileUnit; fn: LuaNode }>();
  for (const u of serverUnits) for (const [p, fn] of u.functions) if (!globalFunctions.has(p)) globalFunctions.set(p, { unit: u, fn });

  const resolveFn = (unit: FileUnit, arg: LuaNode | undefined): { unit: FileUnit; fn: LuaNode } | null => {
    if (!arg) return null;
    if (arg.type === 'FunctionDeclaration') return { unit, fn: arg };
    const p = exprPath(arg);
    if (!p) return null;
    const local = unit.functions.get(p);
    if (local) return { unit, fn: local };
    return globalFunctions.get(p) ?? null;
  };

  for (const unit of serverUnits) {
    walk(unit.ast, (node) => {
      if (!isCall(node)) return;
      const path = exprPath(node.base);
      if (!path) return;
      const args = callArgs(node);
      for (const def of fw.eventRegister) {
        if (!def.re.test(path)) continue;
        const ev = eventName(args[def.nameArg], unit);
        if (!ev) continue;
        netEvents.add(ev.key);
        const r = resolveFn(unit, args[def.handlerArg]);
        if (r) handlers.push({ kind: 'net', event: ev, regUnit: unit, regNode: node, fnUnit: r.unit, fn: r.fn, clientParamsFrom: 0 });
        return;
      }
      for (const def of fw.eventHandle) {
        if (!def.re.test(path)) continue;
        const ev = eventName(args[def.nameArg], unit);
        if (ev) pending.push({ unit, call: node, event: ev, fnArg: args[def.handlerArg] });
        return;
      }
      for (const def of fw.callbackRegister) {
        if (!def.re.test(path)) continue;
        const ev = eventName(args[def.nameArg], unit);
        const r = resolveFn(unit, args[def.handlerArg]);
        if (ev && r) {
          handlers.push({
            kind: 'callback',
            event: ev,
            regUnit: unit,
            regNode: node,
            fnUnit: r.unit,
            fn: r.fn,
            clientParamsFrom: def.clientParamsFrom,
            sourceParam: def.sourceParam,
          });
        }
        return;
      }
    });
  }
  for (const p of pending) {
    if (!netEvents.has(p.event.key)) continue; // local server event, not reachable from clients
    const r = resolveFn(p.unit, p.fnArg);
    if (r) handlers.push({ kind: 'net', event: p.event, regUnit: p.unit, regNode: p.call, fnUnit: r.unit, fn: r.fn, clientParamsFrom: 0 });
  }

  // ------------------------------------------------------------ pass 2: handler analysis
  const findings: Finding[] = [];
  const seenFn = new Set<LuaNode>();
  for (const h of handlers) {
    const key = h.fn;
    if (seenFn.has(key)) continue; // same function registered twice
    seenFn.add(key);
    findings.push(...analyzeHandler(h, fw));
  }

  // ------------------------------------------------------------ pass 3: client triggers (NG004)
  const linkable = new Map<string, Finding[]>();
  for (const f of findings) {
    // Only literal event names can be linked reliably (dynamic names like event would match anything).
    if (!f.eventKey?.startsWith('lit:') || !['NG001', 'NG002', 'NG005', 'NG006'].includes(f.ruleId)) continue;
    if (SEVERITY_ORDER[f.severity] < SEVERITY_ORDER.medium) continue; // low-severity findings are not worth a client-side pointer
    const k = (f.ruleId === 'NG006' ? 'cb|' : 'net|') + f.eventKey;
    // NG006 findings belong to callbacks; NG005 may belong to either, so key by both.
    const keys = f.ruleId === 'NG005' ? ['cb|' + f.eventKey, 'net|' + f.eventKey] : [k];
    for (const kk of keys) {
      const list = linkable.get(kk);
      if (list) list.push(f);
      else linkable.set(kk, [f]);
    }
  }
  if (linkable.size > 0) {
    for (const unit of clientUnits) findings.push(...linkTriggers(unit, fw, linkable));
  }

  return { findings, handlers };
}

// ---------------------------------------------------------------------------

function matchSink(path: string, fw: FrameworkSet): SinkDef | undefined {
  return fw.sinks.find((s) => s.re.test(path));
}

function makeFinding(
  ruleId: string,
  severity: Severity,
  confidence: Confidence,
  unit: FileUnit,
  node: LuaNode,
  message: string,
  extra: Partial<Finding> = {},
): Finding {
  return {
    ruleId,
    severity,
    confidence,
    message,
    fix: RULES_BY_ID[ruleId].fix,
    file: unit.rel,
    line: lineOf(node),
    column: columnOf(node),
    endLine: node.loc?.end.line ?? lineOf(node),
    endColumn: (node.loc?.end.column ?? 0) + 1,
    snippet: snippetAt(unit, lineOf(node)),
    ...extra,
  };
}

function argText(unit: FileUnit, node: LuaNode): string {
  if (!node.range) return '?';
  const t = unit.code.slice(node.range[0], node.range[1]).replace(/\s+/g, ' ');
  return t.length > 60 ? t.slice(0, 57) + '...' : t;
}

function isMinusOne(n: LuaNode | undefined): boolean {
  if (!n) return false;
  if (n.type === 'NumericLiteral') return Number(n.value) === -1;
  return n.type === 'UnaryExpression' && n.operator === '-' && n.argument?.type === 'NumericLiteral' && Number(n.argument.value) === 1;
}

const DISTANCE_MEMBER = /^(coords|position|pos|distance|dist)$/i;
const PERMISSION_MEMBER = /^(job|gang|group|grade|permission|perms|isadmin|admin|onduty|duty)$/i;
const STATE_MEMBER = /^(state|metadata|statebag)$/i;
const COOLDOWN_NAME = /(cool_?down|last_?(used?|time|action|claim|reward|robbery|robbed|collect)|timeout|ratelimit|throttle|antispam|spam|delay)/i;

function analyzeHandler(h: Handler, fw: FrameworkSet): Finding[] {
  const out: Finding[] = [];
  const unit = h.fnUnit;
  const taint = new FunctionTaint(h.fn, fw, h.clientParamsFrom, h.sourceParam);
  const where = h.kind === 'net' ? `net event '${h.event.display}'` : `callback '${h.event.display}'`;
  const rewardRule = h.kind === 'net' ? 'NG001' : 'NG006';
  const extraBase: Partial<Finding> = { event: h.event.display, eventKey: h.event.key, handlerLine: lineOf(h.regNode) };
  const permissionGated = hasPermissionCheck(h.fn, fw);
  const handlerRef =
    h.regUnit === h.fnUnit
      ? undefined
      : [{ file: h.regUnit.rel, line: lineOf(h.regNode), column: columnOf(h.regNode), message: `handler registered for ${where}` }];

  let usesSource = false;
  let hasGivingSink = false;
  let targetTainted = false;
  let firstGivingCall: LuaNode | null = null;
  let flaggedReward = false;
  const evidence: string[] = [];
  const sinkLabels: string[] = [];
  if (taint.hasAnyValidation()) evidence.push('compares client input with server data');

  // Ancestors stack so we can see enclosing numeric for-loops.
  const stack: LuaNode[] = [];
  const visit = (node: LuaNode) => {
    stack.push(node);
    inspect(node);
    for (const key of Object.keys(node)) {
      if (key === 'loc' || key === 'range') continue;
      const v = node[key];
      if (Array.isArray(v)) {
        for (const c of v) if (c && typeof c === 'object' && typeof c.type === 'string') visit(c);
      } else if (v && typeof v === 'object' && typeof v.type === 'string') visit(v);
    }
    stack.pop();
  };

  const inspect = (node: LuaNode) => {
    if (node.type === 'Identifier' && taint.sourceAliases.has(node.name) && !(node === h.fn.parameters?.[h.sourceParam ?? -1])) {
      usesSource = true;
    }
    if (node.type === 'Identifier' && COOLDOWN_NAME.test(node.name)) evidence.push('cooldown variable ' + node.name);
    if (node.type === 'UnaryExpression' && node.operator === '#' && node.argument?.type === 'BinaryExpression' && node.argument.operator === '-') {
      evidence.push('distance check');
    }
    if (node.type === 'MemberExpression') {
      const p = exprPath(node) ?? '';
      const last = node.identifier?.name ?? '';
      if (
        PERMISSION_MEMBER.test(last) ||
        STATE_MEMBER.test(last) ||
        DISTANCE_MEMBER.test(last) ||
        COOLDOWN_NAME.test(last) ||
        fw.validators.permission.test(p) ||
        fw.validators.item.test(p)
      ) {
        evidence.push('member ' + p);
      }
    }
    if (node.type === 'IndexExpression' && !taint.isAssignmentTarget(node) && isPlayerKey(node.index, taint)) {
      // activeJobs[src], Routes[Player.PlayerData.citizenid], Bail[citizenId]
      evidence.push('per-player server state');
    }
    if (!isCall(node)) return;
    const path = exprPath(node.base);
    if (!path) return;
    const args = callArgs(node);

    for (const cat of ['distance', 'permission', 'cooldown', 'item', 'custom'] as const) {
      if (fw.validators[cat].test(path)) evidence.push(`${cat} ${path}`);
    }

    // Broadcast to every client.
    for (const b of fw.broadcast) {
      if (permissionGated || !b.re.test(path) || !isMinusOne(args[b.targetArg])) continue;
      const payload = args.slice(b.payloadFrom).filter((a) => taint.isTainted(a) && !taint.isValidated(a));
      if (payload.length) {
        out.push(
          makeFinding(
            'NG005',
            'low',
            'low',
            unit,
            node,
            `${where} broadcasts client-controlled ${payload.map((a) => '`' + argText(unit, a) + '`').join(', ')} to all players via ${path.replace(/\(\)$/, '')}(..., -1, ...).`,
            { ...extraBase, originArgs: [...new Set(payload.flatMap((a) => [...taint.origins(a)]))], related: handlerRef },
          ),
        );
      }
    }

    const sink = matchSink(path, fw);
    if (!sink) return;
    const label = sink.label ?? path;
    sinkLabels.push(label);

    if (sink.kind === 'consume' || (sink.kind === 'charge' && !args.some((a) => taint.isTainted(a)))) {
      evidence.push('consumes/charges ' + label);
    }
    if (sink.kind === 'sql' && !taint.isTainted(args[0], { numericSafe: true })) {
      evidence.push('database lookup');
    }

    if (GIVES_KINDS.has(sink.kind)) {
      hasGivingSink = true;
      if (!firstGivingCall) firstGivingCall = node;
      // Who receives it?
      if (sink.targetArg !== undefined) {
        if (taint.isTainted(args[sink.targetArg]) && !taint.isValidated(args[sink.targetArg])) targetTainted = true;
      } else if (node.base.type === 'MemberExpression') {
        const recv = rootIdentifier(node.base.base);
        if (recv && playerFromTaintedId(recv, taint, fw)) targetTainted = true;
      }
    }

    if (REWARD_KINDS.has(sink.kind)) {
      const bad = sink.sensitiveArgs.map((i) => args[i]).filter((a): a is LuaNode => !!a && taint.isTainted(a) && !taint.isValidated(a));
      // Job/permission-gated handlers legitimately take amounts from the acting player (police fines, jail time).
      if (permissionGated && (sink.kind === 'charge' || sink.kind === 'state')) bad.length = 0;
      let severity: Severity = sink.kind === 'reward' || sink.kind === 'privilege' ? 'high' : 'medium';
      let confidence: Confidence = 'high';
      if (sink.kind === 'state') {
        // SetMetaData(clientKey, ...) lets the client write any metadata; SetMetaData('isdead', clientBool) is
        // client-authoritative state that frameworks commonly accept.
        const key = sink.keyArg !== undefined ? args[sink.keyArg] : undefined;
        const keyTainted = !!key && bad.includes(key);
        severity = keyTainted ? 'high' : 'low';
        confidence = keyTainted ? 'high' : 'low';
      }
      if (bad.length) {
        let params = [...new Set(bad.flatMap((a) => taint.describeUnvalidated(a)))];
        if (params.length === 0) params = [...new Set(bad.flatMap((a) => taint.describeOrigins(a)))];
        const what =
          sink.kind === 'charge'
            ? 'so the client decides how much it pays'
            : sink.kind === 'privilege'
              ? 'so the client can choose its own job/group'
              : sink.kind === 'state'
                ? 'so the client can set player metadata'
                : 'so the client decides what (or how much) it receives';
        out.push(
          makeFinding(
            rewardRule,
            severity,
            confidence,
            unit,
            node,
            `Client-controlled ${bad.map((a) => '`' + argText(unit, a) + '`').join(', ')} (from parameter ${params.map((p) => '`' + p + '`').join(', ')} of ${where}) reaches ${label} ${what}.`,
            { ...extraBase, originArgs: [...new Set(bad.flatMap((a) => [...taint.origins(a)]))], related: handlerRef },
          ),
        );
        if (GIVES_KINDS.has(sink.kind)) flaggedReward = true;
      } else if (GIVES_KINDS.has(sink.kind)) {
        // Reward repeated by a client-controlled loop count: for i = 1, amount do AddItem(...) end
        for (let i = stack.length - 2; i >= 0; i--) {
          const anc = stack[i];
          if (anc === h.fn) break;
          if (anc.type === 'ForNumericStatement') {
            const bound = [anc.start, anc.end].find((b: LuaNode) => taint.isTainted(b) && !taint.isValidated(b));
            if (bound) {
              out.push(
                makeFinding(
                  rewardRule,
                  'high',
                  'medium',
                  unit,
                  node,
                  `${label} runs inside a loop whose bound \`${argText(unit, bound)}\` is client-controlled (${where}), so the client decides how many times it is rewarded.`,
                  { ...extraBase, originArgs: [...taint.origins(bound)], related: handlerRef },
                ),
              );
              flaggedReward = true;
              break;
            }
          }
        }
      }
      return;
    }

    if (sink.kind === 'eventname' && sink.targetArg !== undefined) {
      // TriggerClientEvent(clientChosenName, source, ...) only reaches the caller itself: harmless.
      const t = args[sink.targetArg];
      if (t && t.type === 'Identifier' && taint.sourceAliases.has(t.name)) return;
    }
    if (sink.kind === 'exec' || sink.kind === 'eventname' || sink.kind === 'sql') {
      const opts = sink.kind === 'sql' ? { numericSafe: true } : {};
      const bad = sink.sensitiveArgs
        .map((i) => args[i])
        .filter((a): a is LuaNode => !!a && (sink.kind === 'sql' ? sqlTainted(a, taint) : taint.isTainted(a) && !taint.isValidated(a)));
      if (!bad.length) return;
      const severity: Severity = sink.kind === 'exec' ? 'critical' : 'high';
      const desc =
        sink.kind === 'exec'
          ? 'arbitrary code/command/file execution'
          : sink.kind === 'sql'
            ? 'SQL injection (query built from client input)'
            : 'the client choosing which event is triggered';
      out.push(
        makeFinding(
          'NG005',
          severity,
          sink.kind === 'sql' ? 'medium' : 'high',
          unit,
          node,
          `Client-controlled ${bad.map((a) => '`' + argText(unit, a) + '`').join(', ')} reaches ${label} in ${where}: ${desc}.`,
          { ...extraBase, originArgs: [...new Set(bad.flatMap((a) => [...taint.origins(a, opts)]))], related: handlerRef },
        ),
      );
    }
  };

  for (const st of h.fn.body ?? []) visit(st);

  // `typeof` guard: the scanner also runs in browsers (ardaozgun.com/scan), where there is no `process`.
  if (typeof process !== 'undefined' && process.env?.NETGUARD_DEBUG) {
    process.stderr.write(
      `[netguard:debug] ${h.kind} '${h.event.display}' ${h.regUnit.rel}:${lineOf(h.regNode)} sinks=${sinkLabels.join(',') || '-'} `+
        `usesSource=${usesSource} evidence=${[...new Set(evidence)].slice(0, 4).join(' | ') || '-'}\n`,
    );
  }

  // NG002: rewards without ever looking at `source`.
  if (hasGivingSink && !usesSource && firstGivingCall) {
    const anchor = h.regUnit === h.fnUnit ? h.regNode : h.fn;
    out.push(
      makeFinding(
        'NG002',
        targetTainted ? 'high' : 'medium',
        targetTainted ? 'high' : 'medium',
        h.regUnit === h.fnUnit ? h.regUnit : unit,
        anchor,
        targetTainted
          ? `${where} gives a reward but never references \`source\`; the receiving player is chosen by a client-supplied id.`
          : `${where} gives a reward but never references \`source\`, so the reward is not tied to the player who triggered it.`,
        {
          ...extraBase,
          originArgs: targetTainted ? [] : undefined,
          related: [
            ...(handlerRef ?? []),
            { file: unit.rel, line: lineOf(firstGivingCall), column: columnOf(firstGivingCall), message: 'reward call' },
          ],
        },
      ),
    );
    flaggedReward = true;
  }

  // NG003: rewards with no apparent validation (net events only, and only if nothing worse was found).
  if (h.kind === 'net' && hasGivingSink && !flaggedReward && evidence.length === 0 && firstGivingCall) {
    out.push(
      makeFinding(
        'NG003',
        'low',
        'low',
        h.regUnit,
        h.regNode,
        `${where} gives a reward without any apparent distance, job/permission, item, payment or cooldown check.`,
        {
          ...extraBase,
          related: [{ file: unit.rel, line: lineOf(firstGivingCall), column: columnOf(firstGivingCall), message: 'reward call' }],
        },
      ),
    );
  }

  return out;
}

/**
 * Is the SQL text itself built from client input? Parameter tables
 * (MySQL.transaction({ { query = '...', values = { x } } })) are safe.
 */
function sqlTainted(expr: LuaNode, taint: FunctionTaint): boolean {
  if (expr.type === 'TableConstructorExpression') {
    return (expr.fields ?? []).some((f: LuaNode) => {
      if (f.type === 'TableKeyString' && SQL_PARAM_KEYS.test(f.key?.name ?? '')) return false;
      if (f.type === 'TableKey' && SQL_PARAM_KEYS.test(f.key?.raw?.replace(/['"]/g, '') ?? '')) return false;
      return sqlTainted(f.value, taint);
    });
  }
  return taint.isTainted(expr, { numericSafe: true });
}
const SQL_PARAM_KEYS = /^(values|parameters|params|args|data)$/i;

const PLAYER_KEY = /^(citizenid|citizenId|cid|identifier|license|charid|charId|stateid|stateId|userId|userid)$/;

/** Is idx a key that identifies the calling player (source alias or a player identifier)? */
function isPlayerKey(idx: LuaNode | undefined, taint: FunctionTaint): boolean {
  if (!idx || taint.isTainted(idx)) return false;
  if (idx.type === 'Identifier') {
    if (taint.sourceAliases.has(idx.name) || PLAYER_KEY.test(idx.name)) return true;
    return taint.defsOf(idx.name).some((d) => d.type === 'MemberExpression' && PLAYER_KEY.test(d.identifier?.name ?? ''));
  }
  if (idx.type === 'MemberExpression') return PLAYER_KEY.test(idx.identifier?.name ?? '');
  if (isCall(idx)) return /\.(getIdentifier|GetIdentifier)$|^GetPlayerIdentifier/.test(exprPath(idx.base) ?? '');
  return false;
}

/** Does the handler check a job, group or ACE permission anywhere? */
function hasPermissionCheck(fn: LuaNode, fw: FrameworkSet): boolean {
  let found = false;
  walk(fn, (n) => {
    if (found) return false;
    if (isCall(n)) {
      const p = exprPath(n.base);
      if (p && fw.validators.permission.test(p)) found = true;
    } else if (n.type === 'MemberExpression' && PERMISSION_MEMBER.test(n.identifier?.name ?? '')) {
      found = true;
    }
  });
  return found;
}

/** Is `name` a player object obtained from a client-supplied id? (local xTarget = ESX.GetPlayerFromId(targetId)) */
function playerFromTaintedId(name: string, taint: FunctionTaint, fw: FrameworkSet): boolean {
  for (const d of taint.defsOf(name)) {
    if (!isCall(d)) continue;
    const p = exprPath(d.base);
    if (!p) continue;
    const g = fw.playerGetters.find((x) => x.re.test(p));
    if (g) {
      const a = callArgs(d)[g.idArg];
      if (taint.isTainted(a) && !taint.isValidated(a)) return true;
    }
  }
  return false;
}

function linkTriggers(unit: FileUnit, fw: FrameworkSet, linkable: Map<string, Finding[]>): Finding[] {
  const out: Finding[] = [];
  walk(unit.ast, (node) => {
    if (!isCall(node)) return;
    let path = exprPath(node.base);
    if (!path) return;
    let args = callArgs(node);
    // pcall(lib.callback.await, 'name', false, ...) → lib.callback.await('name', false, ...)
    if (path === 'pcall' && args.length > 0) {
      const inner = exprPath(args[0]);
      if (!inner) return;
      path = inner;
      args = args.slice(1);
    }
    const defs: Array<{ kind: 'net' | 'cb'; nameArg: number; payloadFrom: number }> = [];
    for (const d of fw.eventTrigger) if (d.re.test(path)) defs.push({ kind: 'net', nameArg: d.nameArg, payloadFrom: d.payloadFrom });
    for (const d of fw.callbackTrigger) if (d.re.test(path)) defs.push({ kind: 'cb', nameArg: d.nameArg, payloadFrom: d.payloadFrom });
    for (const d of defs) {
      const ev = eventName(args[d.nameArg], unit);
      if (!ev || !ev.key.startsWith('lit:')) continue;
      const related = linkable.get(`${d.kind}|${ev.key}`);
      if (!related) continue;
      const payload = args.slice(d.payloadFrom);
      if (payload.length === 0) continue;
      const hits = related.filter((f) => {
        if (!f.originArgs || f.originArgs.length === 0) return true;
        return f.originArgs.some((i) => i < payload.length || (payload.length && payload[payload.length - 1].type === 'VarargLiteral'));
      });
      if (!hits.length) continue;
      const sev = hits.reduce<Severity>((m, f) => (SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[m] ? f.severity : m), 'low');
      const sentIdx = new Set(hits.flatMap((f) => f.originArgs ?? []));
      const sent = payload.filter((_, i) => sentIdx.size === 0 || sentIdx.has(i));
      const shown = (sent.length ? sent : payload).map((a) => '`' + argText(unit, a) + '`').join(', ');
      const first = hits[0];
      out.push(
        makeFinding(
          'NG004',
          sev,
          'medium',
          unit,
          node,
          `Client sends ${shown} to ${d.kind === 'cb' ? 'callback' : 'server event'} '${ev.display}', whose server handler trusts it (${first.ruleId} at ${first.file}:${first.line}).`,
          {
            event: ev.display,
            related: hits.map((f) => ({ file: f.file, line: f.line, column: f.column, message: `${f.ruleId}: ${f.message}` })),
          },
        ),
      );
      break;
    }
  });
  return out;
}
