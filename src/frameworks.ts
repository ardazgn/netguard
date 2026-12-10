import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { patternToRegExp } from './lua/ast.js';

export type SinkKind = 'reward' | 'privilege' | 'state' | 'charge' | 'consume' | 'exec' | 'eventname' | 'sql';

export interface SinkDef {
  pattern: string;
  kind: SinkKind;
  sensitiveArgs: number[];
  targetArg?: number;
  keyArg?: number;
  label?: string;
  framework: string;
  re: RegExp;
}
export interface EventRegDef {
  pattern: string;
  nameArg: number;
  handlerArg: number;
  re: RegExp;
}
export interface TriggerDef {
  pattern: string;
  nameArg: number;
  payloadFrom: number;
  re: RegExp;
}
export interface CallbackRegDef extends EventRegDef {
  sourceParam: number;
  clientParamsFrom: number;
}
export interface BroadcastDef {
  pattern: string;
  targetArg: number;
  payloadFrom: number;
  re: RegExp;
}
export interface PlayerGetterDef {
  pattern: string;
  idArg: number;
  re: RegExp;
}

export interface Matcher {
  test(path: string): boolean;
}

export interface FrameworkSet {
  names: string[];
  eventRegister: EventRegDef[];
  eventHandle: EventRegDef[];
  eventTrigger: TriggerDef[];
  callbackRegister: CallbackRegDef[];
  callbackTrigger: TriggerDef[];
  sinks: SinkDef[];
  broadcast: BroadcastDef[];
  playerGetters: PlayerGetterDef[];
  transparent: Matcher;
  sanitizers: Matcher;
  validators: Record<'distance' | 'permission' | 'cooldown' | 'item' | 'custom', Matcher>;
}

interface RawFramework {
  name: string;
  events?: { register?: any[]; handle?: any[]; trigger?: any[] };
  callbacks?: { register?: any[]; trigger?: any[] };
  sinks?: any[];
  broadcast?: any[];
  playerGetters?: any[];
  transparent?: string[];
  sanitizers?: string[];
  validators?: Partial<Record<string, string[]>>;
}

function makeMatcher(patterns: string[]): Matcher {
  const exact: RegExp[] = [];
  const lastSeg: RegExp[] = [];
  for (const p of patterns) {
    if (p.startsWith('(?i)')) lastSeg.push(new RegExp(p.slice(4), 'i'));
    else exact.push(patternToRegExp(p));
  }
  return {
    test(path: string) {
      if (exact.some((r) => r.test(path))) return true;
      if (lastSeg.length) {
        const seg = path.split('.').pop()!.replace(/\(\)$/, '');
        return lastSeg.some((r) => r.test(seg));
      }
      return false;
    },
  };
}

export function builtinDataDir(): string {
  const here = dirname(fileURLToPath(import.meta.url));
  // src/ or dist/ → ../data/frameworks
  return resolve(here, '..', 'data', 'frameworks');
}

export function loadFrameworkFiles(extraFiles: string[] = [], dataDir = builtinDataDir()): RawFramework[] {
  const raws: RawFramework[] = [];
  if (existsSync(dataDir)) {
    for (const f of readdirSync(dataDir).sort()) {
      if (f.endsWith('.json')) raws.push(JSON.parse(readFileSync(join(dataDir, f), 'utf8')));
    }
  }
  for (const f of extraFiles) raws.push(JSON.parse(readFileSync(f, 'utf8')));
  return raws;
}

export function buildFrameworkSet(raws: RawFramework[]): FrameworkSet {
  const set: FrameworkSet = {
    names: [],
    eventRegister: [],
    eventHandle: [],
    eventTrigger: [],
    callbackRegister: [],
    callbackTrigger: [],
    sinks: [],
    broadcast: [],
    playerGetters: [],
    transparent: makeMatcher([]),
    sanitizers: makeMatcher([]),
    validators: {
      distance: makeMatcher([]),
      permission: makeMatcher([]),
      cooldown: makeMatcher([]),
      item: makeMatcher([]),
      custom: makeMatcher([]),
    },
  };
  const transparent: string[] = [];
  const sanitizers: string[] = [];
  const validators: Record<string, string[]> = { distance: [], permission: [], cooldown: [], item: [], custom: [] };
  const withRe = <T extends { pattern: string }>(x: T) => ({ ...x, re: patternToRegExp(x.pattern) });

  for (const raw of raws) {
    set.names.push(raw.name);
    for (const e of raw.events?.register ?? []) set.eventRegister.push(withRe(e));
    for (const e of raw.events?.handle ?? []) set.eventHandle.push(withRe(e));
    for (const e of raw.events?.trigger ?? []) set.eventTrigger.push(withRe(e));
    for (const e of raw.callbacks?.register ?? []) set.callbackRegister.push(withRe(e));
    for (const e of raw.callbacks?.trigger ?? []) set.callbackTrigger.push(withRe(e));
    for (const s of raw.sinks ?? []) set.sinks.push({ ...withRe(s), framework: raw.name });
    for (const b of raw.broadcast ?? []) set.broadcast.push(withRe(b));
    for (const g of raw.playerGetters ?? []) set.playerGetters.push(withRe(g));
    transparent.push(...(raw.transparent ?? []));
    sanitizers.push(...(raw.sanitizers ?? []));
    for (const [k, v] of Object.entries(raw.validators ?? {})) {
      if (!validators[k]) validators[k] = [];
      validators[k].push(...(v ?? []));
    }
  }
  // Exact patterns win over wildcard ones (exports.qbx_core.AddMoney before *.AddMoney).
  set.sinks.sort((a, b) => Number(a.pattern.includes('*')) - Number(b.pattern.includes('*')));
  set.transparent = makeMatcher(transparent);
  set.sanitizers = makeMatcher(sanitizers);
  set.validators = {
    distance: makeMatcher(validators.distance),
    permission: makeMatcher(validators.permission),
    cooldown: makeMatcher(validators.cooldown),
    item: makeMatcher(validators.item),
    custom: makeMatcher(validators.custom),
  };
  return set;
}

let cached: FrameworkSet | null = null;
export function defaultFrameworks(): FrameworkSet {
  if (!cached) cached = buildFrameworkSet(loadFrameworkFiles());
  return cached;
}
