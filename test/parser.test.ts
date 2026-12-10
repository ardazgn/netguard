import { describe, it, expect } from 'vitest';
import { parseLua } from '../src/lua/parse.js';
import { preprocess } from '../src/lua/preprocess.js';
import { walk, type LuaNode } from '../src/lua/ast.js';
import { scanServer } from './helpers.js';

function mustParse(src: string) {
  const r = parseLua(src);
  if (!r.ok) throw new Error(`parse failed: ${r.message}`);
  return r;
}

/** Line of the first call to `name` in the AST. */
function callLine(ast: LuaNode, name: string): number | null {
  let line: number | null = null;
  walk(ast, (n) => {
    if (line === null && n.type === 'CallExpression' && n.base?.type === 'Identifier' && n.base.name === name) {
      line = n.loc!.start.line;
    }
  });
  return line;
}

describe('CfxLua preprocessing', () => {
  it('compound assignment operators', () => {
    const src = [
      'local a, t, s = 1, {x = 1, y = {2}}, ""',
      'a += 1',
      'a -= 2',
      'a *= 3',
      'a /= 4',
      'a %= 5',
      'a ^= 2',
      't.x += a',
      't.y[1] -= 1',
      's ..= "x"',
      'a <<= 1',
      'a >>= 1',
      'a &= 1',
      'a |= 1',
      'marker()',
    ].join('\n');
    const r = mustParse(src);
    expect(r.rewrites).toContain('compound-assignment');
    expect(callLine(r.ast, 'marker')).toBe(15);
    expect(preprocess('a.b[c] += 1').code).toBe('a.b[c] = a.b[c] + 1');
    expect(preprocess('if x then y += 1 end').code).toBe('if x then y = y + 1 end');
  });

  it('compound assignment keeps line numbers when the target spans lines', () => {
    const r = mustParse('t[\n  k\n] += 1\nmarker()');
    expect(callLine(r.ast, 'marker')).toBe(4);
  });

  it('backtick hash literals', () => {
    const r = mustParse('local h = `WEAPON_PISTOL`\nlocal g = GetHashKey(`prop_"odd`)\nmarker()');
    expect(r.rewrites).toContain('backtick');
    expect(callLine(r.ast, 'marker')).toBe(3);
    expect(preprocess('x = `adder`').code).toBe('x = "adder"');
  });

  it('safe navigation', () => {
    const r = mustParse('local a = foo?.bar?.baz\nlocal b = t?[1]\nlocal c = obj?:method()\nmarker()');
    expect(r.rewrites).toContain('safe-navigation');
    expect(callLine(r.ast, 'marker')).toBe(4);
  });

  it('in-unpacking', () => {
    const r = mustParse('local x, y, z in vec\nlocal a in t\nfor k, v in pairs(t) do end\nmarker()');
    expect(r.rewrites).toContain('in-unpacking');
    expect(callLine(r.ast, 'marker')).toBe(4);
    // generic for loops must not be touched
    expect(preprocess('for k, v in pairs(t) do end').code).toBe('for k, v in pairs(t) do end');
  });

  it('C-style comments (single and multi-line) keep line numbers', () => {
    const src = 'local a = 1 /* inline */ + 2\n/* multi\nline\ncomment */\nmarker()';
    const r = mustParse(src);
    expect(r.rewrites).toContain('c-comment');
    expect(callLine(r.ast, 'marker')).toBe(5);
  });

  it('does not rewrite extensions inside strings or Lua comments', () => {
    const src = 'local s = "a += 1 `x` /* y */ ?."\n-- b += 2 /* z\nlocal l = [[ c -= 3 ]]';
    expect(preprocess(src).code).toBe(src);
  });

  it('Lua 5.4 attributes and != alias', () => {
    const r = mustParse('local x <const> = 5\nlocal f <close> = nil\nif x != 4 then marker() end');
    expect(r.rewrites).toEqual(expect.arrayContaining(['attribute', 'not-equal']));
    expect(callLine(r.ast, 'marker')).toBe(3);
  });

  it('integer division and bitwise operators (Lua 5.3) still parse', () => {
    mustParse('local a = 7 // 2\nlocal b = a & 1 | 2 ~ 3 << 1 >> 1\nlocal c = ~a');
  });

  it('set constructors', () => {
    mustParse('local s = { .a, .b }');
  });

  it('UTF-8 text in strings and a BOM', () => {
    const r = mustParse('﻿local s = "Türkçe ğüşiöç 你好"\nmarker()');
    expect(callLine(r.ast, 'marker')).toBe(2);
  });

  it('reports parse errors instead of throwing', () => {
    const r = parseLua('local = = 5\nfunction(');
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.line).toBe(1);
      expect(r.message.length).toBeGreaterThan(0);
    }
  });

  it('scanner turns parse failures into warnings and keeps scanning other files', () => {
    const r = scanServer(
      `RegisterNetEvent('x', function(amount)
         exports.ox_inventory:AddItem(source, 'bread', amount)
       end)`,
      [{ path: 'server/broken.lua', source: 'local x = = 1' }],
    );
    expect(r.warnings).toHaveLength(1);
    expect(r.warnings[0].file).toBe('server/broken.lua');
    expect(r.findings).toHaveLength(1);
  });

  it('findings keep original line numbers in files using extensions', () => {
    const r = scanServer(
      [
        '/* header',
        '   comment */',
        'local n = 0',
        'n += 1',
        'local h = `WEAPON_PISTOL`',
        "RegisterNetEvent('x', function(amount)",
        '    local p = GetPlayerPed(source)?.x',
        "    exports.ox_inventory:AddItem(source, 'bread', amount)",
        'end)',
      ].join('\n'),
    );
    expect(r.findings.map((f) => f.line)).toEqual([8]);
  });
});
