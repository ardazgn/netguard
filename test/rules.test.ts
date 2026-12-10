import { describe, it, expect } from 'vitest';
import { scanFixture, byRule, scanServer, summary } from './helpers.js';

describe('NG001 client-controlled reward (net events)', () => {
  const vuln = scanFixture('NG001', 'vulnerable');
  const safe = scanFixture('NG001', 'safe');

  it('flags ESX addMoney / addInventoryItem / setJob with client values', () => {
    const lines = byRule(vuln, 'NG001')
      .filter((f) => f.file === 'server/esx.lua')
      .map((f) => f.line);
    expect(lines).toEqual([7, 17, 24]);
  });

  it('flags QBCore AddMoney with a field of a client table and loop-amplified AddItem', () => {
    const f = byRule(vuln, 'NG001').filter((x) => x.file === 'server/qb.lua');
    expect(f.map((x) => x.line)).toEqual([6, 13]);
    expect(f[1].message).toMatch(/loop/);
  });

  it('flags ox_inventory / qbx_core exports and resolves named handler functions (CfxLua syntax file)', () => {
    const f = byRule(vuln, 'NG001').filter((x) => x.file === 'server/ox.lua');
    expect(f.map((x) => x.line)).toEqual([9, 15]);
    expect(f[0].message).toContain('ox_inventory:AddItem');
    expect(f[0].event).toBe('ox_vuln:craft');
  });

  it('every NG001 is high severity with high confidence for rewards', () => {
    for (const f of byRule(vuln, 'NG001')) {
      expect(f.severity).toBe('high');
    }
    expect(vuln.warnings).toEqual([]);
  });

  it('does not flag validated, server-computed, clamped or whitelisted values', () => {
    expect(byRule(safe, 'NG001')).toEqual([]);
    expect(safe.findings).toEqual([]);
  });

  it('ignores AddEventHandler for events that are never registered as net events', () => {
    const r = scanServer(`
      AddEventHandler('internal:pay', function(id, amount)
        local xPlayer = ESX.GetPlayerFromId(id)
        xPlayer.addMoney(amount)
      end)`);
    expect(r.findings).toEqual([]);
  });

  it('matches AddEventHandler to RegisterNetEvent across files', () => {
    const r = scanServer(
      `AddEventHandler('x:pay', function(amount)
         local xPlayer = ESX.GetPlayerFromId(source)
         xPlayer.addMoney(amount)
       end)`,
      [{ path: 'server/events.lua', source: "RegisterNetEvent('x:pay')" }],
    );
    expect(summary(r)).toEqual(['NG001@server/main.lua:3']);
  });

  it('resolves event names from file-level constants', () => {
    const r = scanServer(`
      local EVT = 'shop' .. ':buy'
      RegisterNetEvent(EVT, function(amount)
        local xPlayer = ESX.GetPlayerFromId(source)
        xPlayer.addMoney(amount)
      end)`);
    expect(byRule(r, 'NG001')[0].event).toBe('shop:buy');
  });

  it('flags client-controlled price paid (charge) as medium', () => {
    const r = scanServer(`
      RegisterNetEvent('shop:buy', function(item, price)
        local xPlayer = ESX.GetPlayerFromId(source)
        if xPlayer.getMoney() >= 0 then
          xPlayer.removeMoney(price)
        end
      end)`);
    const f = byRule(r, 'NG001');
    expect(f).toHaveLength(1);
    expect(f[0].severity).toBe('medium');
    expect(f[0].message).toMatch(/pays/);
  });

  it('does not treat `source` as client-controlled', () => {
    const r = scanServer(`
      RegisterNetEvent('x', function()
        local src = source
        exports.ox_inventory:AddItem(src, 'bread', 1)
      end)`);
    expect(byRule(r, 'NG001')).toEqual([]);
  });

  it('tracks taint through varargs and table unpacking', () => {
    const r = scanServer(`
      RegisterNetEvent('x', function(...)
        local args = {...}
        local xPlayer = ESX.GetPlayerFromId(source)
        xPlayer.addMoney(args[2])
      end)`);
    expect(byRule(r, 'NG001')).toHaveLength(1);
  });

  it('flags a raw "amount > 0" sign check as insufficient', () => {
    const r = scanServer(`
      RegisterNetEvent('x', function(amount)
        if amount > 0 then
          local Player = QBCore.Functions.GetPlayer(source)
          Player.Functions.AddMoney('cash', amount)
        end
      end)`);
    expect(byRule(r, 'NG001')).toHaveLength(1);
  });
});

describe('NG002 reward without source', () => {
  it('flags handlers that reward a client-chosen player', () => {
    const r = scanFixture('NG002', 'vulnerable');
    const f = byRule(r, 'NG002');
    expect(f.map((x) => x.line)).toEqual([3, 8]);
    expect(f.every((x) => x.severity === 'high')).toBe(true);
  });
  it('does not flag handlers that resolve the player from source', () => {
    const r = scanFixture('NG002', 'safe');
    expect(r.findings).toEqual([]);
  });
  it('treats the callback source parameter as source', () => {
    const r = scanServer(`
      lib.callback.register('x', function(playerId)
        exports.ox_inventory:AddItem(playerId, 'bread', 1)
      end)`);
    expect(byRule(r, 'NG002')).toEqual([]);
  });
});

describe('NG003 unvalidated reward (heuristic)', () => {
  it('flags rewards with no distance/job/item/cooldown checks', () => {
    const r = scanFixture('NG003', 'vulnerable');
    const f = byRule(r, 'NG003');
    expect(f.map((x) => x.line)).toEqual([3, 9]);
    expect(f.every((x) => x.severity === 'low' && x.confidence === 'low')).toBe(true);
  });
  it('accepts cooldown, distance, job and item-consumption checks', () => {
    const r = scanFixture('NG003', 'safe');
    expect(r.findings).toEqual([]);
  });
  it('is not reported when NG001 already covers the handler', () => {
    const r = scanServer(`
      RegisterNetEvent('x', function(amount)
        exports.ox_inventory:AddItem(source, 'bread', amount)
      end)`);
    expect(summary(r)).toEqual(['NG001@server/main.lua:3']);
  });
});

describe('NG004 client trigger linked to vulnerable handler', () => {
  it('links TriggerServerEvent and lib.callback.await to flagged server handlers', () => {
    const r = scanFixture('NG004', 'vulnerable');
    const f = byRule(r, 'NG004');
    expect(f.map((x) => `${x.file}:${x.line}`)).toEqual(['cl_main.lua:2', 'cl_main.lua:6']);
    expect(f[0].related?.[0].file).toBe('sv_main.lua');
    expect(f[0].related?.[0].line).toBe(5);
    expect(f[1].message).toContain("callback 'bank:server:interest'");
    expect(f[1].related?.[0].line).toBe(11);
  });
  it('does not link triggers to safe handlers', () => {
    const r = scanFixture('NG004', 'safe');
    expect(r.findings).toEqual([]);
  });
});

describe('NG005 code/command/query execution and broadcast', () => {
  const vuln = scanFixture('NG005', 'vulnerable');
  it('flags load, ExecuteCommand, broadcast, SQL concatenation and TriggerEvent proxies', () => {
    const f = byRule(vuln, 'NG005');
    expect(f.map((x) => `${x.line}:${x.severity}`).sort()).toEqual(
      ['2:critical', '6:critical', '10:low', '15:high', '21:high'].sort(),
    );
  });
  it('does not flag whitelisted commands, constant broadcasts, parameterised or numeric queries', () => {
    const r = scanFixture('NG005', 'safe');
    expect(r.findings).toEqual([]);
  });
});

describe('NG006 client-controlled reward in server callbacks', () => {
  it('flags lib.callback / QBCore / ESX callbacks', () => {
    const r = scanFixture('NG006', 'vulnerable');
    const f = byRule(r, 'NG006');
    expect(f.map((x) => x.line)).toEqual([5, 11, 17]);
    expect(byRule(r, 'NG001')).toEqual([]);
  });
  it('does not flag server-computed callback rewards', () => {
    const r = scanFixture('NG006', 'safe');
    expect(r.findings).toEqual([]);
  });
});
