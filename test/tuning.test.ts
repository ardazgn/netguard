/**
 * Regression tests for false-positive tuning done while validating against
 * real-world resources. Each case mirrors a pattern seen in public code.
 */
import { describe, it, expect } from 'vitest';
import { scanSources } from '../src/scanner.js';
import { scanServer, summary, byRule } from './helpers.js';

describe('taint tuning', () => {
  it('a top-level reassignment through a custom sanitizer kills the taint', () => {
    const r = scanServer(`
      RegisterNetEvent('stock:get', function(itemName, count)
        local xPlayer = ESX.Player(source)
        count = getValidCount(count)
        if not count then return end
        if xPlayer.canCarryItem(itemName, count) then
          xPlayer.addInventoryItem(itemName, count)
        end
      end)`);
    expect(byRule(r, 'NG001')).toEqual([]);
  });

  it('a reassignment after the sink does not hide the bug', () => {
    const r = scanServer(`
      RegisterNetEvent('x', function(amount)
        local xPlayer = ESX.GetPlayerFromId(source)
        xPlayer.addMoney(amount)
        amount = 0
      end)`);
    expect(byRule(r, 'NG001')).toHaveLength(1);
  });

  it('passing a client value to a lookup method validates it (society stock)', () => {
    const r = scanServer(`
      RegisterNetEvent('job:getStockItem', function(itemName, count)
        local xPlayer = ESX.GetPlayerFromId(source)
        if xPlayer.job.name ~= 'police' then return end
        TriggerEvent('esx_addoninventory:getSharedInventory', 'society_police', function(inventory)
          local inventoryItem = inventory.getItem(itemName)
          if count > 0 and inventoryItem.count >= count then
            inventory.removeItem(itemName, count)
            xPlayer.addInventoryItem(itemName, count)
          end
        end)
      end)`);
    expect(r.findings).toEqual([]);
  });

  it('self-referential definitions do not break validation (payment = payment - tax)', () => {
    const r = scanServer(`
      RegisterNetEvent('trucker:pay', function(drops)
        local Player = QBCore.Functions.GetPlayer(source)
        if Player.PlayerData.job.name ~= 'trucker' then return end
        drops = math.floor(tonumber(drops) or 0)
        if drops > Config.MaxDrops then drops = Config.MaxDrops end
        local payment = Config.DropPrice * drops
        payment = payment - math.ceil(payment / 100) * Config.Tax
        Player.Functions.AddMoney('bank', payment)
      end)`);
    expect(r.findings).toEqual([]);
  });

  it('client-supplied price with only a sign check is still flagged (hotdog-style)', () => {
    const r = scanServer(`
      RegisterNetEvent('hotdog:sell', function(amount, price)
        local Player = exports['qb-core']:GetPlayer(source)
        local sellAmount = math.floor(tonumber(amount) or 0)
        local sellPrice = tonumber(price) or 0
        if sellAmount <= 0 or sellPrice <= 0 then return end
        local item = Player.Functions.GetItemByName('hotdog')
        if not item or item.amount < sellAmount then return end
        Player.Functions.RemoveItem('hotdog', sellAmount)
        Player.AddMoney('cash', sellAmount * sellPrice)
      end)`);
    const f = byRule(r, 'NG001');
    expect(f).toHaveLength(1);
    expect(f[0].message).toContain('`price`');
    expect(f[0].message).not.toContain('`amount`');
  });
});

describe('NG005 tuning', () => {
  it('TriggerClientEvent with a client-chosen name back to source is harmless', () => {
    const r = scanServer(`
      RegisterNetEvent('lib:validateCallback', function(event, resource, key)
        return TriggerClientEvent(event, source, key, 'cb_invalid')
      end)`);
    expect(r.findings).toEqual([]);
  });

  it('TriggerClientEvent with a client-chosen name to another player is flagged', () => {
    const r = scanServer(`
      RegisterNetEvent('proxy', function(target, event)
        TriggerClientEvent(event, target)
      end)`);
    expect(summary(r)).toEqual(['NG005@server/main.lua:3']);
    expect(r.findings[0].severity).toBe('high');
  });

  it('parameterised transaction tables are not SQL injection', () => {
    const r = scanServer(`
      lib.callback.register('bill:pay', function(source, billId)
        MySQL.transaction.await({
          { query = 'DELETE FROM billing WHERE id = ?', values = { billId } },
        })
      end)`);
    expect(r.findings).toEqual([]);
  });

  it('broadcasts are low severity and skipped when permission-gated', () => {
    const r = scanServer(`
      RegisterNetEvent('alert', function(coords)
        TriggerClientEvent('police:alert', -1, coords)
      end)
      RegisterNetEvent('door:edit', function(id, data)
        if IsPlayerAceAllowed(source, 'command.doorlock') then
          TriggerClientEvent('door:edit', -1, id, data)
        end
      end)`);
    expect(r.findings.map((f) => `${f.ruleId}:${f.severity}:${f.line}`)).toEqual(['NG005:low:3']);
  });
});

describe('framework coverage', () => {
  it('knows the flattened qb-core player API (exports["qb-core"]:GetPlayer + Player.AddMoney)', () => {
    const r = scanServer(`
      RegisterNetEvent('x', function(price)
        local Player = exports['qb-core']:GetPlayer(source)
        Player.AddMoney('cash', price)
      end)`);
    expect(byRule(r, 'NG001')[0].message).toContain('Player:AddMoney');
  });

  it('prefers exact framework patterns over wildcards', () => {
    const r = scanServer(`
      RegisterNetEvent('x', function(amount)
        exports.qbx_core:AddMoney(source, 'bank', amount)
      end)`);
    expect(byRule(r, 'NG001')[0].message).toContain('qbx_core:AddMoney');
  });

  it('knows ESX xLib callbacks', () => {
    const r = scanServer(`
      xLib.callback.register('shop:buy', function(source, item, amount)
        local xPlayer = ESX.Player(source)
        xPlayer.addInventoryItem(item, amount)
      end)`);
    expect(summary(r)).toEqual(['NG006@server/main.lua:4']);
  });

  it('metadata: client-chosen key is high, client-chosen value is low, job-gated is skipped', () => {
    const r = scanServer(`
      RegisterNetEvent('meta:any', function(key, value)
        local Player = QBCore.Functions.GetPlayer(source)
        Player.Functions.SetMetaData(key, value)
      end)
      RegisterNetEvent('meta:dead', function(isDead)
        local Player = QBCore.Functions.GetPlayer(source)
        Player.Functions.SetMetaData('isdead', isDead)
      end)
      RegisterNetEvent('police:jail', function(target, time)
        local Player = QBCore.Functions.GetPlayer(source)
        if Player.PlayerData.job.type ~= 'leo' then return end
        local Other = QBCore.Functions.GetPlayer(target)
        Other.Functions.SetMetaData('injail', time)
      end)`);
    expect(r.findings.map((f) => `${f.line}:${f.severity}`)).toEqual(['4:high', '8:low']);
  });

  it('server state keyed by citizenid counts as validation for NG003', () => {
    const r = scanServer(`
      local Routes = {}
      RegisterNetEvent('garbage:payShift', function()
        local src = source
        local Player = exports['qb-core']:GetPlayer(src)
        local CitizenId = Player.PlayerData.citizenid
        if Routes[CitizenId] == nil then return end
        Player.AddMoney('bank', Routes[CitizenId].actualPay)
        Routes[CitizenId] = nil
      end)`);
    expect(r.findings).toEqual([]);
  });
});

describe('NG004 linking tuning', () => {
  const server = {
    path: 'server/main.lua',
    source: `lib.callback.register('bank:interest', function(source, amount)
  exports.ox_inventory:AddItem(source, 'money', amount)
end)
RegisterNetEvent(GetCurrentResourceName() .. ':dyn', function(amount)
  exports.ox_inventory:AddItem(source, 'money', amount)
end)`,
  };

  it('unwraps pcall(lib.callback.await, ...)', () => {
    const r = scanSources([server, { path: 'client/main.lua', source: `local ok, res = pcall(lib.callback.await, 'bank:interest', false, 500)` }]);
    expect(byRule(r, 'NG004').map((f) => f.line)).toEqual([1]);
  });

  it('does not link dynamic event names', () => {
    const r = scanSources([
      server,
      { path: 'client/main.lua', source: `local event = 'x'\nTriggerServerEvent(event, 1)\nTriggerServerEvent(GetCurrentResourceName() .. ':dyn', 5)` },
    ]);
    expect(byRule(r, 'NG004')).toEqual([]);
  });
});
