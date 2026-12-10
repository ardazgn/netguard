/**
 * Small vulnerable/safe example per rule (same as the README). Used by the MCP `list_rules` tool and verified by the
 * test suite, so every vulnerable example really produces its rule and every safe example does not.
 */
export interface RuleExample {
  /** Side the example code runs on (where the finding is reported). */
  side: 'server' | 'client';
  vulnerable: string;
  safe: string;
  /**
   * NG004 only: the server code each client example talks to. `vulnerable` is paired with `serverContext.vulnerable`,
   * `safe` with `serverContext.safe`.
   */
  serverContext?: { vulnerable: string; safe: string };
}

export const RULE_EXAMPLES: Record<string, RuleExample> = {
  NG001: {
    side: 'server',
    vulnerable: `-- the client decides how much money it gets
RegisterNetEvent('fishing:sell', function(amount)
    local xPlayer = ESX.GetPlayerFromId(source)
    xPlayer.removeInventoryItem('fish', amount)
    xPlayer.addMoney(amount * 25)
end)`,
    safe: `-- bounded by what the player owns, price comes from the server
RegisterNetEvent('fishing:sell', function(amount)
    local xPlayer = ESX.GetPlayerFromId(source)
    amount = math.floor(tonumber(amount) or 0)
    if amount < 1 or amount > xPlayer.getInventoryItem('fish').count then return end
    xPlayer.removeInventoryItem('fish', amount)
    xPlayer.addMoney(amount * Config.FishPrice)
end)`,
  },
  NG002: {
    side: 'server',
    vulnerable: `-- any client can pay any player
RegisterNetEvent('job:pay', function(targetId)
    local xTarget = ESX.GetPlayerFromId(targetId)
    xTarget.addMoney(1000)
end)`,
    safe: `RegisterNetEvent('job:pay', function()
    local src = source
    if not activeJobs[src] then return end
    ESX.GetPlayerFromId(src).addMoney(1000)
end)`,
  },
  NG003: {
    side: 'server',
    vulnerable: `-- can be triggered in a loop from anywhere on the map
RegisterNetEvent('mining:reward', function()
    exports.ox_inventory:AddItem(source, 'stone', 3)
end)`,
    safe: `-- distance check + cooldown
local last = {}
RegisterNetEvent('mining:reward', function()
    local src = source
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.Mine) > 10.0 then return end
    if last[src] and os.time() - last[src] < 10 then return end
    last[src] = os.time()
    exports.ox_inventory:AddItem(src, 'stone', 3)
end)`,
  },
  NG004: {
    side: 'client',
    vulnerable: `-- client: sends the item and the price the server will trust
RegisterCommand('buy', function()
    TriggerServerEvent('shop:server:buy', 'weapon_pistol', 1)
end)`,
    safe: `-- client: sends only an id; the server decides item and price
RegisterCommand('buy', function()
    TriggerServerEvent('shop:server:buy', 'pistol_counter')
end)`,
    serverContext: {
      vulnerable: `RegisterNetEvent('shop:server:buy', function(item, price)
    local Player = QBCore.Functions.GetPlayer(source)
    Player.Functions.RemoveMoney('cash', price)
    Player.Functions.AddItem(item, 1)
end)`,
      safe: `RegisterNetEvent('shop:server:buy', function(offerId)
    local src = source
    local offer = Config.Offers[offerId]
    if not offer then return end
    local Player = QBCore.Functions.GetPlayer(src)
    if #(GetEntityCoords(GetPlayerPed(src)) - offer.coords) > 5.0 then return end
    if Player.Functions.RemoveMoney('cash', offer.price) then
        Player.Functions.AddItem(offer.item, 1)
    end
end)`,
    },
  },
  NG005: {
    side: 'server',
    vulnerable: `RegisterNetEvent('admin:run', function(cmd) ExecuteCommand(cmd) end)
RegisterNetEvent('garage:find', function(plate)
    MySQL.query('SELECT * FROM owned_vehicles WHERE plate = "' .. plate .. '"')
end)`,
    safe: `RegisterNetEvent('garage:find', function(plate)
    MySQL.query('SELECT * FROM owned_vehicles WHERE plate = ?', { plate })
end)
local Commands = { restart_garage = 'ensure garage' }
RegisterNetEvent('admin:run', function(key)
    if not IsPlayerAceAllowed(source, 'command') then return end
    if Commands[key] then ExecuteCommand(Commands[key]) end
end)`,
  },
  NG006: {
    side: 'server',
    vulnerable: `lib.callback.register('casino:cashout', function(source, chips)
    exports.ox_inventory:AddItem(source, 'money', chips)
end)`,
    safe: `-- the server counts the chips
lib.callback.register('casino:cashout', function(source)
    local chips = exports.ox_inventory:GetItemCount(source, 'casino_chips')
    if chips <= 0 then return false end
    exports.ox_inventory:RemoveItem(source, 'casino_chips', chips)
    exports.ox_inventory:AddItem(source, 'money', chips)
end)`,
  },
};
