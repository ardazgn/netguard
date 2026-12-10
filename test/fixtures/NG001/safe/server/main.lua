local ESX = exports['es_extended']:getSharedObject()
local QBCore = exports['qb-core']:GetCoreObject()

local Config = {
    Items = { bread = { price = 5, max = 10 }, water = { price = 3, max = 10 } },
    MaxSell = 50,
}

-- amount bounded by what the player actually has, price from server config
RegisterNetEvent('esx_safe:sell', function(item, amount)
    local xPlayer = ESX.GetPlayerFromId(source)
    local itemData = Config.Items[item]
    if not itemData then return end
    amount = tonumber(amount)
    if not amount or amount < 1 or amount > xPlayer.getInventoryItem(item).count then return end
    xPlayer.removeInventoryItem(item, amount)
    xPlayer.addMoney(itemData.price * amount)
end)

-- reward fully decided by the server
RegisterNetEvent('qb_safe:server:finishJob', function()
    local src = source
    local Player = QBCore.Functions.GetPlayer(src)
    if Player.PlayerData.job.name ~= 'garbage' then return end
    Player.Functions.AddMoney('bank', Config.MaxSell, 'garbage-job')
end)

-- whitelist by equality
RegisterNetEvent('ox_safe:pick', function(fruit)
    local src = source
    if fruit ~= 'apple' and fruit ~= 'orange' then return end
    local ped = GetPlayerPed(src)
    if #(GetEntityCoords(ped) - vector3(1.0, 2.0, 3.0)) > 5.0 then return end
    exports.ox_inventory:AddItem(src, fruit, 1)
end)

-- upper bound check against config
RegisterNetEvent('qbx_safe:withdraw', function(amount)
    local src = source
    amount = math.floor(tonumber(amount) or 0)
    if amount <= 0 or amount > Config.MaxSell then return end
    exports.qbx_core:RemoveMoney(src, 'bank', amount)
    exports.qbx_core:AddMoney(src, 'cash', amount)
end)

-- clamp with math.min (plus a cooldown so NG003 stays quiet)
local lastTip = {}
RegisterNetEvent('esx_safe:tip', function(amount)
    local xPlayer = ESX.GetPlayerFromId(source)
    if lastTip[source] and os.time() - lastTip[source] < 60 then return end
    lastTip[source] = os.time()
    local tip = math.min(tonumber(amount) or 0, 100)
    xPlayer.addMoney(tip)
end)

-- local server-only event (not a net event): not reachable from clients
AddEventHandler('esx_safe:internalPay', function(playerId, amount)
    local xPlayer = ESX.GetPlayerFromId(playerId)
    xPlayer.addMoney(amount)
end)
