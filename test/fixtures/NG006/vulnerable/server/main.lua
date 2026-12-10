local ESX = exports['es_extended']:getSharedObject()
local QBCore = exports['qb-core']:GetCoreObject()

lib.callback.register('casino:server:cashout', function(source, chips)
    exports.ox_inventory:AddItem(source, 'money', chips)
    return true
end)

QBCore.Functions.CreateCallback('lottery:server:claim', function(source, cb, prize)
    local Player = QBCore.Functions.GetPlayer(source)
    Player.Functions.AddMoney('bank', prize)
    cb(true)
end)

ESX.RegisterServerCallback('loot:claim', function(source, cb, item, count)
    local xPlayer = ESX.GetPlayerFromId(source)
    xPlayer.addInventoryItem(item, count)
    cb(true)
end)
