local QBCore = exports['qb-core']:GetCoreObject()

RegisterNetEvent('shop:server:buy', function(item, price)
    local Player = QBCore.Functions.GetPlayer(source)
    Player.Functions.RemoveMoney('cash', price)
    Player.Functions.AddItem(item, 1)
end)

lib.callback.register('bank:server:interest', function(source, amount)
    local Player = QBCore.Functions.GetPlayer(source)
    Player.Functions.AddMoney('bank', amount)
    return true
end)
