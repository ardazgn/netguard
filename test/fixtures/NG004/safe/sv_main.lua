local QBCore = exports['qb-core']:GetCoreObject()
local Shop = { bread = 5, water = 3 }

RegisterNetEvent('shop:server:buy', function(item)
    local Player = QBCore.Functions.GetPlayer(source)
    local price = Shop[item]
    if not price then return end
    if not Player.Functions.RemoveMoney('cash', price) then return end
    Player.Functions.AddItem(item, 1)
end)
