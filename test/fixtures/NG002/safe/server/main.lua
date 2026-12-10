local ESX = exports['es_extended']:getSharedObject()
local onDuty = {}

RegisterNetEvent('safe:payPlayer', function()
    local src = source
    if not onDuty[src] then return end
    local xPlayer = ESX.GetPlayerFromId(src)
    xPlayer.addMoney(1000)
end)

RegisterNetEvent('safe:giveBread', function()
    local playerId = source
    if not onDuty[playerId] then return end
    exports.ox_inventory:AddItem(playerId, 'bread', 1)
end)
