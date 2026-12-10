local QBCore = exports['qb-core']:GetCoreObject()

RegisterNetEvent('fishing:server:catch', function()
    local src = source
    local Player = QBCore.Functions.GetPlayer(src)
    Player.Functions.AddItem('fish', 1)
end)

RegisterNetEvent('mining:server:reward', function()
    local src = source
    exports.ox_inventory:AddItem(src, 'stone', 3)
end)
