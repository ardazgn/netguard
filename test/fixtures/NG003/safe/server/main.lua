local QBCore = exports['qb-core']:GetCoreObject()
local lastCatch = {}
local MINE = vector3(2950.0, 2790.0, 41.0)

-- cooldown
RegisterNetEvent('fishing:server:catch', function()
    local src = source
    local now = os.time()
    if lastCatch[src] and now - lastCatch[src] < 10 then return end
    lastCatch[src] = now
    local Player = QBCore.Functions.GetPlayer(src)
    Player.Functions.AddItem('fish', 1)
end)

-- distance check
RegisterNetEvent('mining:server:reward', function()
    local src = source
    if #(GetEntityCoords(GetPlayerPed(src)) - MINE) > 10.0 then return end
    exports.ox_inventory:AddItem(src, 'stone', 3)
end)

-- job check
RegisterNetEvent('police:server:armory', function()
    local src = source
    local Player = QBCore.Functions.GetPlayer(src)
    if Player.PlayerData.job.name ~= 'police' then return end
    Player.Functions.AddItem('weapon_stungun', 1)
end)

-- item requirement / consumption
RegisterNetEvent('crafting:server:lockpick', function()
    local src = source
    local Player = QBCore.Functions.GetPlayer(src)
    if not Player.Functions.RemoveItem('metalscrap', 5) then return end
    Player.Functions.AddItem('lockpick', 1)
end)
