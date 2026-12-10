local ESX = exports['es_extended']:getSharedObject()

RegisterNetEvent('vuln:payPlayer', function(targetId)
    local xTarget = ESX.GetPlayerFromId(targetId)
    xTarget.addMoney(1000)                        -- reward goes to client-chosen player
end)

RegisterNetEvent('vuln:giveBread', function(playerId)
    exports.ox_inventory:AddItem(playerId, 'bread', 1)
end)
