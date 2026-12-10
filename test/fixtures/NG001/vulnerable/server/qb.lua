local QBCore = exports['qb-core']:GetCoreObject()

RegisterNetEvent('qb-vuln:server:reward', function(data)
    local src = source
    local Player = QBCore.Functions.GetPlayer(src)
    Player.Functions.AddMoney('cash', data.amount, 'job-reward')   -- NG001 (line 6)
end)

RegisterNetEvent('qb-vuln:server:loot', function(args)
    local src = source
    local Player = QBCore.Functions.GetPlayer(src)
    for i = 1, args.count do                                        -- loop count controlled by client
        Player.Functions.AddItem('goldbar', 1)                      -- NG001 (line 13)
    end
end)
