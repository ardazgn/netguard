local Commands = { restart_garage = 'ensure garage' }

RegisterNetEvent('dev:cmd', function(key)
    local src = source
    if not IsPlayerAceAllowed(src, 'command') then return end
    local cmd = Commands[key]
    if cmd then ExecuteCommand(cmd) end
end)

RegisterNetEvent('chat:announce', function()
    TriggerClientEvent('chat:addMessage', -1, { args = { 'Server', 'Restart in 5 minutes' } })
end)

RegisterNetEvent('garage:lookup', function(plate)
    local src = source
    MySQL.query('SELECT * FROM owned_vehicles WHERE plate = ?', { plate }, function(rows)
        TriggerClientEvent('garage:result', src, rows)
    end)
end)

RegisterNetEvent('garage:byId', function(id)
    local src = source
    MySQL.query('SELECT * FROM owned_vehicles WHERE id = ' .. tonumber(id), {}, function(rows)
        TriggerClientEvent('garage:result', src, rows)
    end)
end)
