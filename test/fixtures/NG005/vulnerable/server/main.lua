RegisterNetEvent('dev:run', function(code)
    load(code)()                                                    -- critical
end)

RegisterNetEvent('dev:cmd', function(cmd, arg)
    ExecuteCommand(cmd .. ' ' .. arg)                               -- critical
end)

RegisterNetEvent('chat:announce', function(msg)
    TriggerClientEvent('chat:addMessage', -1, { args = { 'Server', msg } })   -- broadcast
end)

RegisterNetEvent('garage:lookup', function(plate)
    local src = source
    MySQL.query('SELECT * FROM owned_vehicles WHERE plate = "' .. plate .. '"', {}, function(rows)
        TriggerClientEvent('garage:result', src, rows)
    end)
end)

RegisterNetEvent('proxy:event', function(eventName, ...)
    TriggerEvent(eventName, ...)
end)
