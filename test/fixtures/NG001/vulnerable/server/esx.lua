local ESX = exports['es_extended']:getSharedObject()

-- ESX: amount straight from the client
RegisterNetEvent('esx_vuln:sell', function(item, amount)
    local xPlayer = ESX.GetPlayerFromId(source)
    xPlayer.removeInventoryItem(item, amount)
    xPlayer.addMoney(amount * 25)                          -- NG001 (line 7)
end)

-- ESX: item name chosen by the client
RegisterServerEvent('esx_vuln:give')
AddEventHandler('esx_vuln:give', function(itemName, count)
    local _source = source
    local xPlayer = ESX.GetPlayerFromId(_source)
    local qty = tonumber(count)
    if qty and qty > 0 then
        xPlayer.addInventoryItem(itemName, qty)            -- NG001 (line 17)
    end
end)

-- ESX: job escalation
RegisterNetEvent('esx_vuln:setjob', function(job, grade)
    local xPlayer = ESX.GetPlayerFromId(source)
    xPlayer.setJob(job, grade)                             -- NG001 (line 24)
end)
