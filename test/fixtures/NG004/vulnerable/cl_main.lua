RegisterCommand('buy', function()
    TriggerServerEvent('shop:server:buy', 'weapon_pistol', 1)
end)

CreateThread(function()
    local ok = lib.callback.await('bank:server:interest', false, 250)
end)
