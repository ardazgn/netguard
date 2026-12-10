local QBCore = exports['qb-core']:GetCoreObject()
local pending = {}

lib.callback.register('casino:server:cashout', function(source)
    local chips = exports.ox_inventory:GetItemCount(source, 'casino_chips')
    if chips <= 0 then return false end
    exports.ox_inventory:RemoveItem(source, 'casino_chips', chips)
    exports.ox_inventory:AddItem(source, 'money', chips)
    return true
end)

QBCore.Functions.CreateCallback('lottery:server:claim', function(source, cb, ticketId)
    local prize = pending[ticketId]
    if not prize or prize.owner ~= source then return cb(false) end
    pending[ticketId] = nil
    local Player = QBCore.Functions.GetPlayer(source)
    Player.Functions.AddMoney('bank', prize.amount)
    cb(true)
end)
