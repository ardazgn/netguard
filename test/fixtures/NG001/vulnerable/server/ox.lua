-- CfxLua syntax on purpose: compound assignment, backticks, safe navigation
local function onCraft(recipe, count)
    local src = source
    local total = 0
    total += count
    local hash = `WEAPON_PISTOL`
    local ped = GetPlayerPed(src)
    if ped?.x then end
    exports.ox_inventory:AddItem(src, recipe, total)               -- NG001 (line 9)
end
RegisterNetEvent('ox_vuln:craft', onCraft)

RegisterNetEvent('qbx_vuln:pay', function(amount)
    local src = source
    exports.qbx_core:AddMoney(src, 'bank', amount)                 -- NG001 (line 15)
end)
