import type { Severity } from './types.js';

export interface RuleMeta {
  id: string;
  name: string;
  title: string;
  description: string;
  fix: string;
  defaultSeverity: Severity;
  tags: string[];
}

export const RULES: RuleMeta[] = [
  {
    id: 'NG001',
    name: 'client-controlled-reward',
    title: 'Net event passes client-controlled value into a reward function',
    description:
      'A server net event handler forwards a parameter sent by the client into a money/item/job function ' +
      '(e.g. xPlayer.addMoney, Player.Functions.AddItem, exports.ox_inventory:AddItem). ' +
      'Any player can trigger the event with arbitrary values using an executor.',
    fix:
      'Never trust amounts, item names or job names sent by the client. Compute them on the server ' +
      '(e.g. look them up in a server-side Config table keyed by a validated id) or validate them against a ' +
      'server-side whitelist and upper bound before use.',
    defaultSeverity: 'high',
    tags: ['security', 'fivem', 'cheat', 'external/cwe/cwe-602'],
  },
  {
    id: 'NG002',
    name: 'reward-without-source',
    title: 'Rewarding net event never references `source`',
    description:
      'A net event handler gives money/items but never reads `source`, so the player receiving the reward is not ' +
      'the player who triggered the event (often a client-supplied player id is used instead).',
    fix:
      'Resolve the player from `source` (local src = source; ESX.GetPlayerFromId(src) / QBCore.Functions.GetPlayer(src)) ' +
      'instead of a player id sent by the client.',
    defaultSeverity: 'high',
    tags: ['security', 'fivem', 'cheat', 'external/cwe/cwe-639'],
  },
  {
    id: 'NG003',
    name: 'unvalidated-reward',
    title: 'Rewarding net event has no apparent validation',
    description:
      'A net event handler rewards the player but contains no distance check, job/permission check, item ' +
      'requirement, payment or cooldown. A cheater can usually trigger it in a loop from anywhere on the map. ' +
      'This rule is a heuristic and may report handlers that are validated elsewhere.',
    fix:
      'Validate server-side that the player is allowed to receive the reward right now: check distance ' +
      '(#(GetEntityCoords(GetPlayerPed(src)) - Config.Location) < 5.0), job/permission, required items, and add a ' +
      'per-player cooldown. Keep the state machine on the server (e.g. activeJobs[src]).',
    defaultSeverity: 'low',
    tags: ['security', 'fivem', 'cheat', 'heuristic'],
  },
  {
    id: 'NG004',
    name: 'client-trigger-to-vulnerable-handler',
    title: 'Client sends values to a vulnerable server handler',
    description:
      'Client code triggers a server event or callback with arguments that the matching server handler trusts. ' +
      'The client-side call shows how the exploit is reached; the fix belongs in the server handler.',
    fix:
      'Fix the linked server handler. Send only identifiers (e.g. a shop or job-location id) from the client and let ' +
      'the server decide amounts and items.',
    defaultSeverity: 'high',
    tags: ['security', 'fivem', 'cheat'],
  },
  {
    id: 'NG005',
    name: 'client-controlled-execution',
    title: 'Net event allows code/command/query execution or broadcasts client input',
    description:
      'A net event handler passes client input into load/loadstring/ExecuteCommand/os.execute/SaveResourceFile, ' +
      'uses it as an event name for TriggerEvent/TriggerClientEvent, concatenates it into an SQL query, or ' +
      'broadcasts it to every player with TriggerClientEvent(..., -1, ...).',
    fix:
      'Never execute or concatenate client input. Use parameterised queries (MySQL.query(sql, { value })), map ' +
      'client choices to a fixed server-side list of commands/events, and validate/rate-limit anything broadcast to all players.',
    defaultSeverity: 'critical',
    tags: ['security', 'fivem', 'injection', 'external/cwe/cwe-94', 'external/cwe/cwe-89'],
  },
  {
    id: 'NG006',
    name: 'client-controlled-reward-callback',
    title: 'Server callback passes client-controlled value into a reward function',
    description:
      'Same as NG001 for server callbacks (lib.callback.register, QBCore.Functions.CreateCallback, ' +
      'ESX.RegisterServerCallback). Callbacks are just as easy to call with forged arguments as net events.',
    fix:
      'Treat every callback argument as attacker-controlled. Compute amounts/items on the server or validate them ' +
      'against a server-side whitelist and upper bound.',
    defaultSeverity: 'high',
    tags: ['security', 'fivem', 'cheat', 'external/cwe/cwe-602'],
  },
];

export const RULES_BY_ID: Record<string, RuleMeta> = Object.fromEntries(RULES.map((r) => [r.id, r]));
