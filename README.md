# netguard

**Static security scanner for FiveM Lua resources.** netguard reads your resource *before* you deploy it and
finds server net events and callbacks that trust client input — the bugs that money/item spawners and
"trigger executors" abuse every day.

```
npx fivem-netguard .
```

Most FiveM cheating does not need a clever exploit: a cheater opens an executor, calls
`TriggerServerEvent('shop:sell', 'goldbar', 99999)` and the server happily pays out because the handler
used the amount the client sent. Anti-cheats catch this at runtime, after the damage is done. netguard catches it in
code review, in CI, or before you install a resource you bought.

- Understands **ESX** (incl. `xLib` callbacks), **QBCore** (classic `Player.Functions.*` and the newer player API),
  **Qbox** (`qbx_core` exports), **ox_inventory** and **ox_lib**. Framework knowledge lives in JSON data files, so adding a
  framework does not require touching the analyzer.
- Parses **CfxLua** (compound assignment `+=`, backtick hashes, `?.`, `in` unpacking, `/* */` comments, `<const>`).
- Follows values through local variables, table fields, arithmetic and helpers like `tonumber` (intra-function taint
  analysis), and recognises common validation patterns so it doesn't flag handlers that check their inputs.
- Links client `TriggerServerEvent` / callback calls to the server handlers they reach.
- Pretty terminal output, **JSON**, and **SARIF 2.1.0** for GitHub Code Scanning.
- **MCP server** (`netguard mcp`) so AI coding agents can scan the FiveM code they write before handing it over.

## Example

```text
$ netguard ./resources/[shops]/my_shop
netguard — scanned 2 Lua files (1 server, 1 client), 1 net event handler, 1 callback

 HIGH  cl_main.lua:2:5  NG004 client-trigger-to-vulnerable-handler  confidence: medium
  Client sends `'weapon_pistol'`, `1` to server event 'shop:server:buy', whose server handler trusts it (NG001 at sv_main.lua:5).
    1 | RegisterCommand('buy', function()
  > 2 |     TriggerServerEvent('shop:server:buy', 'weapon_pistol', 1)
    3 | end)
  ↳ sv_main.lua:5  NG001: Client-controlled `price` (from parameter `price` of net event 'shop:server:buy') reaches Player.Functions.RemoveMoney ...
  ↳ sv_main.lua:6  NG001: Client-controlled `item` (from parameter `item` of net event 'shop:server:buy') reaches Player.Functions.AddItem ...
  fix: Fix the linked server handler. Send only identifiers (e.g. a shop or job-location id) from the client and let the server decide amounts and items.

 HIGH  sv_main.lua:6:5  NG001 client-controlled-reward  confidence: high
  Client-controlled `item` (from parameter `item` of net event 'shop:server:buy') reaches Player.Functions.AddItem so the client decides what (or how much) it receives.
    5 |     Player.Functions.RemoveMoney('cash', price)
  > 6 |     Player.Functions.AddItem(item, 1)
    7 | end)
  fix: Never trust amounts, item names or job names sent by the client. Compute them on the server (e.g. look them up in a
       server-side Config table keyed by a validated id) or validate them against a server-side whitelist and upper bound before use.

 HIGH  sv_main.lua:11:5  NG006 client-controlled-reward-callback  confidence: high
  Client-controlled `amount` (from parameter `amount` of callback 'bank:server:interest') reaches Player.Functions.AddMoney ...

 MEDIUM  sv_main.lua:5:5  NG001 client-controlled-reward  confidence: high
  Client-controlled `price` (from parameter `price` of net event 'shop:server:buy') reaches Player.Functions.RemoveMoney so the client decides how much it pays.

✖ 5 findings: 4 high, 1 medium
```

(The example is netguard's own test fixture `test/fixtures/NG004/vulnerable`.)

## Installation

```bash
# run without installing (requires Node.js 18+)
npx fivem-netguard .

# or add it to a project / install globally; the command is `netguard`
npm install --save-dev fivem-netguard
npx netguard .
npm install -g fivem-netguard
netguard path/to/resources

# or from source
git clone <this repository> netguard && cd netguard
npm install          # also builds dist/
node dist/cli.js path/to/resources
```

> The npm package is called **fivem-netguard** (the plain `netguard` name on npm belongs to an unrelated package).
> Only use `npx netguard` once fivem-netguard is installed in the project, otherwise use `npx fivem-netguard`.

## Rules

| ID | Severity | What it finds |
|----|----------|---------------|
| **NG001** | high (medium for prices paid, low for client-reported state) | A net event passes a client parameter into a money/item/job function |
| **NG002** | high / medium | A rewarding net event never references `source` (the reward goes to a client-chosen player, or to nobody in particular) |
| **NG003** | low (heuristic) | A rewarding net event has no distance, job/permission, item, payment, server-state or cooldown check |
| **NG004** | inherits | Client code that sends values to a server handler flagged by NG001/NG002/NG005/NG006 (links both locations) |
| **NG005** | critical / high / low | Client input reaches `load`, `ExecuteCommand`, `os.execute`, `SaveResourceFile`, an event name, an SQL string, or is broadcast with `TriggerClientEvent(..., -1, ...)` |
| **NG006** | high | NG001 for server callbacks: `lib.callback.register`, `QBCore.Functions.CreateCallback`, `ESX.RegisterServerCallback`, `xLib.callback.register` |

Every finding has a **confidence** (high/medium/low). Use `--min-confidence medium` to hide the heuristic ones.

### NG001 — client-controlled reward

```lua
-- vulnerable: the client decides how much money it gets
RegisterNetEvent('fishing:sell', function(amount)
    local xPlayer = ESX.GetPlayerFromId(source)
    xPlayer.removeInventoryItem('fish', amount)
    xPlayer.addMoney(amount * 25)
end)
```

```lua
-- safe: bounded by what the player owns, price comes from the server
RegisterNetEvent('fishing:sell', function(amount)
    local xPlayer = ESX.GetPlayerFromId(source)
    amount = math.floor(tonumber(amount) or 0)
    if amount < 1 or amount > xPlayer.getInventoryItem('fish').count then return end
    xPlayer.removeInventoryItem('fish', amount)
    xPlayer.addMoney(amount * Config.FishPrice)
end)
```

What counts as validation: comparing the value against server data (`amount > xPlayer.getInventoryItem(item).count`,
`amount <= Config.Max`), equality whitelists (`item == 'bread'`), lookups (`Config.Items[item]`,
`inventory.getItem(item)`, `xPlayer.canCarryItem(item, n)`), clamping (`math.min(amount, 10)`), or overwriting the value
through a server-side helper (`amount = getValidCount(amount)`). A sign check such as `amount > 0` is **not** enough.

### NG002 — reward without `source`

```lua
-- vulnerable: any client can pay any player
RegisterNetEvent('job:pay', function(targetId)
    local xTarget = ESX.GetPlayerFromId(targetId)
    xTarget.addMoney(1000)
end)
```

```lua
-- safe
RegisterNetEvent('job:pay', function()
    local src = source
    if not activeJobs[src] then return end
    ESX.GetPlayerFromId(src).addMoney(1000)
end)
```

### NG003 — reward with no apparent validation (heuristic)

```lua
-- flagged: can be triggered in a loop from anywhere on the map
RegisterNetEvent('mining:reward', function()
    exports.ox_inventory:AddItem(source, 'stone', 3)
end)
```

```lua
-- not flagged: distance check + cooldown
local last = {}
RegisterNetEvent('mining:reward', function()
    local src = source
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.Mine) > 10.0 then return end
    if last[src] and os.time() - last[src] < 10 then return end
    last[src] = os.time()
    exports.ox_inventory:AddItem(src, 'stone', 3)
end)
```

### NG004 — client trigger linked to a vulnerable handler

```lua
-- client.lua (flagged, linked to the NG001 finding in server.lua)
TriggerServerEvent('shop:server:buy', 'weapon_pistol', 1)
local ok = lib.callback.await('bank:server:interest', false, 250)
```

The fix belongs in the server handler; once it no longer trusts the value, NG004 disappears.
Only literal event names are linked (`'shop:buy'`, or a file-level `local EVENT = 'shop:buy'`).

### NG005 — execution, injection, broadcast

```lua
-- vulnerable
RegisterNetEvent('admin:run', function(cmd) ExecuteCommand(cmd) end)                         -- critical
RegisterNetEvent('garage:find', function(plate)
    MySQL.query('SELECT * FROM owned_vehicles WHERE plate = "' .. plate .. '"')               -- high (SQL injection)
end)
RegisterNetEvent('proxy', function(name, ...) TriggerEvent(name, ...) end)                    -- high
RegisterNetEvent('chat:announce', function(msg) TriggerClientEvent('chat:addMessage', -1, { args = { msg } }) end) -- low
```

```lua
-- safe
RegisterNetEvent('garage:find', function(plate)
    MySQL.query('SELECT * FROM owned_vehicles WHERE plate = ?', { plate })
end)
local Commands = { restart_garage = 'ensure garage' }
RegisterNetEvent('admin:run', function(key)
    if not IsPlayerAceAllowed(source, 'command') then return end
    if Commands[key] then ExecuteCommand(Commands[key]) end
end)
```

Broadcasts of client data are reported at **low** severity (they are a common sync pattern but can be abused to spam or
spoof alerts for everyone) and are skipped when the handler checks a job/ACE permission.
`TriggerClientEvent(clientChosenName, source, ...)` is not reported: it only reaches the caller.

### NG006 — client-controlled reward in callbacks

```lua
-- vulnerable
lib.callback.register('casino:cashout', function(source, chips)
    exports.ox_inventory:AddItem(source, 'money', chips)
end)
```

```lua
-- safe: the server counts the chips
lib.callback.register('casino:cashout', function(source)
    local chips = exports.ox_inventory:GetItemCount(source, 'casino_chips')
    if chips <= 0 then return false end
    exports.ox_inventory:RemoveItem(source, 'casino_chips', chips)
    exports.ox_inventory:AddItem(source, 'money', chips)
end)
```

## How it works

1. **Files and roles.** netguard walks the directory, reads every `fxmanifest.lua` / `__resource.lua` and uses
   `server_scripts` / `client_scripts` / `shared_scripts` (globs included) to decide where each file runs. Files not
   listed fall back to path (`server/`, `sv_*.lua`, `client/`, `cl_*.lua`) and content heuristics.
2. **Parsing.** A line-preserving preprocessor rewrites CfxLua extensions into plain Lua 5.3, then
   [luaparse](https://github.com/fstirlitz/luaparse) builds the AST. Files that still fail to parse are reported as
   warnings and skipped — the scan never crashes on bad input.
3. **Handlers.** `RegisterNetEvent(name, fn)`, `RegisterServerEvent` + `AddEventHandler` (only for events that are
   actually registered as net events, possibly in another file), named handler functions, and framework callbacks.
4. **Taint analysis.** Handler parameters are client-controlled; taint flows through locals, multiple assignment,
   `for ... in pairs(x)`, table fields, arithmetic/concatenation and "transparent" helpers (`tonumber`, `string.*`,
   `:lower()` ...). `source` is never tainted. Server-side lookups (`Config.Items[item]`) produce clean values.
5. **Rules** run on the result; NG004 then links client triggers to flagged handlers.

## Configuration

Create `netguard.config.json` (or `.netguard.json`) in the scanned directory, or pass `--config <file>`:

```json
{
  "ignore": ["[standalone]/**", "**/vendor/**"],
  "rules": {
    "NG003": "off",
    "NG005": "high"
  },
  "failOn": "high",
  "minConfidence": "low",
  "frameworks": ["./netguard/my-framework.json"]
}
```

| Key | Meaning |
|-----|---------|
| `ignore` | Glob patterns (relative to the scan root) to skip. `node_modules`, `.git` and `*.min.lua` are always skipped. |
| `rules` | Per rule: `"off"` or a severity override (`critical`, `high`, `medium`, `low`). |
| `failOn` | Exit with code 1 if a finding at or above this severity exists. `"none"` never fails. Default `high`. |
| `minConfidence` | Hide findings below this confidence. Default `low`. |
| `frameworks` | Extra framework definition files (see below). |

### Inline suppression

```lua
-- netguard-ignore NG001            (applies to the next line)
xPlayer.addMoney(amount)            -- netguard-ignore NG001   (same line)

-- netguard-ignore NG003            (on/above the RegisterNetEvent line: whole handler)
RegisterNetEvent('fishing:catch', function() ... end)

-- netguard-ignore-file NG005       (anywhere in the file)
/* netguard-ignore */               (C-style comments work too; no rule id = all rules)
```

Suppressed findings are counted in the summary so they don't disappear silently.

### Adding a framework

Framework knowledge lives in [`data/frameworks/*.json`](data/frameworks) (schema: [`data/framework.schema.json`](data/framework.schema.json)).
Patterns are dotted callee paths: `xPlayer:addMoney` and `xPlayer.addMoney` both become `xPlayer.addMoney`,
`exports['my_inv']:AddItem` becomes `exports.my_inv.AddItem`, and `*` matches any prefix.

```json
{
  "name": "my_inventory",
  "sinks": [
    { "pattern": "exports.my_inventory.GiveItem", "kind": "reward", "sensitiveArgs": [1, 2], "targetArg": 0 },
    { "pattern": "exports.my_inventory.TakeItem", "kind": "consume", "sensitiveArgs": [] }
  ],
  "validators": { "item": ["exports.my_inventory.HasItem"] }
}
```

Sink kinds: `reward`, `privilege` (jobs/groups), `state` (metadata, use `keyArg`), `charge` (money taken from the
player), `consume` (counts as validation for NG003), `exec`, `eventname`, `sql`. Also available: `events`,
`callbacks` (register + trigger signatures), `broadcast`, `playerGetters`, `transparent`, `sanitizers`.
Pull requests with new frameworks are very welcome — please add a vulnerable/safe fixture pair with them.

## CLI

```
netguard [options] [path ...]
netguard mcp                            start the MCP server on stdio (see "Use with AI agents")

  -f, --format <pretty|json|sarif>      output format (default: pretty)
  -o, --output <file>                   write the report to a file
  -c, --config <file>                   config file
      --fail-on <severity|none>         exit 1 at/above this severity (default: high)
      --rules NG001,NG005               only run these rules
      --min-confidence <low|medium|high>
      --no-color
      --list-rules
```

Exit codes: `0` nothing at/above `--fail-on`, `1` findings at/above `--fail-on`, `2` usage or runtime error.
Set `NETGUARD_DEBUG=1` to print every analysed handler with the sinks and validation evidence netguard saw.

## Use with AI agents (MCP)

`netguard mcp` starts a [Model Context Protocol](https://modelcontextprotocol.io) server on stdio, so coding agents
(Claude Code, Cursor, Claude Desktop, ...) that write FiveM scripts can check their own code for exploitable net events
before handing it to you. The server is read-only: it never writes files, never runs the scanned code and makes no
network requests.

| Tool | Input | What it does |
|------|-------|--------------|
| `scan_security` | `path` (folder or `.lua` file), optional `minSeverity`, `rules` | Scans a resource on disk. Returns a verdict (`fail` / `review` / `pass`), counts, and up to 50 findings (most severe first) with rule, severity, file, line, message, fix, and the linked client trigger / server handler for NG004. Honours `netguard.config.json`. |
| `scan_code` | `code`, `side` (`server` / `client` / `shared`), optional `filename`, `clientCode`, `clientFilename` | Scans a Lua snippet in memory, so the agent can check code before writing it. Pass the client code as `clientCode` to get NG004 links. A snippet that does not parse returns an error. |
| `list_rules` | none | Every rule with its default severity, description, fix, and a vulnerable and a safe example. |

Relative paths resolve against the server's working directory (the project folder in Claude Code and Cursor). For
Claude Desktop, ask for absolute paths.

**Claude Code**

```bash
claude mcp add netguard -- npx -y fivem-netguard mcp
# share it with your team (writes .mcp.json in the project):
claude mcp add --scope project netguard -- npx -y fivem-netguard mcp
```

or commit a `.mcp.json` in the project root:

```json
{
  "mcpServers": {
    "netguard": {
      "command": "npx",
      "args": ["-y", "fivem-netguard", "mcp"]
    }
  }
}
```

On native Windows (not WSL), wrap `npx` with `cmd /c`: `claude mcp add netguard -- cmd /c npx -y fivem-netguard mcp`,
or `"command": "cmd", "args": ["/c", "npx", "-y", "fivem-netguard", "mcp"]`.

**Cursor**: `.cursor/mcp.json` in the project (or `~/.cursor/mcp.json` for every project):

```json
{
  "mcpServers": {
    "netguard": {
      "command": "npx",
      "args": ["-y", "fivem-netguard", "mcp"]
    }
  }
}
```

**Claude Desktop**: Settings → Developer → Edit Config (`claude_desktop_config.json`, in
`~/Library/Application Support/Claude/` on macOS and `%APPDATA%\Claude\` on Windows):

```json
{
  "mcpServers": {
    "netguard": {
      "command": "npx",
      "args": ["-y", "fivem-netguard", "mcp"]
    }
  }
}
```

Restart the app after editing. If netguard is installed locally instead, use `"command": "node"` and
`"args": ["/absolute/path/to/netguard/dist/cli.js", "mcp"]`.

**Tell the agent to use it.** Put this line in your `CLAUDE.md` / `AGENTS.md` (or Cursor rules):

```markdown
After editing FiveM server code, run the netguard scan_security tool and fix high findings.
```

The tool descriptions already ask the agent to scan after writing server event handlers, callbacks and money/item
code, but an explicit project rule makes it much more reliable. The same limitations apply as for the CLI: no findings
is not proof the code is safe, and `scan_code` only sees the code it is given (helpers in other files are unknown).

## GitHub Code Scanning

netguard writes SARIF 2.1.0 with `security-severity` scores, so findings show up as code scanning alerts on pull requests.

```yaml
# .github/workflows/netguard.yml
name: netguard
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - name: Run netguard
        run: npx --yes fivem-netguard . --format sarif --output netguard.sarif --fail-on none
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: netguard.sarif
          category: netguard
      - name: Fail on high severity
        run: npx --yes fivem-netguard . --fail-on high
```

Run netguard from the repository root (or a sub-directory of it) so SARIF paths resolve to the right files.

## Limitations

netguard is a **heuristic static analyser**. Treat its output as review hints, not as proof.

- **False positives are possible.** A handler may be validated in ways netguard does not recognise (a helper function
  in another file, a state machine spread across several events, an anti-cheat resource). Suppress them with
  `-- netguard-ignore` and, if the pattern is common, open an issue.
- **False negatives are possible.** The analysis is intra-function: taint does not flow into or out of helper functions
  defined elsewhere, through `TriggerEvent` chains, globals shared between events, or `exports` of other resources.
  It is flow-insensitive (a check anywhere in the handler counts) and name-based (shadowed variables are not tracked).
- **Validation is recognised by shape, not proven.** `if amount > Config.Max then return end` and
  `if amount <= Config.Max then ... end` both count as "validated"; netguard does not check which branch the reward is in.
- **Lua only.** JavaScript / C# resources and NUI callbacks (`RegisterNUICallback`, client-side) are not analysed.
- **Event names** must be literal strings, simple concatenations or file-level constants to be linked across files.
- **CfxLua** rewrites are approximations for analysis (e.g. `a *= b + c` becomes `a = a * b + c`); a file that cannot be
  parsed is reported and skipped.
- Severity reflects the *pattern*, not your server: a "high" NG001 behind an admin-only ACE check may be harmless.

## Development

```bash
npm install
npm run build      # tsc → dist/
npm test           # build + vitest (rule fixtures, parser, outputs, CLI, MCP server)
node dist/cli.js test/fixtures/NG001/vulnerable
```

Each rule has a vulnerable and a safe fixture under `test/fixtures/<rule>/`. Add one for every new rule or framework.

## Responsible disclosure

If netguard finds a real vulnerability in someone else's resource, report it privately to the author and give them
time to fix it before talking about it publicly.

## License

[MIT](LICENSE) © Arda Ozgun
