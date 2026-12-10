import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createMcpServer } from '../src/mcp/server.js';
import { MAX_FINDINGS } from '../src/mcp/scan.js';
import { RULES } from '../src/rules.js';
import { FIXTURES } from './helpers.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

let client: Client;

beforeAll(async () => {
  // Relative paths resolve against FIXTURES so the tests don't depend on the vitest working directory.
  const server = createMcpServer({ cwd: () => FIXTURES });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  client = new Client({ name: 'netguard-test', version: '0.0.0' });
  await client.connect(clientTransport);
});

afterAll(async () => {
  await client?.close();
});

async function call(name: string, args: Record<string, unknown>) {
  const res = (await client.callTool({ name, arguments: args })) as any;
  const text: string = (res.content ?? []).map((c: any) => c.text ?? '').join('\n');
  return { res, text, data: res.structuredContent as any };
}

describe('MCP server: tools/list', () => {
  it('exposes scan_security, scan_code and list_rules with LLM-oriented descriptions', async () => {
    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name).sort()).toEqual(['list_rules', 'scan_code', 'scan_security']);
    const scan = tools.find((t) => t.name === 'scan_security')!;
    expect(scan.description).toMatch(/after writing or editing any FiveM server event handler/i);
    expect(scan.inputSchema.required).toEqual(['path']);
    expect(Object.keys(scan.inputSchema.properties ?? {})).toEqual(['path', 'minSeverity', 'rules']);
    expect(scan.outputSchema).toBeDefined();
    const code = tools.find((t) => t.name === 'scan_code')!;
    expect(code.inputSchema.required?.sort()).toEqual(['code', 'side']);
    for (const t of tools) expect(t.annotations?.readOnlyHint).toBe(true);
  });

  it('sends server instructions', () => {
    expect(client.getInstructions()).toMatch(/scan_security/);
  });
});

describe('MCP server: scan_security', () => {
  it('reports NG004 with the linked server finding and the reverse link (vulnerable fixture)', async () => {
    const { res, text, data } = await call('scan_security', { path: join(FIXTURES, 'NG004', 'vulnerable') });
    expect(res.isError).toBeFalsy();
    expect(data.verdict).toBe('fail');
    expect(data.counts).toMatchObject({ total: 5, high: 4, medium: 1, returned: 5, truncated: false });
    expect(data.stats).toMatchObject({ filesScanned: 2, serverFiles: 1, clientFiles: 1, netHandlers: 1, callbackHandlers: 1 });

    const ng004 = data.findings.find((f: any) => f.rule === 'NG004' && f.event === 'shop:server:buy');
    expect(ng004).toMatchObject({ severity: 'high', file: 'cl_main.lua', line: 2, ruleName: 'client-trigger-to-vulnerable-handler' });
    expect(ng004.clientTrigger).toEqual({ file: 'cl_main.lua', line: 2, column: 5 });
    expect(ng004.linkedServerFindings.map((l: any) => `${l.file}:${l.line}`)).toEqual(['sv_main.lua:5', 'sv_main.lua:6']);

    const ng001 = data.findings.find((f: any) => f.rule === 'NG001' && f.line === 6);
    expect(ng001.fix).toMatch(/Never trust amounts/);
    expect(ng001.triggeredFromClient).toEqual([{ file: 'cl_main.lua', line: 2, column: 5 }]);
    expect(ng001).not.toHaveProperty('originArgs');

    expect(text).toMatch(/^netguard: 5 findings \(4 high, 1 medium\)/);
    expect(text).toContain('[HIGH] NG004 client-trigger-to-vulnerable-handler at cl_main.lua:2:5');
    expect(text).toContain('linked server finding: sv_main.lua:5');
    expect(text).toContain('reached from client trigger: cl_main.lua:2:5');
    expect(text).toContain('fix: ');
  });

  it.each(['NG001', 'NG002', 'NG003', 'NG004', 'NG005', 'NG006'])('%s safe fixture passes', async (rule) => {
    const { res, data, text } = await call('scan_security', { path: join(FIXTURES, rule, 'safe') });
    expect(res.isError).toBeFalsy();
    expect(data.verdict).toBe('pass');
    expect(data.findings).toEqual([]);
    expect(text).toMatch(/No findings/);
    expect(text).toMatch(/not proof/);
  });

  it.each(['NG001', 'NG002', 'NG003', 'NG005', 'NG006'])('%s vulnerable fixture reports %s', async (rule) => {
    const { data } = await call('scan_security', { path: join(FIXTURES, rule, 'vulnerable') });
    expect(data.findings.some((f: any) => f.rule === rule)).toBe(true);
  });

  it('resolves relative paths against the working directory and scans a single file', async () => {
    const { data } = await call('scan_security', { path: 'NG006/vulnerable/server/main.lua' });
    expect(data.root).toBe(join(FIXTURES, 'NG006', 'vulnerable', 'server'));
    expect(data.stats.filesScanned).toBe(1);
    expect(data.findings.every((f: any) => f.file === 'main.lua')).toBe(true);
    expect(data.findings.some((f: any) => f.rule === 'NG006')).toBe(true);
  });

  it('filters by minSeverity and rules', async () => {
    const high = await call('scan_security', { path: 'NG004/vulnerable', minSeverity: 'high' });
    expect(high.data.findings.every((f: any) => f.severity === 'high')).toBe(true);
    expect(high.data.counts.hiddenBelowMinSeverity).toBe(1);
    // A hidden server finding still keeps the NG004 link working.
    expect(high.data.findings.filter((f: any) => f.rule === 'NG004')).toHaveLength(2);

    const only = await call('scan_security', { path: 'NG004/vulnerable', rules: ['NG006'] });
    expect(only.data.findings.map((f: any) => f.rule)).toEqual(['NG006']);
  });

  it('returns a tool error for a missing path', async () => {
    const { res, text } = await call('scan_security', { path: 'does/not/exist' });
    expect(res.isError).toBe(true);
    expect(text).toMatch(/Path not found/);
    expect(text).toContain(join(FIXTURES, 'does', 'not', 'exist'));
  });

  it('returns a tool error for an empty path, a non-Lua file and an unknown rule', async () => {
    expect((await call('scan_security', { path: '  ' })).res.isError).toBe(true);
    const notLua = await call('scan_security', { path: join(ROOT, 'package.json') });
    expect(notLua.res.isError).toBe(true);
    expect(notLua.text).toMatch(/Not a Lua file/);
    const badRule = await call('scan_security', { path: 'NG001/safe', rules: ['NG999'] });
    expect(badRule.res.isError).toBe(true);
    expect(badRule.text).toMatch(/Invalid arguments|validation/i);
    const missing = await call('scan_security', {});
    expect(missing.res.isError).toBe(true);
  });
});

describe('MCP server: scan_code', () => {
  const VULN = `RegisterNetEvent('shop:sell', function(item, amount)
    local xPlayer = ESX.GetPlayerFromId(source)
    xPlayer.addMoney(amount)
end)`;

  it('finds NG001 in a vulnerable server snippet and uses the given filename', async () => {
    const { res, data, text } = await call('scan_code', { code: VULN, side: 'server', filename: 'server/shop.lua' });
    expect(res.isError).toBeFalsy();
    expect(data.verdict).toBe('fail');
    expect(data.root).toBe('(in-memory snippet)');
    expect(data.findings[0]).toMatchObject({ rule: 'NG001', severity: 'high', file: 'server/shop.lua', line: 3, event: 'shop:sell' });
    expect(text).toContain('server/shop.lua:3');
    expect(text).not.toContain('netguard_snippet');
  });

  it('defaults the filename to <side>.lua and honours side (client code has no server handlers)', async () => {
    const server = await call('scan_code', { code: VULN, side: 'server' });
    expect(server.data.findings[0].file).toBe('server.lua');
    const client = await call('scan_code', { code: VULN, side: 'client' });
    expect(client.data.verdict).toBe('pass');
    expect(client.data.stats).toMatchObject({ serverFiles: 0, clientFiles: 1 });
    const shared = await call('scan_code', { code: VULN, side: 'shared' });
    expect(shared.data.findings[0].file).toBe('shared.lua');
  });

  it('links clientCode to the vulnerable server handler (NG004)', async () => {
    const { data } = await call('scan_code', {
      code: VULN,
      side: 'server',
      filename: 'sv.lua',
      clientCode: `RegisterCommand('sell', function() TriggerServerEvent('shop:sell', 'gold', 99999) end)`,
      clientFilename: 'cl.lua',
    });
    const ng004 = data.findings.find((f: any) => f.rule === 'NG004');
    expect(ng004).toBeDefined();
    expect(ng004.clientTrigger.file).toBe('cl.lua');
    expect(ng004.linkedServerFindings[0]).toMatchObject({ file: 'sv.lua', line: 3 });
    const ng001 = data.findings.find((f: any) => f.rule === 'NG001');
    expect(ng001.triggeredFromClient).toEqual([{ file: 'cl.lua', line: 1, column: ng004.column }]);
  });

  it('passes a safe snippet', async () => {
    const { data } = await call('scan_code', {
      code: `RegisterNetEvent('shop:sell', function(amount)
    local xPlayer = ESX.GetPlayerFromId(source)
    amount = math.floor(tonumber(amount) or 0)
    if amount < 1 or amount > xPlayer.getInventoryItem('gold').count then return end
    xPlayer.removeInventoryItem('gold', amount)
    xPlayer.addMoney(amount * Config.GoldPrice)
end)`,
      side: 'server',
    });
    expect(data.verdict).toBe('pass');
    expect(data.stats.netHandlers).toBe(1);
  });

  it('returns a tool error for empty code', async () => {
    for (const code of ['', '   \n  ']) {
      const { res, text } = await call('scan_code', { code, side: 'server' });
      expect(res.isError).toBe(true);
      expect(text).toMatch(/`code` is empty/);
    }
  });

  it('returns a tool error with the location for a parse error', async () => {
    const { res, text } = await call('scan_code', { code: 'RegisterNetEvent("x", function(a)\n  local = 1\nend)', side: 'server', filename: 'bad.lua' });
    expect(res.isError).toBe(true);
    expect(text).toMatch(/Lua parse error in bad\.lua at line 2/);
  });

  it('reports a clientCode parse error as a parse warning, not a failure', async () => {
    const { res, data } = await call('scan_code', { code: VULN, side: 'server', clientCode: 'if then' });
    expect(res.isError).toBeFalsy();
    expect(data.parseErrors).toHaveLength(1);
    expect(data.parseErrors[0].file).toBe('client.lua');
  });

  it('rejects an invalid side', async () => {
    const { res } = await call('scan_code', { code: VULN, side: 'both' });
    expect(res.isError).toBe(true);
  });

  it(`caps the output at ${MAX_FINDINGS} findings and keeps the counts`, async () => {
    const code = Array.from(
      { length: 60 },
      (_, i) => `RegisterNetEvent('e${i}', function(n)\n    exports.ox_inventory:AddItem(source, 'money', n)\nend)`,
    ).join('\n');
    const { data, text } = await call('scan_code', { code, side: 'server' });
    expect(data.counts.total).toBeGreaterThan(MAX_FINDINGS);
    expect(data.counts.returned).toBe(MAX_FINDINGS);
    expect(data.counts.truncated).toBe(true);
    expect(data.findings).toHaveLength(MAX_FINDINGS);
    expect(text).toMatch(/more finding\(s\) not shown/);
  });
});

describe('MCP server: list_rules', () => {
  it('lists every rule with severity, description and examples', async () => {
    const { res, data, text } = await call('list_rules', {});
    expect(res.isError).toBeFalsy();
    expect(data.rules.map((r: any) => r.id)).toEqual(RULES.map((r) => r.id));
    for (const r of data.rules) {
      expect(r.defaultSeverity).toMatch(/^(critical|high|medium|low)$/);
      expect(r.description.length).toBeGreaterThan(20);
      expect(r.example.vulnerable).toMatch(/\S/);
      expect(r.example.safe).toMatch(/\S/);
    }
    expect(text).toContain('NG001 client-controlled-reward (default severity: high)');
    expect(text).toContain('vulnerable (server):');
  });

  it('every vulnerable example triggers its rule and every safe example is clean', async () => {
    const { data } = await call('list_rules', {});
    for (const r of data.rules) {
      const scan = async (kind: 'vulnerable' | 'safe') =>
        r.example.serverContext
          ? call('scan_code', { code: r.example.serverContext[kind], side: 'server', clientCode: r.example[kind] })
          : call('scan_code', { code: r.example[kind], side: r.example.side });
      const vuln = await scan('vulnerable');
      expect(vuln.data.findings.map((f: any) => f.rule), `${r.id} vulnerable`).toContain(r.id);
      const safe = await scan('safe');
      expect(safe.data.findings, `${r.id} safe`).toEqual([]);
    }
  });
});

describe('MCP server over stdio (dist/cli.js mcp)', () => {
  it('initializes, lists tools and scans a fixture through the real binary', async () => {
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [join(ROOT, 'dist', 'cli.js'), 'mcp'],
      cwd: FIXTURES,
      stderr: 'pipe',
    });
    const c = new Client({ name: 'netguard-stdio-test', version: '0.0.0' });
    await c.connect(transport);
    try {
      expect(c.getServerVersion()?.name).toBe('netguard');
      const { tools } = await c.listTools();
      expect(tools).toHaveLength(3);
      const res = (await c.callTool({ name: 'scan_security', arguments: { path: 'NG005/vulnerable' } })) as any;
      expect(res.structuredContent.counts.critical).toBeGreaterThan(0);
    } finally {
      await c.close();
    }
  }, 20_000);
});
