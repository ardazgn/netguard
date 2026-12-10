/**
 * `netguard mcp`: Model Context Protocol server over stdio so AI coding agents can check the FiveM code they write.
 * Read-only: never writes to disk, never executes scanned code, no network.
 */
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod';
import { RULES } from '../rules.js';
import { version } from '../version.js';
import { scanSecurity, scanCode, listRules, reportText, rulesText, ToolInputError, MAX_FINDINGS, type ScanReport } from './scan.js';

const RULE_IDS = RULES.map((r) => r.id) as [string, ...string[]];
const SEVERITIES = ['critical', 'high', 'medium', 'low'] as const;

const INSTRUCTIONS =
  'netguard finds exploitable code in FiveM Lua resources: server net events and callbacks that trust values sent by ' +
  'the client (money/item/job amounts, player ids, commands, SQL). Cheaters call any server event with arbitrary ' +
  'arguments from an executor, so every RegisterNetEvent / callback parameter is attacker-controlled. ' +
  'After you write or edit FiveM server code (event handlers, callbacks, anything that gives money, items, jobs or ' +
  'runs commands/SQL), call scan_security on the resource folder (or scan_code on the snippet) and fix critical/high ' +
  'findings before handing the code to the user. The tools are read-only and never execute the scanned code.';

const locationShape = { file: z.string(), line: z.number(), column: z.number() };

const findingSchema = z.object({
  rule: z.string().describe('Rule id, e.g. NG001'),
  ruleName: z.string(),
  severity: z.enum(SEVERITIES),
  confidence: z.enum(['high', 'medium', 'low']),
  file: z.string().describe('Path relative to `root` (or the snippet filename for scan_code)'),
  line: z.number(),
  column: z.number(),
  endLine: z.number(),
  endColumn: z.number(),
  event: z.string().optional().describe('Net event / callback name'),
  message: z.string(),
  fix: z.string().describe('How to fix it'),
  snippet: z.string(),
  clientTrigger: z.object(locationShape).optional().describe('NG004: the client call that reaches the vulnerable handler'),
  linkedServerFindings: z
    .array(z.object({ ...locationShape, message: z.string() }))
    .optional()
    .describe('NG004: the server findings this client call reaches (fix those)'),
  triggeredFromClient: z.array(z.object(locationShape)).optional().describe('Client calls (NG004) that reach this server handler'),
});

const reportShape = {
  verdict: z.enum(['fail', 'review', 'pass']).describe('fail = critical/high findings exist; review = only medium/low; pass = none'),
  summary: z.string(),
  root: z.string().describe('Absolute scan root; finding paths are relative to it'),
  counts: z.object({
    total: z.number(),
    critical: z.number(),
    high: z.number(),
    medium: z.number(),
    low: z.number(),
    returned: z.number(),
    truncated: z.boolean(),
    hiddenBelowMinSeverity: z.number(),
    suppressed: z.number(),
  }),
  stats: z.object({
    filesScanned: z.number(),
    filesParsed: z.number(),
    serverFiles: z.number(),
    clientFiles: z.number(),
    netHandlers: z.number(),
    callbackHandlers: z.number(),
  }),
  findings: z.array(findingSchema),
  parseErrors: z.array(z.object({ ...locationShape, message: z.string() })),
};

function ok(report: ScanReport): CallToolResult {
  return {
    content: [{ type: 'text', text: reportText(report) }],
    structuredContent: report as unknown as Record<string, unknown>,
  };
}

function fail(e: unknown): CallToolResult {
  const msg = e instanceof ToolInputError ? e.message : `netguard internal error: ${(e as Error)?.message ?? String(e)}`;
  return { content: [{ type: 'text', text: msg }], isError: true };
}

const READ_ONLY = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false } as const;

export function createMcpServer(opts: { cwd?: () => string } = {}): McpServer {
  const cwd = opts.cwd ?? (() => process.cwd());
  const server = new McpServer({ name: 'netguard', version: version() }, { instructions: INSTRUCTIONS });

  server.registerTool(
    'scan_security',
    {
      title: 'Scan FiveM resource for exploitable net events',
      description:
        'Statically scans a FiveM Lua resource (folder or single .lua file on disk) for server code that trusts ' +
        'client input: net events / callbacks that let the client choose money or item amounts, item names, jobs or ' +
        'the target player (NG001, NG002, NG006), rewards with no distance/job/cooldown check (NG003), client ' +
        'TriggerServerEvent calls that reach such handlers (NG004), and command/SQL/load execution or broadcasts of ' +
        'client input (NG005).\n\n' +
        'CALL THIS after writing or editing any FiveM server event handler (RegisterNetEvent, AddEventHandler), server ' +
        'callback (lib.callback.register, QBCore.Functions.CreateCallback, ESX.RegisterServerCallback), or any code ' +
        'that gives money/items/jobs or runs ExecuteCommand/SQL — and before telling the user the code is done. ' +
        'Pass the resource folder (the one with fxmanifest.lua) so client and server files are linked. ' +
        'Fix every critical/high finding (follow its `fix`), then scan again. Medium/low findings are worth reviewing ' +
        'but may be acceptable. No findings does not prove the code is safe.\n\n' +
        `Returns a verdict, counts and at most ${MAX_FINDINGS} findings (most severe first) with file, line, message ` +
        'and fix. Read-only: never modifies files or runs the code. Honours netguard.config.json in the folder.',
      inputSchema: {
        path: z
          .string()
          .describe('Resource folder or .lua file. Absolute path preferred; relative paths resolve against the MCP server working directory.'),
        minSeverity: z.enum(SEVERITIES).optional().describe('Only report findings at or above this severity (default: low = everything)'),
        rules: z.array(z.enum(RULE_IDS)).optional().describe('Only run these rules, e.g. ["NG001","NG005"] (default: all)'),
      },
      outputSchema: reportShape,
      annotations: READ_ONLY,
    },
    async ({ path, minSeverity, rules }) => {
      try {
        return ok(scanSecurity({ path, minSeverity, rules }, cwd()));
      } catch (e) {
        return fail(e);
      }
    },
  );

  server.registerTool(
    'scan_code',
    {
      title: 'Scan a FiveM Lua snippet (in memory)',
      description:
        'Same analysis as scan_security, but on Lua source passed as a string, so you can check code BEFORE writing ' +
        'it to disk (or code the user pasted). Use it for a new or changed server event handler / callback, or any ' +
        'code that gives money/items/jobs. Set side="server" for server scripts (most findings are server-side), ' +
        '"client" for client scripts, "shared" for files loaded on both. To check whether client code reaches a ' +
        'vulnerable handler (NG004), pass the server code as `code` and the client code that calls ' +
        'TriggerServerEvent / lib.callback.await as `clientCode`. Only the given code is analysed: handlers or helpers ' +
        'defined in other files are unknown, so prefer scan_security on the whole resource once files exist. ' +
        'Fix critical/high findings before handing the code to the user. Returns an error if the code does not parse.',
      inputSchema: {
        code: z.string().max(4_000_000).describe('Lua source (CfxLua syntax is accepted)'),
        side: z.enum(['server', 'client', 'shared']).describe('Where `code` runs'),
        filename: z.string().optional().describe('Name used in findings (default: "<side>.lua")'),
        clientCode: z
          .string()
          .max(4_000_000)
          .optional()
          .describe('Optional client Lua that triggers the server events/callbacks in `code`; enables NG004 linking'),
        clientFilename: z.string().optional().describe('Name used for clientCode in findings (default: "client.lua")'),
      },
      outputSchema: reportShape,
      annotations: READ_ONLY,
    },
    async (args) => {
      try {
        return ok(scanCode(args));
      } catch (e) {
        return fail(e);
      }
    },
  );

  server.registerTool(
    'list_rules',
    {
      title: 'List netguard rules',
      description:
        'Lists every netguard rule (id, default severity, what it detects, how to fix it) with a vulnerable and a safe ' +
        'Lua example. Call it when you need to understand a finding from scan_security/scan_code, or before writing ' +
        'FiveM server event handlers to learn the safe patterns (server decides amounts, use `source`, validate ' +
        'distance/job/cooldown, parameterised SQL).',
      inputSchema: {},
      outputSchema: {
        rules: z.array(
          z.object({
            id: z.string(),
            name: z.string(),
            title: z.string(),
            defaultSeverity: z.enum(SEVERITIES),
            description: z.string(),
            fix: z.string(),
            example: z.object({
              side: z.enum(['server', 'client']),
              vulnerable: z.string(),
              safe: z.string(),
              serverContext: z.object({ vulnerable: z.string(), safe: z.string() }).optional(),
            }),
          }),
        ),
      },
      annotations: READ_ONLY,
    },
    async () => {
      const rules = listRules();
      return { content: [{ type: 'text', text: rulesText(rules) }], structuredContent: { rules } };
    },
  );

  return server;
}

/** Start the server on stdin/stdout. Nothing but JSON-RPC may be written to stdout. */
export async function runStdioServer(): Promise<void> {
  const server = createMcpServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
  process.stderr.write(`netguard ${version()} MCP server running on stdio\n`);
}
