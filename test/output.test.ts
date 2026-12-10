import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanFixture, scanServer, FIXTURES } from './helpers.js';
import { buildSarif } from '../src/report/sarif.js';
import { formatJson } from '../src/report/json.js';
import { formatPretty } from '../src/report/pretty.js';
import { scanSources, scanPath, shouldFail } from '../src/scanner.js';
import { validateConfig, defaultConfig, loadConfig } from '../src/config.js';
import { RULES } from '../src/rules.js';
import { buildFrameworkSet, loadFrameworkFiles } from '../src/frameworks.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const CLI = join(ROOT, 'dist', 'cli.js');

describe('SARIF output', () => {
  const result = scanFixture('NG004', 'vulnerable');
  const sarif = buildSarif(result) as any;

  it('is SARIF 2.1.0 with all rules declared', () => {
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.$schema).toContain('sarif-2.1.0');
    const driver = sarif.runs[0].tool.driver;
    expect(driver.name).toBe('netguard');
    expect(driver.rules.map((r: any) => r.id)).toEqual(RULES.map((r) => r.id));
    for (const r of driver.rules) {
      expect(r.properties['security-severity']).toMatch(/^\d+\.\d$/);
      expect(r.shortDescription.text.length).toBeGreaterThan(0);
    }
  });

  it('has results with locations, related locations and fingerprints', () => {
    const results = sarif.runs[0].results;
    expect(results.length).toBe(result.findings.length);
    const ng004 = results.find((r: any) => r.ruleId === 'NG004');
    expect(ng004.locations[0].physicalLocation.artifactLocation.uri).toBe('cl_main.lua');
    expect(ng004.locations[0].physicalLocation.artifactLocation.uriBaseId).toBe('%SRCROOT%');
    expect(ng004.locations[0].physicalLocation.region.startLine).toBeGreaterThan(0);
    expect(ng004.relatedLocations[0].physicalLocation.artifactLocation.uri).toBe('sv_main.lua');
    expect(ng004.partialFingerprints['netguard/v1']).toMatch(/^[0-9a-f]{32}$/);
    expect(results[0].ruleIndex).toBe(RULES.findIndex((r) => r.id === results[0].ruleId));
  });

  it('can prefix URIs with the scanned sub-directory', () => {
    const s = buildSarif(result, { uriPrefix: 'resources/[shops]/shop' }) as any;
    expect(s.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri).toMatch(/^resources\/%5Bshops%5D\/shop\//);
  });
});

describe('JSON and pretty output', () => {
  it('JSON has a summary and strips internal fields', () => {
    const r = scanFixture('NG001', 'vulnerable');
    const json = JSON.parse(formatJson(r));
    expect(json.tool).toBe('netguard');
    expect(json.summary.total).toBe(r.findings.length);
    expect(json.findings[0]).not.toHaveProperty('originArgs');
    expect(json.findings[0]).toHaveProperty('fix');
  });

  it('pretty output shows file:line, rule, severity, snippet and fix', () => {
    const r = scanServer(`RegisterNetEvent('x', function(amount)
  exports.ox_inventory:AddItem(source, 'bread', amount)
end)`);
    const text = formatPretty(r, { color: false });
    expect(text).toContain('server/main.lua:2:3');
    expect(text).toContain('NG001');
    expect(text).toContain('HIGH');
    expect(text).toContain("exports.ox_inventory:AddItem(source, 'bread', amount)");
    expect(text).toContain('fix:');
  });
});

describe('suppression comments', () => {
  const vulnerable = (comment: string) => `RegisterNetEvent('x', function(amount) ${comment.startsWith('--') ? '' : ''}
  ${comment}
  exports.ox_inventory:AddItem(source, 'bread', amount)
end)`;

  it('suppresses on the previous line', () => {
    const r = scanServer(vulnerable('-- netguard-ignore NG001'));
    expect(r.findings).toEqual([]);
    expect(r.stats.suppressed).toBe(1);
  });
  it('suppresses on the same line', () => {
    const r = scanServer(`RegisterNetEvent('x', function(amount)
  exports.ox_inventory:AddItem(source, 'bread', amount) -- netguard-ignore
end)`);
    expect(r.findings).toEqual([]);
  });
  it('does not suppress other rules', () => {
    const r = scanServer(vulnerable('-- netguard-ignore NG005'));
    expect(r.findings.map((f) => f.ruleId)).toEqual(['NG001']);
  });
  it('suppresses handler-level findings on the registration line', () => {
    const r = scanServer(`-- netguard-ignore NG003
RegisterNetEvent('fish', function()
  exports.ox_inventory:AddItem(source, 'fish', 1)
end)`);
    expect(r.findings).toEqual([]);
  });
  it('supports file-level suppression and C-style comments', () => {
    const r = scanServer(`/* netguard-ignore-file NG001 */
RegisterNetEvent('x', function(amount)
  exports.ox_inventory:AddItem(source, 'bread', amount)
end)`);
    expect(r.findings).toEqual([]);
  });
  it('ignores the marker inside strings', () => {
    const r = scanServer(`RegisterNetEvent('x', function(amount)
  print("netguard-ignore")
  exports.ox_inventory:AddItem(source, 'bread', amount)
end)`);
    expect(r.findings).toHaveLength(1);
  });
});

describe('config', () => {
  it('validates config files', () => {
    expect(() => validateConfig({ rules: { NG999: 'off' } }, 'x')).toThrow(/unknown rule/);
    expect(() => validateConfig({ failOn: 'urgent' }, 'x')).toThrow(/failOn/);
    expect(validateConfig({ rules: { NG003: 'off', NG002: 'critical' }, ignore: ['vendor/**'] }, 'x').rules.NG003).toBe('off');
  });

  it('turns rules off and overrides severity', () => {
    const files = [
      {
        path: 'server/main.lua',
        source: `RegisterNetEvent('fish', function()
  exports.ox_inventory:AddItem(source, 'fish', 1)
end)
RegisterNetEvent('x', function(amount)
  exports.ox_inventory:AddItem(source, 'bread', amount)
end)`,
      },
    ];
    const base = scanSources(files);
    expect(base.findings.map((f) => f.ruleId).sort()).toEqual(['NG001', 'NG003']);
    const cfg = { ...defaultConfig(), rules: { NG003: 'off' as const, NG001: 'critical' as const } };
    const r = scanSources(files, { config: cfg });
    expect(r.findings.map((f) => `${f.ruleId}:${f.severity}`)).toEqual(['NG001:critical']);
  });

  it('honours ignore globs and loads the config from the scan root', () => {
    const dir = mkdtempSync(join(tmpdir(), 'netguard-'));
    mkdirSync(join(dir, 'server'));
    mkdirSync(join(dir, 'vendor'));
    const vuln = `RegisterNetEvent('x', function(amount)
  exports.ox_inventory:AddItem(source, 'bread', amount)
end)`;
    writeFileSync(join(dir, 'server', 'main.lua'), vuln);
    writeFileSync(join(dir, 'vendor', 'server.lua'), vuln);
    writeFileSync(join(dir, 'netguard.config.json'), JSON.stringify({ ignore: ['vendor/**'], failOn: 'critical' }));
    const { config, path } = loadConfig(dir);
    expect(path).toContain('netguard.config.json');
    const r = scanPath(dir, { config });
    expect(r.findings.map((f) => f.file)).toEqual(['server/main.lua']);
    expect(shouldFail(r, config.failOn)).toBe(false);
    expect(shouldFail(r, 'high')).toBe(true);
  });

  it('loads extra framework definitions', () => {
    const dir = mkdtempSync(join(tmpdir(), 'netguard-fw-'));
    const fwFile = join(dir, 'myfw.json');
    writeFileSync(
      fwFile,
      JSON.stringify({ name: 'myfw', sinks: [{ pattern: 'MyCore.GiveCash', kind: 'reward', sensitiveArgs: [1], targetArg: 0 }] }),
    );
    const fw = buildFrameworkSet(loadFrameworkFiles([fwFile]));
    const r = scanSources(
      [{ path: 'server/main.lua', source: `RegisterNetEvent('x', function(n) MyCore.GiveCash(source, n) end)` }],
      { frameworks: fw },
    );
    expect(r.findings.map((f) => f.ruleId)).toEqual(['NG001']);
  });
});

describe('CLI', () => {
  const hasBuild = existsSync(CLI);
  const run = (args: string[]) => spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8' });

  it.runIf(hasBuild)('exits 1 on high severity findings and 0 on safe code', () => {
    const bad = run([join(FIXTURES, 'NG001', 'vulnerable'), '--no-color']);
    expect(bad.status).toBe(1);
    expect(bad.stdout).toContain('NG001');
    const good = run([join(FIXTURES, 'NG001', 'safe'), '--no-color']);
    expect(good.status).toBe(0);
    expect(good.stdout).toContain('No issues found');
  });

  it.runIf(hasBuild)('respects --fail-on and emits SARIF/JSON', () => {
    const low = run([join(FIXTURES, 'NG003', 'vulnerable'), '--fail-on', 'high']);
    expect(low.status).toBe(0);
    const lowFail = run([join(FIXTURES, 'NG003', 'vulnerable'), '--fail-on', 'low']);
    expect(lowFail.status).toBe(1);
    const sarif = run([join(FIXTURES, 'NG005', 'vulnerable'), '-f', 'sarif', '--fail-on', 'none']);
    expect(sarif.status).toBe(0);
    expect(JSON.parse(sarif.stdout).version).toBe('2.1.0');
    const json = run([join(FIXTURES, 'NG005', 'vulnerable'), '--format=json', '--rules', 'NG005']);
    expect(JSON.parse(json.stdout).findings.every((f: any) => f.ruleId === 'NG005')).toBe(true);
  });

  it.runIf(hasBuild)('exits 2 on usage errors', () => {
    expect(run(['--format', 'xml']).status).toBe(2);
    expect(run(['does-not-exist-dir']).status).toBe(2);
  });
});
