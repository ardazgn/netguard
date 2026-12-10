import type { ScanResult } from '../types.js';
import { version } from '../version.js';

export function formatJson(result: ScanResult): string {
  const findings = result.findings.map(({ originArgs: _o, handlerLine: _h, eventKey: _k, ...rest }) => rest);
  return (
    JSON.stringify(
      {
        tool: 'netguard',
        version: version(),
        root: result.root,
        summary: {
          total: findings.length,
          critical: findings.filter((f) => f.severity === 'critical').length,
          high: findings.filter((f) => f.severity === 'high').length,
          medium: findings.filter((f) => f.severity === 'medium').length,
          low: findings.filter((f) => f.severity === 'low').length,
        },
        stats: result.stats,
        findings,
        warnings: result.warnings,
      },
      null,
      2,
    ) + '\n'
  );
}
