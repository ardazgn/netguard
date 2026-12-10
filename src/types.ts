export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type Confidence = 'high' | 'medium' | 'low';

export const SEVERITY_ORDER: Record<Severity, number> = { low: 1, medium: 2, high: 3, critical: 4 };

export interface RelatedLocation {
  file: string;
  line: number;
  column: number;
  message: string;
}

export interface Finding {
  ruleId: string;
  severity: Severity;
  confidence: Confidence;
  message: string;
  fix: string;
  /** Path relative to the scan root, forward slashes. */
  file: string;
  line: number;
  column: number;
  endLine: number;
  endColumn: number;
  snippet: string;
  /** Net event / callback name the finding belongs to (when known). */
  event?: string;
  related?: RelatedLocation[];
  /** Internal: indexes of client payload arguments the server trusts (used to link NG004). */
  originArgs?: number[];
  /** Internal: stable event key ('lit:name' for literal names) used to link NG004. */
  eventKey?: string;
  /** Internal: line of the handler registration (used for suppression comments). */
  handlerLine?: number;
}

export interface ParseWarning {
  file: string;
  line: number;
  column: number;
  message: string;
}

export interface ScanResult {
  root: string;
  findings: Finding[];
  warnings: ParseWarning[];
  stats: {
    filesScanned: number;
    filesParsed: number;
    serverFiles: number;
    clientFiles: number;
    netHandlers: number;
    callbackHandlers: number;
    suppressed: number;
    durationMs: number;
  };
}
