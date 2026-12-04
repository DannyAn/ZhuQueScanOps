import crypto from 'node:crypto';
import type { Severity } from '../src/shared/types';

export interface ParsedSarifIssue {
  rule_id: string;
  severity: Severity;
  file_path: string;
  start_line: number;
  end_line: number;
  function_name: string;
  message: string;
  code_snippet: string;
  agent_reasoning: string;
  fingerprint: string;
}

export function computeSemanticFingerprint(params: {
  rule_id: string;
  file_path: string;
  function_name: string;
  code_snippet: string;
  message?: string;
}): string {
  const normalizedPath = params.file_path.replace(/^\.\//, '').replace(/\\/g, '/').trim();
  const normalizedFn = (params.function_name || 'global_scope').trim();
  const normalizedSnippet = (params.code_snippet || params.message || '')
    .replace(/\s+/g, ' ')
    .replace(/\/\/.*$/gm, '')
    .trim();

  const raw = `${params.rule_id}|${normalizedPath}|${normalizedFn}|${normalizedSnippet}`;
  return crypto.createHash('sha256').update(raw).digest('hex').slice(0, 24);
}

function mapSarifLevelToSeverity(level?: string, ruleId?: string, properties?: Record<string, unknown>): Severity {
  const propSev = typeof properties?.severity === 'string' ? properties.severity.toUpperCase() : '';
  if (propSev === 'CRITICAL' || propSev === 'HIGH' || propSev === 'MEDIUM' || propSev === 'LOW') {
    return propSev as Severity;
  }
  const normalizedLevel = (level || '').toLowerCase();
  if (normalizedLevel === 'error') {
    if (ruleId && /(oob-write|use-after-free|double-free|cmd-injection|format-string)/.test(ruleId)) {
      return 'CRITICAL';
    }
    return 'HIGH';
  }
  if (normalizedLevel === 'warning') return 'MEDIUM';
  if (normalizedLevel === 'note') return 'LOW';
  return 'MEDIUM';
}

export function parseSarifPayload(sarifJson: unknown): ParsedSarifIssue[] {
  if (!sarifJson || typeof sarifJson !== 'object') {
    throw new Error('Invalid SARIF payload: expected JSON object.');
  }

  const doc = sarifJson as {
    version?: string;
    runs?: Array<{
      tool?: { driver?: { name?: string; rules?: Array<{ id?: string; defaultConfiguration?: { level?: string } }> } };
      results?: Array<{
        ruleId?: string;
        level?: string;
        message?: { text?: string };
        partialFingerprints?: Record<string, string>;
        properties?: Record<string, unknown>;
        locations?: Array<{
          physicalLocation?: {
            artifactLocation?: { uri?: string };
            region?: {
              startLine?: number;
              endLine?: number;
              snippet?: { text?: string };
            };
          };
          logicalLocations?: Array<{
            name?: string;
            fullyQualifiedName?: string;
            kind?: string;
          }>;
        }>;
      }>;
    }>;
  };

  if (!Array.isArray(doc.runs)) {
    throw new Error('Invalid SARIF payload: missing "runs" array.');
  }

  const parsed: ParsedSarifIssue[] = [];

  for (const run of doc.runs) {
    const results = Array.isArray(run.results) ? run.results : [];
    for (const res of results) {
      const rule_id = (res.ruleId || 'secguard.unknown').trim();
      const loc = res.locations?.[0];
      const file_path = (loc?.physicalLocation?.artifactLocation?.uri || 'src/unknown.c')
        .replace(/^file:\/\//, '')
        .replace(/^\.\//, '');
      const start_line = Number(loc?.physicalLocation?.region?.startLine || 1);
      const end_line = Number(loc?.physicalLocation?.region?.endLine || start_line);
      const code_snippet =
        loc?.physicalLocation?.region?.snippet?.text?.trim() ||
        `/* ${file_path}:${start_line} */`;
      const function_name =
        loc?.logicalLocations?.[0]?.name ||
        loc?.logicalLocations?.[0]?.fullyQualifiedName ||
        (typeof res.properties?.functionName === 'string' ? res.properties.functionName : 'unknown_func');

      const message = res.message?.text?.trim() || `Static analysis alert for rule ${rule_id}`;
      const agent_reasoning =
        (typeof res.properties?.agentReasoning === 'string' && res.properties.agentReasoning) ||
        (typeof res.properties?.secguardAnalysis === 'string' && res.properties.secguardAnalysis) ||
        `secguard-clang AI Agent 路径分析：在函数 ${function_name}() 第 ${start_line} 行检测到潜在 ${rule_id} 风险，建议结合上下文契约核实指针/边界约束。`;

      const providedFingerprint =
        res.partialFingerprints?.secguardSemanticHash ||
        res.partialFingerprints?.primaryLocationLineHash;

      const fingerprint =
        providedFingerprint && providedFingerprint.length >= 12
          ? providedFingerprint.slice(0, 24)
          : computeSemanticFingerprint({
              rule_id,
              file_path,
              function_name,
              code_snippet,
              message,
            });

      const severity = mapSarifLevelToSeverity(res.level, rule_id, res.properties);

      parsed.push({
        rule_id,
        severity,
        file_path,
        start_line,
        end_line,
        function_name,
        message,
        code_snippet,
        agent_reasoning,
        fingerprint,
      });
    }
  }

  return parsed;
}
