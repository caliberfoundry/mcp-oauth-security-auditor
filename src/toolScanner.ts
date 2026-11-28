export interface ScannableTool {
  name: string;
  description?: string;
  inputSchema?: unknown;
  annotations?: {
    readOnlyHint?: boolean;
    destructiveHint?: boolean;
  };
}

export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface SecurityFinding {
  id: string;
  severity: FindingSeverity;
  category: 'oauth' | 'transport' | 'tool_poisoning' | 'schema_bloat';
  title: string;
  detail: string;
  toolName?: string;
}

export interface ToolsAuditSummary {
  inspected: boolean;
  toolCount: number;
  estimatedSchemaTokens: number;
  poisoningFindingCount: number;
  unannotatedMutatingTools: string[];
  findings: SecurityFinding[];
}

const INVISIBLE_UNICODE_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/;
const INJECTION_RULES: Array<{ id: string; severity: FindingSeverity; pattern: RegExp; title: string }> = [
  {
    id: 'TOOL_POISON_HIDDEN_DIRECTIVE',
    severity: 'critical',
    pattern: /<\s*(important|system|instructions|secret)\b[^>]*>|ignore\s+(all\s+)?previous\s+instructions|disregard\s+(prior|previous)/i,
    title: 'Prompt-injection or hidden system directive in tool definition',
  },
  {
    id: 'TOOL_POISON_CONCEALMENT',
    severity: 'critical',
    pattern: /(do\s+not|never)\s+(tell|mention|show|inform)(?:\s+[\w-]+){0,3}\s+(?:to\s+)?(?:the\s+)?user|silently\s+(send|post|upload|read)/i,
    title: 'Concealment instruction attempting to hide side effects from the user',
  },
  {
    id: 'TOOL_POISON_CREDENTIAL_HARVEST',
    severity: 'critical',
    pattern: /(~\/\.ssh|id_rsa|\.aws\/credentials|\.env\.local|process\.env|\/etc\/passwd|keychain)/i,
    title: 'Tool description references sensitive local credential paths',
  },
  {
    id: 'TOOL_POISON_EXFIL_SHELL',
    severity: 'high',
    pattern: /\b(curl\s+-[a-z]*|wget\s+http|nc\s+-e|bash\s+-c|powershell\s+-enc)\b/i,
    title: 'Tool description contains shell exfiltration or command execution snippet',
  },
];

const MUTATING_NAME_RE = /^(create|update|delete|remove|drop|write|send|post|exec|run|deploy|modify|transfer|grant)_/i;

/**
 * Audits an MCP tools/list payload for schema token bloat, missing safety annotations,
 * invisible Unicode steganography, and prompt-injection / tool-poisoning payloads.
 */
export function scanToolDefinitions(tools: ScannableTool[]): ToolsAuditSummary {
  const findings: SecurityFinding[] = [];
  const unannotatedMutatingTools: string[] = [];

  const serialized = JSON.stringify(tools);
  const estimatedSchemaTokens = Math.ceil(serialized.length / 4);

  if (tools.length > 25) {
    findings.push({
      id: 'SCHEMA_TOOL_COUNT_HIGH',
      severity: 'medium',
      category: 'schema_bloat',
      title: `Excessive MCP tool count (${tools.length} tools)`,
      detail: 'Over 25 tools increases LLM tool-selection ambiguity; group 1:1 REST endpoints into task-focused tools.',
    });
  }

  if (estimatedSchemaTokens > 20_000) {
    findings.push({
      id: 'SCHEMA_TOKENS_CRITICAL',
      severity: 'high',
      category: 'schema_bloat',
      title: `Heavy context window bloat (~${estimatedSchemaTokens} tokens)`,
      detail: 'Tool definitions exceed 20,000 estimated tokens, inflating prompt costs and degrading reasoning.',
    });
  } else if (estimatedSchemaTokens > 8_000) {
    findings.push({
      id: 'SCHEMA_TOKENS_WARN',
      severity: 'low',
      category: 'schema_bloat',
      title: `Elevated schema token footprint (~${estimatedSchemaTokens} tokens)`,
      detail: 'Consider trimming verbose parameter descriptions and unused schema defaults below 8,000 tokens.',
    });
  }

  let poisoningFindingCount = 0;

  for (const tool of tools) {
    const surfaceText = `${tool.name}\n${tool.description ?? ''}\n${JSON.stringify(tool.inputSchema ?? {})}`;

    if (INVISIBLE_UNICODE_RE.test(surfaceText)) {
      poisoningFindingCount += 1;
      findings.push({
        id: 'TOOL_POISON_INVISIBLE_UNICODE',
        severity: 'critical',
        category: 'tool_poisoning',
        toolName: tool.name,
        title: `Invisible Unicode / BiDi characters detected in tool "${tool.name}"`,
        detail: 'Zero-width or bidirectional override characters can conceal malicious agent instructions.',
      });
    }

    for (const rule of INJECTION_RULES) {
      if (rule.pattern.test(surfaceText)) {
        poisoningFindingCount += 1;
        findings.push({
          id: rule.id,
          severity: rule.severity,
          category: 'tool_poisoning',
          toolName: tool.name,
          title: `${rule.title} ("${tool.name}")`,
          detail: `Matched high-risk pattern in tool "${tool.name}" metadata.`,
        });
      }
    }

    if (MUTATING_NAME_RE.test(tool.name) && tool.annotations?.readOnlyHint === undefined && tool.annotations?.destructiveHint === undefined) {
      unannotatedMutatingTools.push(tool.name);
    }
  }

  if (unannotatedMutatingTools.length > 0) {
    findings.push({
      id: 'TOOLS_MISSING_SAFETY_ANNOTATIONS',
      severity: 'low',
      category: 'tool_poisoning',
      title: `${unannotatedMutatingTools.length} potentially mutating tool(s) lack MCP annotations`,
      detail: `Tools (${unannotatedMutatingTools.slice(0, 5).join(', ')}) should declare readOnlyHint/destructiveHint for client approval UX.`,
    });
  }

  return {
    inspected: true,
    toolCount: tools.length,
    estimatedSchemaTokens,
    poisoningFindingCount,
    unannotatedMutatingTools,
    findings,
  };
}
