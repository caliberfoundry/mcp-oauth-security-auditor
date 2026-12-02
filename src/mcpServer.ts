import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { auditMcpEndpoint } from './auditor.js';
import { scanToolDefinitions, type ScannableTool } from './toolScanner.js';

export interface AuditorMcpFactoryOptions {
  allowPrivateHosts?: boolean;
  onBillableAudit?: (eventName: 'mcp-endpoint-audited') => Promise<{ allowed: boolean; reason?: string }>;
}

/**
 * Creates the native MCP Server exposed by the Apify Standby Server Actor at /mcp.
 */
export function createAuditorMcpServer(options: AuditorMcpFactoryOptions = {}): McpServer {
  const server = new McpServer({
    name: 'caliberfoundry-mcp-oauth-security-auditor',
    version: '1.0.0',
  });

  server.registerTool(
    'audit_mcp_endpoint',
    {
      title: 'Audit Remote MCP Server Security & OAuth 2.1 Compliance',
      description:
        'Use when auditing a remote MCP server URL. Probes Streamable HTTP endpoints for RFC 9728/8414 OAuth 2.1 metadata, PKCE S256, CORS/DNS-rebinding posture, tools/list schema token count, and prompt-injection risks in one read-only HTTP check.',
      inputSchema: {
        targetUrl: z.string().url().describe('Public HTTPS URL of the remote MCP endpoint (e.g. https://mcp.example.com/mcp).'),
        probeTools: z.boolean().optional().default(true).describe('Attempt Streamable HTTP tools/list inspection when accessible.'),
        timeoutMs: z.number().int().min(1000).max(30000).optional().default(10000).describe('Per-request timeout in ms.'),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ targetUrl, probeTools, timeoutMs }) => {
      if (options.onBillableAudit) {
        const chargeCheck = await options.onBillableAudit('mcp-endpoint-audited');
        if (!chargeCheck.allowed) {
          return {
            isError: true,
            content: [{ type: 'text', text: JSON.stringify({ error: 'charge_limit_reached', message: chargeCheck.reason }) }],
          };
        }
      }
      const report = await auditMcpEndpoint({
        targetUrl,
        probeTools,
        timeoutMs,
        allowPrivateHosts: options.allowPrivateHosts,
      });
      return {
        content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
      };
    }
  );

  server.registerTool(
    'scan_mcp_tools_manifest',
    {
      title: 'Scan MCP Tool Definitions for Poisoning & Token Bloat',
      description:
        'Use when checking untrusted MCP tool manifests offline. Scans an array of tools/list JSON schemas for hidden prompt injection, invisible Unicode characters, credential exfiltration cues, and excessive token footprint.',
      inputSchema: {
        tools: z
          .array(
            z.object({
              name: z.string().min(1),
              description: z.string().optional(),
              inputSchema: z.unknown().optional(),
              annotations: z
                .object({
                  readOnlyHint: z.boolean().optional(),
                  destructiveHint: z.boolean().optional(),
                })
                .optional(),
            })
          )
          .min(1)
          .max(200)
          .describe('Array of MCP tool objects from tools/list.'),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ tools }) => {
      if (options.onBillableAudit) {
        const chargeCheck = await options.onBillableAudit('mcp-endpoint-audited');
        if (!chargeCheck.allowed) {
          return {
            isError: true,
            content: [{ type: 'text', text: JSON.stringify({ error: 'charge_limit_reached', message: chargeCheck.reason }) }],
          };
        }
      }
      const summary = scanToolDefinitions(tools as ScannableTool[]);
      return {
        content: [{ type: 'text', text: JSON.stringify(summary, null, 2) }],
      };
    }
  );

  return server;
}
