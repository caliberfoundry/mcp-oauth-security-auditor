import crypto from 'node:crypto';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import { Actor, log } from 'apify';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { auditMcpEndpoint } from './auditor.js';
import { createAuditorMcpServer } from './mcpServer.js';

const ActorInputSchema = z.object({
  targetUrls: z.array(z.string().min(1)).min(1).max(100),
  bearerToken: z.string().optional(),
  probeTools: z.boolean().optional().default(true),
  auditOrigin: z.string().optional().default('https://untrusted-origin-check.example'),
  timeoutMs: z.number().int().min(1000).max(30000).optional().default(10000),
});

async function readJsonBody(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let totalBytes = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    totalBytes += buf.length;
    if (totalBytes > 1024 * 1024) {
      throw new Error('Request payload exceeds 1MB limit');
    }
    chunks.push(buf);
  }
  const text = Buffer.concat(chunks).toString('utf8').trim();
  return text ? JSON.parse(text) : undefined;
}

/**
 * Starts the Apify Standby Server Actor HTTP listener exposing the MCP endpoint at /mcp
 * and wiring multi-tenant PPE billing via X-Actor-Request-ID -> Actor.charge().
 */
export async function startStandbyMcpServer(options?: {
  port?: number;
  allowPrivateHosts?: boolean;
  chargeFn?: (requestId?: string) => Promise<{ allowed: boolean; reason?: string }>;
}): Promise<{ httpServer: http.Server; port: number; close: () => Promise<void> }> {
  const envPort = Number(process.env.PORT || process.env.ACTOR_WEB_SERVER_PORT || 0) || undefined;
  const targetPort = options?.port ?? envPort ?? (Actor.config.get('standbyPort') || 8080);

  const chargeFn =
    options?.chargeFn ??
    (async (requestId?: string) => {
      const pricingInfo = Actor.getChargingManager().getPricingInfo();
      if (!pricingInfo.isPayPerEvent) {
        return { allowed: true };
      }
      const idempotencyKey = requestId ? `req-${requestId}-${crypto.randomUUID()}` : crypto.randomUUID();
      const result = await Actor.charge({
        eventName: 'mcp-endpoint-audited',
        count: 1,
        requestId,
        idempotencyKey,
      });
      if (result.chargedCount < 1) {
        return { allowed: false, reason: 'Pay-per-event charge limit reached for this request.' };
      }
      return { allowed: true };
    });

  const httpServer = http.createServer(async (req: IncomingMessage, res: ServerResponse) => {
    if (req.headers['x-apify-container-server-readiness-probe']) {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('Readiness probe OK\n');
      return;
    }

    const reqUrl = new URL(req.url ?? '/', 'http://localhost');
    if (reqUrl.pathname === '/healthz') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', mode: 'standby-mcp' }));
      return;
    }

    if (reqUrl.pathname !== '/mcp') {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'not_found', expectedMcpPath: '/mcp' }));
      return;
    }

    if (req.method !== 'POST') {
      res.writeHead(405, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'method_not_allowed', message: 'Standby /mcp expects POST JSON-RPC.' }));
      return;
    }

    const requestIdHeader = req.headers['x-actor-request-id'] ?? req.headers['x-apify-request-id'];
    const apifyRequestId = Array.isArray(requestIdHeader) ? requestIdHeader[0] : requestIdHeader;

    try {
      const parsedBody = await readJsonBody(req);
      const server = createAuditorMcpServer({
        allowPrivateHosts: options?.allowPrivateHosts ?? process.env.ALLOW_PRIVATE_FETCH === 'true',
        onBillableAudit: async () => chargeFn(apifyRequestId),
      });
      const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
      res.on('close', () => {
        void transport.close();
        void server.close();
      });
      await server.connect(transport);
      await transport.handleRequest(req, res, parsedBody);
    } catch (err) {
      log.error('Standby MCP request failed', { error: err instanceof Error ? err.message : String(err) });
      if (!res.headersSent) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'internal_error' }));
      }
    }
  });

  await new Promise<void>((resolve, reject) => {
    httpServer.once('error', reject);
    httpServer.listen(targetPort, () => {
      httpServer.removeListener('error', reject);
      resolve();
    });
  });

  const address = httpServer.address();
  const boundPort = typeof address === 'object' && address ? address.port : targetPort;
  return {
    httpServer,
    port: boundPort,
    close: () =>
      new Promise<void>((resolve, reject) => {
        httpServer.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

/**
 * Runs standard Apify batch execution: validates input, charges per audited URL, and pushes Dataset items.
 */
export async function runBatchAudit(rawInput: unknown, allowPrivateHosts = false): Promise<{ audited: number; stoppedByBudget: boolean }> {
  const inputObj = rawInput && typeof rawInput === 'object' ? (rawInput as Record<string, unknown>) : {};
  const normalizedInput = {
    ...inputObj,
    targetUrls:
      Array.isArray(inputObj.targetUrls) && inputObj.targetUrls.length > 0
        ? inputObj.targetUrls
        : ['https://mcp.apify.com'],
  };
  const parsed = ActorInputSchema.parse(normalizedInput);
  let audited = 0;
  let stoppedByBudget = false;

  const isPayPerEvent = Actor.getChargingManager().getPricingInfo().isPayPerEvent;

  for (const targetUrl of parsed.targetUrls) {
    let eventChargeLimitReached = false;
    if (isPayPerEvent) {
      const chargeResult = await Actor.charge({
        eventName: 'mcp-endpoint-audited',
        count: 1,
        idempotencyKey: `batch-${crypto.createHash('sha256').update(targetUrl).digest('hex').slice(0, 16)}-${audited}`,
      });

      if (chargeResult.chargedCount < 1) {
        log.warning('Budget limit reached; halting remaining URL audits cleanly.', { audited });
        stoppedByBudget = true;
        break;
      }
      eventChargeLimitReached = chargeResult.eventChargeLimitReached;
    }

    const report = await auditMcpEndpoint({
      targetUrl,
      bearerToken: parsed.bearerToken,
      probeTools: parsed.probeTools,
      auditOrigin: parsed.auditOrigin,
      timeoutMs: parsed.timeoutMs,
      allowPrivateHosts,
    });

    await Actor.pushData(report);
    audited += 1;

    if (eventChargeLimitReached) {
      stoppedByBudget = audited < parsed.targetUrls.length;
      break;
    }
  }

  await Actor.setValue('SUMMARY', { audited, stoppedByBudget });
  return { audited, stoppedByBudget };
}

/**
 * Starts the local stdio MCP transport (default for Glama, Claude Desktop, Cursor, and self-hosted CLI).
 */
export async function startStdioMcpServer(options?: { allowPrivateHosts?: boolean }): Promise<void> {
  const server = createAuditorMcpServer({ allowPrivateHosts: options?.allowPrivateHosts ?? process.env.ALLOW_PRIVATE_FETCH === 'true' });
  const transport = new StdioServerTransport();
  const shutdown = async () => {
    try { await transport.close(); } catch {}
    try { await server.close(); } catch {}
    process.exit(0);
  };
  process.once('SIGINT', () => void shutdown());
  process.once('SIGTERM', () => void shutdown());
  await server.connect(transport);
}

async function main(): Promise<void> {
  const isExplicitStdio = process.argv.includes('--stdio') || process.env.MCP_TRANSPORT === 'stdio';
  const isExplicitHttp =
    process.argv.includes('--http') ||
    process.env.APIFY_META_ORIGIN === 'STANDBY' ||
    process.env.MCP_STANDBY_MODE === 'true' ||
    process.env.MCP_TRANSPORT === 'http';
  const isApifyBatch =
    process.argv.includes('--batch') ||
    process.env.APIFY_IS_AT_HOME === '1' ||
    Boolean(process.env.APIFY_ACTOR_RUN_ID);

  const useStdio = isExplicitStdio || (!isExplicitHttp && !isApifyBatch);
  if (useStdio) {
    await startStdioMcpServer();
    return;
  }

  const inApifyCloud = process.env.APIFY_IS_AT_HOME === '1' || process.env.APIFY_META_ORIGIN === 'STANDBY';
  if (inApifyCloud || isApifyBatch) {
    await Actor.init();
  }

  if (isExplicitHttp) {
    const standby = await startStandbyMcpServer();
    log.info('Standby Streamable HTTP MCP server listening', { port: standby.port, path: '/mcp' });
    const shutdown = async () => {
      await standby.close();
      if (inApifyCloud) await Actor.exit();
    };
    process.once('SIGINT', () => void shutdown());
    process.once('SIGTERM', () => void shutdown());
    return;
  }

  try {
    const rawInput = await Actor.getInput();
    const summary = await runBatchAudit(rawInput ?? {}, process.env.ALLOW_PRIVATE_FETCH === 'true');
    log.info('Batch run finished', summary);
  } finally {
    await Actor.exit();
  }
}

const isEntrypoint = Boolean(
  process.argv[1] && (process.argv[1].endsWith('main.js') || process.argv[1].endsWith('main.ts'))
);
if (isEntrypoint) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
