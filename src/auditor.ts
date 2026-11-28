import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { assertSafePublicHttpUrl, UnsafeUrlError } from './ssrf.js';
import { scanToolDefinitions, type ScannableTool, type SecurityFinding, type ToolsAuditSummary } from './toolScanner.js';

export interface AuditEndpointInput {
  targetUrl: string;
  bearerToken?: string;
  probeTools?: boolean;
  auditOrigin?: string;
  timeoutMs?: number;
  allowPrivateHosts?: boolean;
}

export interface McpAuditReport {
  targetUrl: string;
  auditedAt: string;
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  authMode: 'oauth21_compliant' | 'oauth_partial' | 'bearer_without_discovery' | 'open_unauthenticated' | 'unreachable';
  oauth21: {
    challengeStatus: number | null;
    wwwAuthenticatePresent: boolean;
    resourceMetadataUrl: string | null;
    rfc9728Found: boolean;
    rfc8414Found: boolean;
    issuer: string | null;
    pkceS256Supported: boolean;
    dynamicClientRegistrationSupported: boolean;
    httpsIssuer: boolean;
    implicitGrantExposed: boolean;
  };
  transport: {
    httpsEndpoint: boolean;
    acceptsStreamableHttp: boolean;
    wildcardCorsWithEvilOrigin: boolean;
    allowsUntrustedOrigin: boolean;
    allowOriginHeader: string | null;
    contentType: string | null;
  };
  toolsAudit: ToolsAuditSummary;
  findings: SecurityFinding[];
  recommendedFixes: string[];
  error: string | null;
}

const SEVERITY_DEDUCTION: Record<SecurityFinding['severity'], number> = {
  critical: 30,
  high: 18,
  medium: 10,
  low: 4,
};

function parseWwwAuthenticate(header: string | null): { resourceMetadata?: string; scope?: string } {
  if (!header) return {};
  const resourceMatch = header.match(/resource_metadata="([^"]+)"/i);
  const scopeMatch = header.match(/scope="([^"]+)"/i);
  return {
    resourceMetadata: resourceMatch?.[1],
    scope: scopeMatch?.[1],
  };
}

function buildResourceMetadataCandidates(endpointUrl: URL, advertisedUrl?: string): string[] {
  const candidates: string[] = [];
  if (advertisedUrl) candidates.push(advertisedUrl);
  const cleanPath = endpointUrl.pathname && endpointUrl.pathname !== '/' ? endpointUrl.pathname : '';
  candidates.push(new URL(`/.well-known/oauth-protected-resource${cleanPath}`, endpointUrl.origin).href);
  if (cleanPath) {
    candidates.push(new URL('/.well-known/oauth-protected-resource', endpointUrl.origin).href);
  }
  return Array.from(new Set(candidates));
}

async function fetchJsonSafe(
  url: string,
  timeoutMs: number,
  allowPrivate: boolean
): Promise<{ ok: boolean; status: number; data?: Record<string, unknown> }> {
  const safe = await assertSafePublicHttpUrl(url, allowPrivate);
  const res = await fetch(safe, {
    method: 'GET',
    redirect: 'manual',
    headers: { Accept: 'application/json' },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) return { ok: false, status: res.status };
  try {
    const data = (await res.json()) as Record<string, unknown>;
    return { ok: true, status: res.status, data };
  } catch {
    return { ok: false, status: res.status };
  }
}

function gradeFromScore(score: number): McpAuditReport['grade'] {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

/**
 * Audits a remote MCP Streamable HTTP endpoint end-to-end across OAuth 2.1 metadata discovery,
 * PKCE S256 support, CORS/DNS-rebinding posture, and optional tools/list poisoning & token-bloat scans.
 */
export async function auditMcpEndpoint(input: AuditEndpointInput): Promise<McpAuditReport> {
  const timeoutMs = input.timeoutMs ?? 10_000;
  const allowPrivate = Boolean(input.allowPrivateHosts);
  const auditOrigin = input.auditOrigin ?? 'https://untrusted-origin-check.example';
  const findings: SecurityFinding[] = [];

  const emptyTools: ToolsAuditSummary = {
    inspected: false,
    toolCount: 0,
    estimatedSchemaTokens: 0,
    poisoningFindingCount: 0,
    unannotatedMutatingTools: [],
    findings: [],
  };

  let endpointUrl: URL;
  try {
    endpointUrl = await assertSafePublicHttpUrl(input.targetUrl, allowPrivate);
  } catch (err) {
    const msg = err instanceof UnsafeUrlError ? err.message : 'Invalid target URL';
    return {
      targetUrl: input.targetUrl,
      auditedAt: new Date().toISOString(),
      score: 0,
      grade: 'F',
      authMode: 'unreachable',
      oauth21: {
        challengeStatus: null,
        wwwAuthenticatePresent: false,
        resourceMetadataUrl: null,
        rfc9728Found: false,
        rfc8414Found: false,
        issuer: null,
        pkceS256Supported: false,
        dynamicClientRegistrationSupported: false,
        httpsIssuer: false,
        implicitGrantExposed: false,
      },
      transport: {
        httpsEndpoint: false,
        acceptsStreamableHttp: false,
        wildcardCorsWithEvilOrigin: false,
        allowsUntrustedOrigin: false,
        allowOriginHeader: null,
        contentType: null,
      },
      toolsAudit: emptyTools,
      findings: [{ id: 'TARGET_BLOCKED_OR_INVALID', severity: 'critical', category: 'transport', title: msg, detail: msg }],
      recommendedFixes: ['Supply a valid public HTTPS remote MCP endpoint URL.'],
      error: msg,
    };
  }

  const httpsEndpoint = endpointUrl.protocol === 'https:';
  if (!httpsEndpoint && !allowPrivate) {
    findings.push({
      id: 'TRANSPORT_PLAINTEXT_HTTP',
      severity: 'critical',
      category: 'transport',
      title: 'MCP endpoint is not served over HTTPS',
      detail: 'OAuth 2.1 Bearer tokens and Streamable HTTP payloads require TLS in production.',
    });
  }

  let challengeStatus: number | null = null;
  let wwwAuthHeader: string | null = null;
  let allowOriginHeader: string | null = null;
  let allowCredsHeader: string | null = null;
  let contentType: string | null = null;

  try {
    const probeRes = await fetch(endpointUrl, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        Origin: auditOrigin,
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 'audit-probe-1',
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'caliberfoundry-mcp-auditor', version: '1.0.0' },
        },
      }),
      signal: AbortSignal.timeout(timeoutMs),
    });

    challengeStatus = probeRes.status;
    wwwAuthHeader = probeRes.headers.get('www-authenticate');
    allowOriginHeader = probeRes.headers.get('access-control-allow-origin');
    allowCredsHeader = probeRes.headers.get('access-control-allow-credentials');
    contentType = probeRes.headers.get('content-type');
    await probeRes.body?.cancel();
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Network failure probing endpoint';
    return {
      targetUrl: endpointUrl.href,
      auditedAt: new Date().toISOString(),
      score: 0,
      grade: 'F',
      authMode: 'unreachable',
      oauth21: {
        challengeStatus: null,
        wwwAuthenticatePresent: false,
        resourceMetadataUrl: null,
        rfc9728Found: false,
        rfc8414Found: false,
        issuer: null,
        pkceS256Supported: false,
        dynamicClientRegistrationSupported: false,
        httpsIssuer: false,
        implicitGrantExposed: false,
      },
      transport: {
        httpsEndpoint,
        acceptsStreamableHttp: false,
        wildcardCorsWithEvilOrigin: false,
        allowsUntrustedOrigin: false,
        allowOriginHeader: null,
        contentType: null,
      },
      toolsAudit: emptyTools,
      findings: [
        ...findings,
        { id: 'ENDPOINT_UNREACHABLE', severity: 'critical', category: 'transport', title: 'Remote MCP endpoint unreachable', detail: message },
      ],
      recommendedFixes: ['Verify DNS, TLS certificate, and firewall ingress for the MCP endpoint URL.'],
      error: message,
    };
  }

  const wildcardCorsWithEvilOrigin = allowOriginHeader === '*';
  const allowsUntrustedOrigin = Boolean(
    allowOriginHeader && (allowOriginHeader === '*' || allowOriginHeader.toLowerCase() === auditOrigin.toLowerCase())
  );
  if (allowsUntrustedOrigin) {
    findings.push({
      id: 'TRANSPORT_PERMISSIVE_CORS',
      severity: allowCredsHeader === 'true' || wildcardCorsWithEvilOrigin ? 'high' : 'medium',
      category: 'transport',
      title: `Permissive CORS header (${allowOriginHeader}) accepts untrusted Origin`,
      detail: 'Restrict Access-Control-Allow-Origin to explicit trusted client origins to mitigate cross-origin and DNS-rebinding abuse.',
    });
  }

  const parsedWwwAuth = parseWwwAuthenticate(wwwAuthHeader);
  const prmCandidates = buildResourceMetadataCandidates(endpointUrl, parsedWwwAuth.resourceMetadata);

  let rfc9728Found = false;
  let matchedPrmUrl: string | null = null;
  let authServers: string[] = [];

  for (const candidate of prmCandidates) {
    try {
      const prmRes = await fetchJsonSafe(candidate, timeoutMs, allowPrivate);
      if (prmRes.ok && prmRes.data && typeof prmRes.data.resource === 'string') {
        rfc9728Found = true;
        matchedPrmUrl = candidate;
        if (Array.isArray(prmRes.data.authorization_servers)) {
          authServers = prmRes.data.authorization_servers.filter((s): s is string => typeof s === 'string');
        }
        break;
      }
    } catch {
      // Try next metadata candidate
    }
  }

  if (challengeStatus === 401 && !wwwAuthHeader) {
    findings.push({
      id: 'OAUTH_MISSING_WWW_AUTHENTICATE',
      severity: 'high',
      category: 'oauth',
      title: '401 response missing WWW-Authenticate Bearer challenge',
      detail: 'MCP OAuth 2.1 requires WWW-Authenticate: Bearer resource_metadata="..." on 401 responses for client discovery.',
    });
  } else if (challengeStatus === 401 && !parsedWwwAuth.resourceMetadata) {
    findings.push({
      id: 'OAUTH_MISSING_RESOURCE_METADATA_PARAM',
      severity: 'medium',
      category: 'oauth',
      title: 'WWW-Authenticate header lacks resource_metadata parameter (RFC 9728)',
      detail: 'Include resource_metadata="https://.../oauth-protected-resource" so MCP clients discover the Authorization Server automatically.',
    });
  }

  if (!rfc9728Found && challengeStatus === 401) {
    findings.push({
      id: 'OAUTH_MISSING_RFC9728',
      severity: 'high',
      category: 'oauth',
      title: 'Missing RFC 9728 Protected Resource Metadata endpoint',
      detail: 'Expose /.well-known/oauth-protected-resource returning { resource, authorization_servers }.',
    });
  }

  let rfc8414Found = false;
  let issuer: string | null = authServers[0] ?? null;
  let pkceS256Supported = false;
  let dynamicClientRegistrationSupported = false;
  let httpsIssuer = Boolean(issuer?.startsWith('https://'));
  let implicitGrantExposed = false;

  const asCandidates: string[] = [];
  if (authServers[0]) {
    const asUrl = new URL(authServers[0]);
    asCandidates.push(new URL('/.well-known/oauth-authorization-server', asUrl.origin).href);
    asCandidates.push(new URL('/.well-known/openid-configuration', asUrl.origin).href);
  } else {
    asCandidates.push(new URL('/.well-known/oauth-authorization-server', endpointUrl.origin).href);
  }

  for (const asMetaUrl of asCandidates) {
    try {
      const asRes = await fetchJsonSafe(asMetaUrl, timeoutMs, allowPrivate);
      if (asRes.ok && asRes.data && typeof asRes.data.token_endpoint === 'string') {
        rfc8414Found = true;
        issuer = typeof asRes.data.issuer === 'string' ? asRes.data.issuer : issuer;
        httpsIssuer = Boolean(issuer?.startsWith('https://'));
        const methods = Array.isArray(asRes.data.code_challenge_methods_supported)
          ? asRes.data.code_challenge_methods_supported
          : [];
        pkceS256Supported = methods.includes('S256');
        dynamicClientRegistrationSupported = typeof asRes.data.registration_endpoint === 'string';
        const responseTypes = Array.isArray(asRes.data.response_types_supported) ? asRes.data.response_types_supported : [];
        implicitGrantExposed = responseTypes.includes('token');
        break;
      }
    } catch {
      // Try next AS discovery URL
    }
  }

  if (rfc9728Found && !rfc8414Found) {
    findings.push({
      id: 'OAUTH_MISSING_RFC8414',
      severity: 'high',
      category: 'oauth',
      title: 'Authorization Server metadata (RFC 8414 / OIDC) unreachable',
      detail: 'Clients need /.well-known/oauth-authorization-server to locate authorization_endpoint, token_endpoint, and PKCE support.',
    });
  }
  if (rfc8414Found && !pkceS256Supported) {
    findings.push({
      id: 'OAUTH_NO_PKCE_S256',
      severity: 'critical',
      category: 'oauth',
      title: 'Authorization Server does not advertise PKCE S256',
      detail: 'OAuth 2.1 mandates code_challenge_methods_supported containing "S256".',
    });
  }
  if (implicitGrantExposed) {
    findings.push({
      id: 'OAUTH_IMPLICIT_FLOW_EXPOSED',
      severity: 'medium',
      category: 'oauth',
      title: 'Deprecated OAuth implicit response_type="token" advertised',
      detail: 'OAuth 2.1 prohibits the implicit grant; restrict response_types_supported to ["code"].',
    });
  }

  let acceptsStreamableHttp = challengeStatus === 200 || challengeStatus === 401;
  let toolsAudit = emptyTools;
  const shouldProbeTools = input.probeTools !== false && (challengeStatus === 200 || Boolean(input.bearerToken));

  if (shouldProbeTools) {
    const requestHeaders: Record<string, string> = {};
    if (input.bearerToken) {
      requestHeaders.Authorization = `Bearer ${input.bearerToken}`;
    }
    const transport = new StreamableHTTPClientTransport(endpointUrl, {
      requestInit: { headers: requestHeaders },
    });
    const client = new Client({ name: 'caliber-foundry-auditor', version: '1.0.0' });
    try {
      await client.connect(transport);
      acceptsStreamableHttp = true;
      const listResult = await client.listTools();
      toolsAudit = scanToolDefinitions(listResult.tools as ScannableTool[]);
      findings.push(...toolsAudit.findings);
    } catch {
      // Server refused connection or requires higher scope/auth; keep transport status accurate
    } finally {
      await transport.close().catch(() => {});
    }
  }

  let authMode: McpAuditReport['authMode'] = 'open_unauthenticated';
  if (challengeStatus === 401) {
    if (rfc9728Found && rfc8414Found && pkceS256Supported) {
      authMode = 'oauth21_compliant';
    } else if (rfc9728Found || rfc8414Found) {
      authMode = 'oauth_partial';
    } else {
      authMode = 'bearer_without_discovery';
    }
  } else if (challengeStatus === 200) {
    findings.push({
      id: 'AUTH_OPEN_UNAUTHENTICATED',
      severity: 'medium',
      category: 'oauth',
      title: 'MCP endpoint accepts unauthenticated initialize requests',
      detail: 'Acceptable only for strictly read-only public catalogs; protect sensitive or write-capable servers with OAuth 2.1.',
    });
  }

  let rawScore = 100;
  for (const finding of findings) {
    rawScore -= SEVERITY_DEDUCTION[finding.severity];
  }
  const score = Math.max(0, Math.min(100, rawScore));

  const recommendedFixes = Array.from(
    new Set(
      findings.map((f) => {
        if (f.category === 'tool_poisoning') return `Review and sanitize tool "${f.toolName ?? 'unknown'}" metadata for hidden instructions.`;
        return `${f.title}: ${f.detail}`;
      })
    )
  );

  return {
    targetUrl: endpointUrl.href,
    auditedAt: new Date().toISOString(),
    score,
    grade: gradeFromScore(score),
    authMode,
    oauth21: {
      challengeStatus,
      wwwAuthenticatePresent: Boolean(wwwAuthHeader),
      resourceMetadataUrl: matchedPrmUrl,
      rfc9728Found,
      rfc8414Found,
      issuer,
      pkceS256Supported,
      dynamicClientRegistrationSupported,
      httpsIssuer,
      implicitGrantExposed,
    },
    transport: {
      httpsEndpoint,
      acceptsStreamableHttp,
      wildcardCorsWithEvilOrigin,
      allowsUntrustedOrigin,
      allowOriginHeader,
      contentType,
    },
    toolsAudit,
    findings,
    recommendedFixes,
    error: null,
  };
}
