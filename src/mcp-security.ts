import { createCrossTenantAccessMonitor } from "./cross-tenant-monitor.js";
import type {
  CrossTenantSecurityAlert,
} from "./cross-tenant-monitor.js";
import type { CrossTenantStorage } from "./cross-tenant-storage.js";
import { withMcpAuthorization } from "./mcp-adapter.js";
import type {
  McpToolAuthorizationError,
} from "./mcp-adapter.js";
import type { PrincipalResolver } from "./principal-resolver.js";
import { createPolicyEngine } from "./policy-engine.js";
import type { PolicyEngine } from "./policy-engine.js";
import type {
  AuthorizationPolicy,
  AuthorizationAuditHook,
  Principal,
} from "./types.js";

export interface McpSecurityMonitoringOptions {
  readonly threshold: number;
  readonly windowMs: number;
  readonly onAlert: (alert: CrossTenantSecurityAlert) => void | Promise<void>;
  readonly storage?: CrossTenantStorage;
}

export interface McpSecurityOptions<TContext> {
  /** Resolve identity exclusively from trusted server-side context. */
  readonly resolvePrincipal: PrincipalResolver<TContext>;
  /** Register all application authorization policies in this callback. */
  readonly configurePolicies: (engine: PolicyEngine) => void;
  readonly auditHook?: AuthorizationAuditHook;
  /** Omit to disable anomaly monitoring. */
  readonly monitoring?: McpSecurityMonitoringOptions;
}

export interface ProtectedMcpToolOptions<
  TArgs,
  TContext,
  TResource,
  TResult,
> {
  readonly action: string;
  readonly loadResource: (
    args: TArgs,
    context: TContext,
    principal: Principal,
  ) => TResource | Promise<TResource>;
  /**
   * Return the tenant ID from the actual resource loaded by the application.
   * This accessor is used only for automatic cross-tenant denial detection.
   */
  readonly getResourceTenantId?: (resource: TResource) => string;
  readonly handler: (
    args: TArgs,
    context: TContext,
    resource: TResource,
    principal: Principal,
  ) => TResult | Promise<TResult>;
  readonly unauthorizedMessage?: string;
  readonly forbiddenMessage?: string;
  readonly resourceErrorMessage?: string;
}

/**
 * Unified authorization and monitoring facade for MCP server applications.
 *
 * Authorization remains fail-closed and independent from monitoring health.
 * Monitoring automatically records confirmed cross-tenant denials when a
 * resource-tenant accessor is supplied for the protected tool.
 */
export class McpSecurity<TContext> {
  readonly engine: PolicyEngine;
  private readonly monitor: ReturnType<typeof createCrossTenantAccessMonitor> | undefined;

  constructor(private readonly options: McpSecurityOptions<TContext>) {
    this.engine = createPolicyEngine(
      options.auditHook ? { auditHook: options.auditHook } : {},
    );
    options.configurePolicies(this.engine);

    this.monitor = options.monitoring
      ? createCrossTenantAccessMonitor(options.monitoring)
      : undefined;
  }

  protect<TArgs, TResource, TResult>(
    options: ProtectedMcpToolOptions<TArgs, TContext, TResource, TResult>,
  ): (
    args: TArgs,
    context: TContext,
  ) => Promise<TResult | McpToolAuthorizationError> {
    return withMcpAuthorization({
      engine: this.engine,
      action: options.action,
      resolvePrincipal: this.options.resolvePrincipal,
      loadResource: options.loadResource,
      handler: options.handler,
      ...(options.unauthorizedMessage !== undefined
        ? { unauthorizedMessage: options.unauthorizedMessage }
        : {}),
      ...(options.forbiddenMessage !== undefined
        ? { forbiddenMessage: options.forbiddenMessage }
        : {}),
      ...(options.resourceErrorMessage !== undefined
        ? { resourceErrorMessage: options.resourceErrorMessage }
        : {}),
      onAuthorizationDecision: async ({ principal, action, resource, decision }) => {
        if (!this.monitor || decision.allowed || !options.getResourceTenantId) {
          return;
        }

        let resourceTenantId: string;
        try {
          resourceTenantId = options.getResourceTenantId(resource);
        } catch {
          return;
        }

        if (
          typeof resourceTenantId !== "string" ||
          resourceTenantId.trim().length === 0 ||
          resourceTenantId === principal.tenantId
        ) {
          return;
        }

        await this.monitor.record({
          principalId: principal.id,
          tenantId: principal.tenantId,
          resourceTenantId,
          action,
        });
      },
    });
  }
}

export function createMcpSecurity<TContext>(
  options: McpSecurityOptions<TContext>,
): McpSecurity<TContext> {
  return new McpSecurity(options);
}
