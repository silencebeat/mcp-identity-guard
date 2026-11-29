import { Client } from "@modelcontextprotocol/client";
import {
  InMemoryTransport,
  McpServer,
} from "@modelcontextprotocol/server";
import * as z from "zod/v4";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createPolicyEngine } from "../../src/policy-engine.js";
import { withMcpAuthorization } from "../../src/mcp-adapter.js";
import { sameTenant } from "../../src/resource-policy.js";
import type { Principal } from "../../src/types.js";

interface Invoice {
  readonly id: string;
  readonly tenantId: string;
  readonly amount: number;
}

const invoices: readonly Invoice[] = [
  { id: "invoice-a", tenantId: "tenant-a", amount: 100 },
  { id: "invoice-b", tenantId: "tenant-b", amount: 200 },
];

const tenantAUser: Principal = {
  id: "user-a",
  tenantId: "tenant-a",
  roles: ["member"],
  permissions: ["invoice:read"],
};

const connections: Array<() => Promise<void>> = [];

afterEach(async () => {
  await Promise.all(connections.splice(0).map((close) => close()));
});

async function createConnectedInvoiceServer(principal: Principal | null) {
  const server = new McpServer({
    name: "mcp-identity-guard-integration-test",
    version: "1.0.0",
  });
  const client = new Client({
    name: "mcp-identity-guard-integration-client",
    version: "1.0.0",
  });
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();

  const engine = createPolicyEngine();
  engine.register<Invoice>({
    action: "invoice:read",
    authorize: ({ principal: actor, resource }) =>
      sameTenant<Invoice>((invoice) => invoice.tenantId)(actor, resource),
  });

  const loadResource = vi.fn(async ({ invoiceId }: { invoiceId: string }) => {
    const invoice = invoices.find((item) => item.id === invoiceId);
    if (!invoice) throw new Error("Invoice not found");
    return invoice;
  });
  const protectedHandler = vi.fn(
    async (
      _args: { invoiceId: string },
      _context: unknown,
      invoice: Invoice,
      actor: Principal,
    ) => ({
      content: [
        {
          type: "text" as const,
          text: JSON.stringify(invoice),
        },
      ],
    }),
  );

  server.registerTool(
    "read-invoice",
    {
      description: "Read an invoice protected by tenant authorization",
      inputSchema: z.object({ invoiceId: z.string() }),
    },
    withMcpAuthorization({
      engine,
      action: "invoice:read",
      resolvePrincipal: () => principal,
      loadResource,
      handler: protectedHandler,
    }),
  );

  await server.connect(serverTransport);
  await client.connect(clientTransport);

  const close = async () => {
    await client.close();
    await server.close();
  };
  connections.push(close);

  return { client, loadResource, protectedHandler };
}

describe("MCP SDK v2 protocol integration", () => {
  it("allows a same-tenant invoice read through an MCP client", async () => {
    const { client, loadResource, protectedHandler } =
      await createConnectedInvoiceServer(tenantAUser);

    const result = await client.callTool({
      name: "read-invoice",
      arguments: { invoiceId: "invoice-a" },
    });

    expect(result.isError).not.toBe(true);
    expect(result.content).toContainEqual({
      type: "text",
      text: JSON.stringify(invoices[0]),
    });
    expect(loadResource).toHaveBeenCalledOnce();
    expect(protectedHandler).toHaveBeenCalledOnce();
  });

  it("ignores caller-supplied identity and tenant fields in tool arguments", async () => {
    const { client, protectedHandler } =
      await createConnectedInvoiceServer(tenantAUser);

    const result = await client.callTool({
      name: "read-invoice",
      arguments: {
        invoiceId: "invoice-a",
        tenantId: "tenant-b",
        principal: {
          id: "attacker",
          tenantId: "tenant-b",
          roles: ["admin"],
          permissions: ["invoice:read"],
        },
      },
    });

    expect(result.isError).not.toBe(true);
    expect(protectedHandler).toHaveBeenCalledOnce();
    expect(protectedHandler.mock.calls[0]?.[2]).toEqual(invoices[0]);
    expect(protectedHandler.mock.calls[0]?.[3]).toEqual(tenantAUser);
  });

  it("denies a cross-tenant invoice read through the MCP protocol", async () => {
    const { client, loadResource, protectedHandler } =
      await createConnectedInvoiceServer(tenantAUser);

    const result = await client.callTool({
      name: "read-invoice",
      arguments: { invoiceId: "invoice-b" },
    });

    expect(result.isError).toBe(true);
    expect(result.content).toContainEqual({
      type: "text",
      text: "Forbidden",
    });
    expect(loadResource).toHaveBeenCalledOnce();
    expect(protectedHandler).not.toHaveBeenCalled();
  });

  it("rejects missing identity before loading a resource", async () => {
    const { client, loadResource, protectedHandler } =
      await createConnectedInvoiceServer(null);

    const result = await client.callTool({
      name: "read-invoice",
      arguments: { invoiceId: "invoice-a" },
    });

    expect(result.isError).toBe(true);
    expect(result.content).toContainEqual({
      type: "text",
      text: "Unauthorized",
    });
    expect(loadResource).not.toHaveBeenCalled();
    expect(protectedHandler).not.toHaveBeenCalled();
  });
});
