import { EnvError, type EnvBroker } from "./envs/broker.ts";
import { MAX_BODY_BYTES, readBodyLimited } from "./http_body.ts";
import type { Vault } from "./vault.ts";
import { WriteError, type WriteBroker } from "./writes.ts";

export type McpClient = { client_id: string; name: string };

export interface McpSecretProxy {
  executeHttp(input: {
    item: string;
    method: string;
    url: string;
    headers?: Record<string, string>;
    query?: Record<string, string>;
    body?: string;
    reason: string;
    repo?: string;
    timeout_s?: number;
    wait_ms?: number;
  }, client: McpClient): Promise<unknown>;
  createLease(input: {
    item: string;
    fields: string[];
    target_base_url: string;
    ttl_s?: number;
    reason: string;
    repo?: string;
    wait_ms?: number;
  }, client: McpClient): Promise<unknown>;
  revokeLease(leaseId: string, client: McpClient): boolean;
  listLeases(client: McpClient): unknown[];
}

export type McpDeps = {
  vault: Vault;
  writes: WriteBroker;
  secretProxy: McpSecretProxy;
  envs?: EnvBroker;
  publicBaseUrl?: string;
  serverVersion?: string;
  /** Bounded wait in ms for approval-blocking tools (default 45_000). */
  approvalWaitMs?: number;
  log?: (msg: string) => void;
};

type Schema = {
  type?: "object" | "string" | "array" | "integer" | "boolean";
  description?: string;
  properties?: Record<string, Schema>;
  additionalProperties?: boolean | Schema;
  required?: string[];
  items?: Schema;
  minItems?: number;
  maxItems?: number;
  uniqueItems?: boolean;
  minLength?: number;
  maxLength?: number;
  minimum?: number;
  enum?: string[];
  oneOf?: Schema[];
};
type Tool = { name: string; description: string; inputSchema: Schema };
type RpcId = string | number | null;

const item: Schema = { type: "string", minLength: 1, maxLength: 500, description: "Exact vault Item name." };
const field: Schema = { type: "string", minLength: 1, maxLength: 64, description: "Field name only, never its value." };
const reason: Schema = { type: "string", minLength: 10, maxLength: 2000, description: "Why Owner approval is needed. Never include credentials." };
const repo: Schema = { type: "string", minLength: 1, maxLength: 200, description: "Repository identity; defaults to mcp when omitted." };
const description: Schema = { type: "string", minLength: 10, maxLength: 1000, description: "Non-secret Item purpose." };
const howToGet: Schema = { type: "string", minLength: 1, maxLength: 500, description: "Non-secret acquisition instructions, plain text only." };
const fields: Schema = { type: "array", items: field, minItems: 1, maxItems: 20, uniqueItems: true };
const capabilities: Schema = { type: "array", items: { type: "string", minLength: 1 }, minItems: 1, maxItems: 16 };
const envId: Schema = { type: "string", minLength: 1, description: "Environment ID returned by env_open." };
const envReason: Schema = { ...reason, minLength: 4 };
const ttl: Schema = { type: "string", enum: ["15m", "30m", "1h", "2h"] };
const timeout: Schema = { type: "integer", minimum: 1 };
const stringMap: Schema = { type: "object", additionalProperties: { type: "string" } };

function tool(name: string, description: string, properties: Record<string, Schema>, required: string[]): Tool {
  return { name, description, inputSchema: { type: "object", properties, required, additionalProperties: false } };
}

const SECRET_TOOLS: Tool[] = [
  tool("secret_list", "Search the vault catalog before requesting access. Returns Item names, descriptions, Field names and how-to-get instructions; never credential values.", {
    query: { type: "string", maxLength: 200 },
  }, []),
  tool("secret_ask_owner", "Ask Owner to enter new credentials directly in a one-time Entry Form. Pass Field NAMES only. Supply description to create a new Item; omit it to add new Fields to an existing Item. Give Owner the returned entry_url; no credential passes through the agent.", {
    item, fields, description, how_to_get: howToGet, reason, repo,
  }, ["item", "fields", "reason"]),
  {
    ...tool("secret_update_meta", "Request approval to update non-secret Item metadata. Change exactly ONE of rename, description or how_to_get per call. A pending result means the approval card remains active; use secret_list to confirm later.", {
      item, rename: item, description, how_to_get: howToGet, reason, repo,
    }, ["item", "reason"]),
    inputSchema: {
      type: "object", properties: { item, rename: item, description, how_to_get: howToGet, reason, repo },
      required: ["item", "reason"], additionalProperties: false,
      oneOf: [{ required: ["rename"] }, { required: ["description"] }, { required: ["how_to_get"] }],
    },
  },
  tool("secret_remove", "Request approval to soft-delete an Item, or irreversibly remove one Field by name. A pending result leaves the approval card active; use secret_list to confirm later.", {
    item, field, reason, repo,
  }, ["item", "reason"]),
  tool("secret_http", "Call an HTTP/REST API using vault credentials without seeing them. Put {{field}} placeholders in headers, query or body (e.g. Authorization: Bearer {{password}}); Broker injects secrets after approval and scrubs the response. Never pass a real credential. For a local SDK or curl workflow use secret_proxy_lease instead.", {
    item, method: { type: "string", minLength: 1 }, url: { type: "string", minLength: 1 },
    headers: { ...stringMap, description: "Non-secret headers and {{field}} templates only." },
    query: { ...stringMap, description: "Non-secret query values and {{field}} templates only." },
    body: { type: "string", description: "Non-secret request body with {{field}} templates." },
    reason: envReason, repo, timeout_s: timeout,
  }, ["item", "method", "url", "reason"]),
  tool("secret_proxy_lease", "Let local curl, SDKs or tests authenticate without installing a CLI or receiving secrets. After Owner approval, returns short-lived sec_ph_... placeholders and proxy_base_url locked to target_base_url's origin. Use the proxy URL and fake placeholders in your local tool; never a real credential.", {
    item, fields: { ...fields, maxItems: 10 }, target_base_url: { type: "string", minLength: 1 }, ttl_s: timeout, reason: envReason, repo,
  }, ["item", "fields", "target_base_url", "reason"]),
  tool("secret_proxy_revoke", "Revoke a proxy lease immediately by lease_id. Omit lease_id or set list_only=true to list this client's active leases (safe metadata only).", {
    lease_id: { type: "string", minLength: 1 }, list_only: { type: "boolean" },
  }, []),
];

const ENV_TOOLS: Tool[] = [
  tool("env_caps", "List available elevated capabilities (k8s:*, ssh:*, net:tailscale, secret:*) before requesting an ephemeral bastion. Returns capability names and descriptions, never credentials.", {}, []),
  tool("env_open", "Ask Owner to approve a short-lived isolated privileged bastion for commands that need Kubernetes, SSH, network or secret capabilities. No local CLI installation needed. Returns an env_id; if pending, call env_status after approval, then env_exec. Request only the capabilities you need.", {
    capabilities, ttl, reason: envReason, repo,
  }, ["capabilities", "reason"]),
  tool("env_grant", "Ask Owner to hot-attach more capabilities to an existing running env_id without rebuilding the bastion. If pending, use env_status to check active capabilities after approval before env_exec.", {
    env_id: envId, capabilities, ttl, reason: envReason, repo,
  }, ["env_id", "capabilities", "reason"]),
  tool("env_exec", "Run command argv inside an approved running bastion; returns exit_code, stdout, stderr and duration_ms. Use env_open first, env_grant for extra privileges. Use mounted credentials in the environment; never paste credentials into command arguments or print credential files.", {
    env_id: envId, command: { type: "array", items: { type: "string", maxLength: 8192 }, minItems: 1, maxItems: 200 },
    cwd: { type: "string", minLength: 1, maxLength: 500 }, timeout_s: timeout,
  }, ["env_id", "command"]),
  tool("env_status", "Check status and active capabilities for env_id, including approval that outlived an MCP wait. Omit env_id to list this client's recent environments.", { env_id: envId }, []),
  tool("env_close", "Immediately destroy this client's bastion env_id, delete its Pod and log out its ephemeral Tailscale node. Close environments as soon as the work is done.", { env_id: envId }, ["env_id"]),
];

class ToolInputError extends Error {}

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function validate(schema: Schema, value: unknown): void {
  if (schema.type === "object") {
    if (!isObject(value)) throw new ToolInputError("Tool arguments must be a JSON object");
    for (const key of schema.required ?? []) {
      if (!Object.hasOwn(value, key)) throw new ToolInputError(`Missing required argument: ${key}`);
    }
    for (const [key, entry] of Object.entries(value)) {
      const property = schema.properties && Object.hasOwn(schema.properties, key) ? schema.properties[key] : undefined;
      if (property) {
        validate(property, entry);
        continue;
      }
      if (schema.additionalProperties === false) {
        throw new ToolInputError("Unknown tool argument; raw secret values are not accepted");
      }
      if (isObject(schema.additionalProperties)) validate(schema.additionalProperties as Schema, entry);
    }
    if (schema.oneOf && schema.oneOf.filter((choice) => choice.required?.every((key) => Object.hasOwn(value, key))).length !== 1) {
      throw new ToolInputError("Change exactly one of rename, description or how_to_get per call");
    }
    return;
  }
  if (schema.type === "string") {
    if (typeof value !== "string" || value.length < (schema.minLength ?? 0) || value.length > (schema.maxLength ?? Infinity)) {
      throw new ToolInputError("String argument has an invalid type or length");
    }
    if (schema.enum && !schema.enum.includes(value)) throw new ToolInputError("Unsupported argument value");
    return;
  }
  if (schema.type === "array") {
    if (!Array.isArray(value) || value.length < (schema.minItems ?? 0) || value.length > (schema.maxItems ?? Infinity)) {
      throw new ToolInputError("Array argument has an invalid type or length");
    }
    if (schema.items) for (const entry of value) validate(schema.items, entry);
    if (schema.uniqueItems && new Set(value).size !== value.length) throw new ToolInputError("Field names must be unique");
    return;
  }
  if (schema.type === "integer" && (typeof value !== "number" || !Number.isSafeInteger(value) || value < (schema.minimum ?? -Infinity))) {
    throw new ToolInputError("Numeric argument must be a positive integer");
  }
  if (schema.type === "boolean" && typeof value !== "boolean") throw new ToolInputError("Argument must be a boolean");
}

async function boundedWait<T>(pending: Promise<T>, waitMs: number, fallback: unknown): Promise<T | unknown> {
  // Approval must survive the MCP response, including a later rejection.
  void pending.catch(() => {});
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([pending, new Promise<unknown>((resolve) => {
      timer = setTimeout(() => resolve(fallback), waitMs);
    })]);
  } finally {
    clearTimeout(timer);
  }
}

function json(status: number, value: unknown, close: boolean): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "Content-Type": "application/json", ...(close ? { Connection: "close" } : {}) },
  });
}

function rpcError(id: RpcId, code: number, message: string, status: number, close: boolean): Response {
  return json(status, { jsonrpc: "2.0", id, error: { code, message } }, close);
}

export function createMcpHandler(deps: McpDeps) {
  const waitMs = deps.approvalWaitMs ?? 45_000;
  if (!Number.isSafeInteger(waitMs) || waitMs < 0 || waitMs > 2_147_483_647) throw new Error("approvalWaitMs invalid");
  const tools = deps.envs ? [...SECRET_TOOLS, ...ENV_TOOLS] : SECRET_TOOLS;

  async function callTool(name: string, args: Record<string, unknown>, client: McpClient): Promise<unknown> {
    const definition = tools.find((entry) => entry.name === name);
    if (!definition) throw new ToolInputError("Unknown or disabled tool");
    validate(definition.inputSchema, args);
    const repo = args.repo as string | undefined ?? "mcp";
    const item = args.item as string;
    const reason = args.reason as string;
    const envId = args.env_id as string;
    const envPending = (env_id: string) => ({
      status: "pending", env_id,
      message: "Approval card is still active; call env_status(env_id) after Owner approves",
    });

    if (name === "secret_list") {
      const items = await deps.vault.catalog(args.query as string | undefined ?? "");
      return { items: items.map(({ name, description, fields, how_to_get, created_at }) =>
        ({ name, description, fields, how_to_get, created_at })) };
    }
    if (name === "secret_ask_owner" || name === "secret_update_meta" || name === "secret_remove") {
      const request_id = crypto.randomUUID();
      const pending = deps.writes.handle({
        request_id, operation: name === "secret_ask_owner" ? "create" : name === "secret_remove" ? "remove" : "update",
        item, reason, repo, host: "mcp", user: client.name,
        description: args.description, how_to_get: args.how_to_get, rename: args.rename, field: args.field,
        ...(name === "secret_ask_owner" ? { fields: (args.fields as string[]).map((name) => ({ name, source: "owner" })) } : {}),
      }, client);
      if (name !== "secret_ask_owner") return boundedWait(pending, waitMs, {
        status: "pending", request_id,
        message: "Approval card is still active; use secret_list to confirm the vault state after Owner approves",
      });
      const result = await pending;
      if (result.status !== "pending_entry") return result;
      return {
        ...result,
        entry_url: deps.publicBaseUrl ? `${deps.publicBaseUrl.replace(/\/+$/, "")}${result.entry_path}` : result.entry_path,
      };
    }
    if (name === "secret_http") return deps.secretProxy.executeHttp({
      item, method: args.method as string, url: args.url as string,
      headers: args.headers as Record<string, string> | undefined, query: args.query as Record<string, string> | undefined,
      body: args.body as string | undefined, reason, repo, timeout_s: args.timeout_s as number | undefined, wait_ms: waitMs,
    }, client);
    if (name === "secret_proxy_lease") return deps.secretProxy.createLease({
      item, fields: args.fields as string[], target_base_url: args.target_base_url as string,
      ttl_s: args.ttl_s as number | undefined, reason, repo, wait_ms: waitMs,
    }, client);
    if (name === "secret_proxy_revoke") {
      if (args.list_only === true || args.lease_id === undefined) return { leases: deps.secretProxy.listLeases(client) };
      return { revoked: deps.secretProxy.revokeLease(args.lease_id as string, client) };
    }

    const envs = deps.envs;
    if (!envs) throw new ToolInputError("Ephemeral environments are not enabled");
    if (name === "env_caps") return { capabilities: envs.listCapabilities() };
    if (name === "env_open") {
      const { env_id, pending } = envs.open({ ...args, repo, host: "mcp", user: client.name }, client);
      return boundedWait(pending, waitMs, envPending(env_id));
    }
    if (name === "env_grant") return boundedWait(envs.grant(envId, { ...args, repo }, client), waitMs, envPending(envId));
    if (name === "env_exec") return envs.exec(envId, args, client);
    if (name === "env_status") return envId ? { env: envs.getStatus(envId, client) } : { envs: envs.listForClient(client) };
    if (name === "env_close") return { env: await envs.close(envId, "client_closed", client) };
    throw new ToolInputError("Unknown tool");
  }

  return {
    async handle(request: Request, client: McpClient): Promise<Response> {
      if (request.method !== "POST") return new Response(null, { status: 405, headers: { Allow: "POST" } });
      if (Number(request.headers.get("content-length") ?? 0) > MAX_BODY_BYTES) {
        return rpcError(null, -32600, "Body too large", 413, true);
      }
      let text: string;
      try {
        text = await readBodyLimited(request, MAX_BODY_BYTES);
      } catch {
        return rpcError(null, -32600, "Body too large", 413, true);
      }
      let body: unknown;
      try {
        body = JSON.parse(text);
      } catch {
        return rpcError(null, -32700, "Parse error", 400, false);
      }
      if (!isObject(body) || body.jsonrpc !== "2.0" || typeof body.method !== "string" || !body.method ||
        (Object.hasOwn(body, "id") && body.id !== null && typeof body.id !== "string" &&
          (typeof body.id !== "number" || !Number.isFinite(body.id)))) {
        return rpcError(null, -32600, "Invalid Request", 400, false);
      }
      if (!Object.hasOwn(body, "id") || body.method === "notifications/initialized") return new Response(null, { status: 202 });
      const id = body.id as RpcId;
      const respond = (result: unknown) => json(200, { jsonrpc: "2.0", id, result }, false);
      if (!["initialize", "ping", "tools/list", "tools/call"].includes(body.method)) {
        return rpcError(id, -32601, "Method not found", 200, false);
      }
      if (body.params !== undefined && !isObject(body.params)) return rpcError(id, -32602, "Invalid params", 200, false);
      if (body.method === "initialize") return respond({
        protocolVersion: "2025-03-26", capabilities: { tools: {} },
        serverInfo: { name: "secretary", version: deps.serverVersion ?? "0.11.0" },
      });
      if (body.method === "ping") return respond({});
      if (body.method === "tools/list") return respond({ tools });
      const params = body.params as Record<string, unknown> | undefined;
      if (!params || typeof params.name !== "string" || !params.name ||
        (params.arguments !== undefined && !isObject(params.arguments))) {
        return rpcError(id, -32602, "Invalid params", 200, false);
      }
      try {
        const result = await callTool(params.name, params.arguments as Record<string, unknown> | undefined ?? {}, client);
        const failed = isObject(result) && ["rejected", "denied", "timeout", "failed"].includes(String(result.status));
        return respond({ content: [{ type: "text", text: JSON.stringify(result, null, 2) }], ...(failed ? { isError: true } : {}) });
      } catch (error) {
        const safe = error instanceof ToolInputError || error instanceof WriteError || error instanceof EnvError ||
          (error instanceof Error && error.name === "SecretProxyError");
        if (!safe) deps.log?.("MCP tool failed unexpectedly");
        return respond({ isError: true, content: [{ type: "text", text: safe ? (error as Error).message : "Internal tool error" }] });
      }
    },
  };
}
