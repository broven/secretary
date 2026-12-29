import { Database } from "bun:sqlite";
import { afterEach, describe, expect, test } from "bun:test";
import type { ApprovalCard, ApprovalDecision, Approver, EnvApprovalCard, EnvApprovalDecision, WriteCard, WriteDecision } from "../src/approver.ts";
import { ClientRegistry } from "../src/clients.ts";
import { EnvBroker } from "../src/envs/broker.ts";
import { DefaultCapabilityIssuer } from "../src/envs/issuers.ts";
import type { K8sRuntime } from "../src/envs/k8s.ts";
import { EnvStore } from "../src/envs/store.ts";
import type { DaemonCapPayload, DaemonExecRequest, EnvConfig } from "../src/envs/types.ts";
import { GrantStore } from "../src/grants.ts";
import { startHttpServer } from "../src/http.ts";
import { createMcpHandler, type McpClient } from "../src/mcp.ts";
import { RequestBroker } from "../src/requests.ts";
import { SecretProxyBroker } from "../src/secret_proxy.ts";
import { parseCatalogItems, readItemValues, resolveNamesAgainstCatalog, snapshotItemsNamed, type BwItem, type Vault } from "../src/vault.ts";
import { WriteBroker } from "../src/writes.ts";

const CLIENT: McpClient = { client_id: "11111111-2222-4333-8444-555555555555", name: "test-agent" };
const OTHER_CLIENT: McpClient = { client_id: "11111111-2222-4333-8444-666666666666", name: "other-agent" };
const SECRET = "throwaway-vault-credential-for-mcp-tests";
const REASON = "Check the sample service integration";
const TARGET = "https://api.example.test";

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (error: Error) => void;
  const promise = new Promise<T>((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}

class MemoryVault implements Vault {
  items: BwItem[] = [{
    id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", type: 1, name: "Sample API",
    notes: "Sample service integration credentials", revisionDate: "2030-01-01T00:00:00.000Z",
    creationDate: "2030-01-01T00:00:00.000Z", login: { password: SECRET },
    fields: [{ name: "how_to_get", type: 0, value: "Create a token in the service settings" }],
  }];
  catalogFailure: Error | undefined;
  async catalog(query = "") {
    if (this.catalogFailure) throw this.catalogFailure;
    return parseCatalogItems(this.items, query).map(({ name, description, fields, how_to_get, created_at }) =>
      ({ name, description, fields, how_to_get, created_at }));
  }
  async resolveByName(names: string[]) { return resolveNamesAgainstCatalog(names, parseCatalogItems(this.items)); }
  async readValues(units: Array<{ item_id: string; field: string }>) { return readItemValues(this.items, units); }
  async findItemsByName(name: string) { return snapshotItemsNamed(this.items, name); }
  async createItem(payload: unknown) {
    this.items.push({ ...JSON.parse(JSON.stringify(payload)), id: crypto.randomUUID() });
  }
  async replaceItem(itemId: string, payload: unknown) {
    const index = this.items.findIndex((item) => item.id === itemId);
    if (index < 0) throw new Error("Item missing");
    this.items[index] = JSON.parse(JSON.stringify(payload));
  }
  async trashItem(itemId: string) { this.items = this.items.filter((item) => item.id !== itemId); }
}

class ControlledApprover implements Approver {
  secretCards: ApprovalCard[] = [];
  writeCards: WriteCard[] = [];
  envCards: EnvApprovalCard[] = [];
  secretDecision: ApprovalDecision | Promise<ApprovalDecision> = { approved: true, ttl: "1h", decided_at: "2030-01-01T00:00:00.000Z" };
  writeDecision: Promise<WriteDecision> = Promise.resolve({ approved: true, decided_at: "2030-01-01T00:00:00.000Z" });
  envDecision: Promise<EnvApprovalDecision> = Promise.resolve({ approved: true, ttl: "15m", decided_at: "2030-01-01T00:00:00.000Z" });
  async requestApproval(card: ApprovalCard) { this.secretCards.push(card); return this.secretDecision; }
  async requestWriteApproval(card: WriteCard) { this.writeCards.push(card); return this.writeDecision; }
  async requestEnvApproval(card: EnvApprovalCard) { this.envCards.push(card); return this.envDecision; }
  async notifySighting() {}
  async notifyWrite() {}
  async notifyEnv() {}
  start() {}
  stop() {}
}

class MemoryK8s implements K8sRuntime {
  pods = new Set<string>();
  caps: DaemonCapPayload[] = [];
  async createPod(manifest: Record<string, unknown>) { this.pods.add((manifest.metadata as { name: string }).name); }
  async getPodPhase() { return "Running"; }
  async deletePod(name: string) { this.pods.delete(name); }
  async createTokenRequest() { return { token: "throwaway-k8s-token", expirationTimestamp: "2030-01-01T00:15:00.000Z" }; }
  async daemonHealth() { return { ok: true, ssh_public_key: "ssh-ed25519 AAAA test-bastion" }; }
  async daemonPutCap(_pod: string, _token: string, payload: DaemonCapPayload) { this.caps.push(payload); }
  async daemonDeleteCap() {}
  async daemonExec(_pod: string, _token: string, req: DaemonExecRequest) {
    return { exit_code: 0, stdout: `${req.command.join(" ")}\n`, stderr: "", duration_ms: 12 };
  }
}

const ENV_CONFIG: EnvConfig = {
  k8s: {
    api_server: "https://192.0.2.10:6443", token_file: "/run/secrets/test_k8s_token", namespace: "test-bastions",
    image: "registry.example.test/bastion:test", insecure_skip_tls_verify: false,
    image_pull_policy: "Never", daemon_port: 3210, tailscale_mode: "userspace",
  },
  defaults: { ttl_s: 900, max_ttl_s: 7200, idle_timeout_s: 600, exec_timeout_s: 60, ready_timeout_s: 5 },
  allow_dynamic_secrets: false,
  capabilities: {
    "k8s:read": { kind: "k8s", description: "Read cluster state", service_account: "test-read", namespace: "test-bastions" },
    "k8s:audit": { kind: "k8s", description: "Audit cluster state", service_account: "test-audit", namespace: "test-bastions" },
  },
};

const dbs: Database[] = [];
const servers: Array<{ stop(force: boolean): void }> = [];
afterEach(() => {
  while (servers.length) servers.pop()!.stop(true);
  while (dbs.length) dbs.pop()!.close();
});

function harness(options: { envs?: boolean; approvalWaitMs?: number; publicBaseUrl?: string; serverVersion?: string }) {
  const db = new Database(":memory:");
  dbs.push(db);
  const vault = new MemoryVault();
  const grants = new GrantStore(db);
  const approver = new ControlledApprover();
  const upstreamRequests: Array<{ method: string; authorization: string | null; query: string | null; body: string }> = [];
  const upstream = Bun.serve({ hostname: "127.0.0.1", port: 0, async fetch(request) {
    const body = await request.text();
    const authorization = request.headers.get("authorization");
    const query = new URL(request.url).searchParams.get("token");
    upstreamRequests.push({ method: request.method, authorization, query, body });
    return Response.json({ message: "request-ok", authorization, query, body });
  } });
  servers.push(upstream);
  const fetchImpl = ((input: string | URL | Request, init?: RequestInit) => {
    const target = new URL(input instanceof Request ? input.url : String(input));
    expect(target.origin).toBe(TARGET);
    return fetch(`http://127.0.0.1:${upstream.port}${target.pathname}${target.search}`, init);
  }) as typeof fetch;
  const secretProxy = new SecretProxyBroker({ vault, grants, approver, approvalTimeoutMs: 1000,
    fetchImpl, proxyBaseUrl: "https://broker.example.test", log: () => {} });
  const writes = new WriteBroker({ vault, grants, approver, approvalTimeoutMs: 1000, entryTtlMs: 1000, log: () => {} });
  const k8s = new MemoryK8s();
  const envs = options.envs ? new EnvBroker({ config: ENV_CONFIG, store: new EnvStore(db), k8s,
    issuer: new DefaultCapabilityIssuer({ config: ENV_CONFIG, k8s, vault }), approver,
    approvalTimeoutMs: 1000, log: () => {} }) : undefined;
  const logs: string[] = [];
  const handler = createMcpHandler({ vault, writes, secretProxy, envs, approvalWaitMs: options.approvalWaitMs,
    publicBaseUrl: options.publicBaseUrl, serverVersion: options.serverVersion, log: (message) => logs.push(message) });
  async function rpc(method: string, params: unknown, client: McpClient = CLIENT) {
    const response = await handler.handle(new Request("https://broker.example.test/mcp", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    }), client);
    expect(response.status).toBe(200);
    return response.json() as Promise<{ jsonrpc: string; id: number; result?: any; error?: { code: number } }>;
  }
  async function call(name: string, args: Record<string, unknown>, client: McpClient = CLIENT) {
    const envelope = await rpc("tools/call", { name, arguments: args }, client);
    expect(envelope.error).toBeUndefined();
    expect(envelope.result.content[0].type).toBe("text");
    return envelope.result as { content: Array<{ type: string; text: string }>; isError?: boolean };
  }
  return { handler, rpc, call, vault, grants, writes, envs, secretProxy, approver, k8s, upstreamRequests, logs };
}

function result(toolResult: { content: Array<{ text: string }>; isError?: boolean }): any {
  expect(toolResult.isError).not.toBe(true);
  return JSON.parse(toolResult.content[0].text);
}

async function untilRunning(call: ReturnType<typeof harness>["call"], envId: string) {
  for (let attempt = 0; attempt < 100; attempt++) {
    const view = result(await call("env_status", { env_id: envId })).env;
    if (view.status === "running") return view;
    await Bun.sleep(1);
  }
  throw new Error("Environment did not become running");
}

describe("MCP stateless JSON-RPC transport", () => {
  test("initialize, ping and method errors preserve JSON-RPC IDs", async () => {
    const h = harness({});
    expect(await h.rpc("initialize", { protocolVersion: "2025-03-26" })).toEqual({ jsonrpc: "2.0", id: 1, result: {
      protocolVersion: "2025-03-26", capabilities: { tools: {} }, serverInfo: { name: "secretary", version: "0.11.0" },
    } });
    expect(await h.rpc("ping", {})).toEqual({ jsonrpc: "2.0", id: 1, result: {} });
    expect((await h.rpc("unknown", {})).error?.code).toBe(-32601);
    const custom = harness({ serverVersion: "test-version" });
    expect((await custom.rpc("initialize", {})).result.serverInfo.version).toBe("test-version");
    const response = await h.handler.handle(new Request("https://broker.example.test/mcp", {
      method: "POST", body: JSON.stringify({ jsonrpc: "2.0", id: "string-id", method: "ping" }),
    }), CLIENT);
    expect(await response.json()).toEqual({ jsonrpc: "2.0", id: "string-id", result: {} });
  });

  test("notifications return empty 202 without executing tool side effects; GET is 405", async () => {
    const h = harness({});
    for (const body of [
      { jsonrpc: "2.0", method: "notifications/initialized" },
      { jsonrpc: "2.0", method: "notifications/initialized", id: 1 },
      { jsonrpc: "2.0", method: "tools/call", params: { name: "secret_remove", arguments: { item: "Sample API", reason: REASON } } },
    ]) {
      const response = await h.handler.handle(new Request("https://broker.example.test/mcp", { method: "POST", body: JSON.stringify(body) }), CLIENT);
      expect(response.status).toBe(202);
      expect(await response.text()).toBe("");
    }
    expect(h.approver.writeCards).toHaveLength(0);
    expect(await h.vault.catalog()).toHaveLength(1);
    const get = await h.handler.handle(new Request("https://broker.example.test/mcp"), CLIENT);
    expect(get.status).toBe(405);
    expect(get.headers.get("allow")).toBe("POST");
  });

  test("malformed JSON, envelopes and params fail cleanly", async () => {
    const h = harness({});
    for (const [body, code] of [
      ["{", -32700], ["null", -32600], ["[]", -32600],
      [JSON.stringify({ jsonrpc: "1.0", id: 1, method: "ping" }), -32600],
      [JSON.stringify({ jsonrpc: "2.0", id: {}, method: "ping" }), -32600],
      ['{"jsonrpc":"2.0","id":1e999,"method":"ping"}', -32600],
    ] as const) {
      const response = await h.handler.handle(new Request("https://broker.example.test/mcp", { method: "POST", body }), CLIENT);
      expect((await response.json() as { error: { code: number } }).error.code).toBe(code);
    }
    for (const params of [null, [], { name: 1 }, { name: "secret_list", arguments: [] }]) {
      expect((await h.rpc("tools/call", params)).error?.code).toBe(-32602);
    }
  });

  test("caps declared and streamed bodies at 256 KiB and closes refused uploads", async () => {
    const h = harness({});
    for (const headers of [new Headers({ "content-length": String(256 * 1024 + 1) }), new Headers()]) {
      const response = await h.handler.handle(new Request("https://broker.example.test/mcp", {
        method: "POST", headers, body: " ".repeat(256 * 1024 + 1),
      }), CLIENT);
      expect(response.status).toBe(413);
      expect(response.headers.get("connection")).toBe("close");
      expect((await response.json() as { error: { code: number } }).error.code).toBe(-32600);
    }
  });
});

describe("MCP tool contracts", () => {
  test("lists exactly 7 or 13 tools with closed, plaintext-free argument schemas", async () => {
    const secretNames = ["secret_list", "secret_ask_owner", "secret_update_meta", "secret_remove", "secret_http", "secret_proxy_lease", "secret_proxy_revoke"];
    for (const enabled of [false, true]) {
      const h = harness({ envs: enabled });
      const tools = (await h.rpc("tools/list", {})).result.tools as Array<{ name: string; description: string; inputSchema: any }>;
      expect(tools.map((tool) => tool.name)).toEqual([...secretNames,
        ...(enabled ? ["env_caps", "env_open", "env_grant", "env_exec", "env_status", "env_close"] : [])]);
      for (const tool of tools) {
        expect(tool.description.length).toBeGreaterThan(30);
        expect(tool.inputSchema.additionalProperties).toBe(false);
        for (const raw of ["values", "value", "password", "token", "secret", "client_id", "wait_ms"]) {
          expect(Object.hasOwn(tool.inputSchema.properties, raw)).toBe(false);
        }
        if (tool.inputSchema.properties.fields) expect(tool.inputSchema.properties.fields.items.type).toBe("string");
      }
    }
  });

  test("secret_list searches metadata and secret_ask_owner issues a real Entry Form URL", async () => {
    const h = harness({ publicBaseUrl: "https://broker.example.test/" });
    const catalog = result(await h.call("secret_list", { query: "sample" }));
    expect(catalog.items).toEqual([{ name: "Sample API", description: "Sample service integration credentials", fields: ["password"],
      how_to_get: "Create a token in the service settings", created_at: "2030-01-01T00:00:00.000Z" }]);
    expect(result(await h.call("secret_list", { query: "absent" })).items).toEqual([]);
    const entry = result(await h.call("secret_ask_owner", {
      item: "New API", fields: ["password", "api_key"], description: "New sample service credentials", how_to_get: "Use the sample service settings", reason: REASON,
    }));
    expect(entry.status).toBe("pending_entry");
    expect(entry.entry_path).toMatch(/^\/entry\/[a-zA-Z0-9_-]+$/);
    expect(entry.entry_url).toBe(`https://broker.example.test${entry.entry_path}`);
    expect(entry.fields).toEqual(["password", "api_key"]);
    expect(await h.vault.findItemsByName("New API")).toHaveLength(0);
    expect(h.approver.writeCards).toHaveLength(0);
    const relative = harness({});
    const added = result(await relative.call("secret_ask_owner", { item: "Sample API", fields: ["api_key"], reason: REASON }));
    expect(added.entry_url).toBe(added.entry_path);
    expect(JSON.stringify({ catalog, entry, added })).not.toContain(SECRET);
  });

  test("rejects raw secret argument lanes, invalid shapes, multi-change metadata and disabled tools", async () => {
    const h = harness({});
    for (const [name, args] of [
      ["secret_list", { values: { password: SECRET } }],
      ["secret_ask_owner", { item: "New API", fields: [{ name: "password", value: SECRET }], reason: REASON }],
      ["secret_ask_owner", { item: "New API", fields: ["password"], description: "New sample service credentials", reason: REASON, values: { password: SECRET } }],
      ["secret_http", { item: "Sample API", method: "GET", url: TARGET, reason: REASON, password: SECRET }],
      ["secret_http", { item: "Sample API", method: "GET", url: TARGET, headers: { Authorization: {} }, reason: REASON }],
      ["secret_http", { item: "Sample API", method: "TRACE", url: TARGET, reason: REASON }],
      ["secret_proxy_lease", { item: "Sample API", fields: ["password", "password"], target_base_url: TARGET, reason: REASON }],
      ["secret_update_meta", { item: "Sample API", rename: "Changed API", description: "Changed sample credentials", reason: REASON }],
      ["secret_update_meta", { item: "Sample API", reason: REASON }],
      ["secret_remove", { item: 42, reason: REASON }],
      ["env_caps", {}], ["unknown_tool", {}],
    ] as Array<[string, Record<string, unknown>]>) {
      const tool = await h.call(name, args);
      expect(tool.isError).toBe(true);
      expect(tool.content[0].text).not.toContain(SECRET);
    }
    expect(h.upstreamRequests).toHaveLength(0);
    expect(h.approver.writeCards).toHaveLength(0);
  });

  test("WriteError and unexpected vault failures become safe tool errors", async () => {
    const h = harness({});
    const collision = await h.call("secret_ask_owner", { item: "Sample API", fields: ["api_key"], description: "New sample service credentials", reason: REASON });
    expect(collision.isError).toBe(true);
    h.vault.catalogFailure = new Error(`Unexpected external error: ${SECRET}`);
    const failed = await h.call("secret_list", {});
    expect(failed.isError).toBe(true);
    expect(failed.content[0].text).toBe("Internal tool error");
    expect(JSON.stringify(h.logs)).not.toContain(SECRET);
  });

  test("secret_http executes real HTTP with server-side injection and scrubbed output", async () => {
    const h = harness({});
    const response = await h.call("secret_http", { item: "Sample API", method: "POST", url: `${TARGET}/echo`,
      headers: { Authorization: "Bearer {{password}}" }, query: { token: "{{password}}" }, body: "credential={{password}}", reason: REASON, timeout_s: 5 });
    const output = result(response);
    expect(h.upstreamRequests).toEqual([{ method: "POST", authorization: `Bearer ${SECRET}`, query: SECRET, body: `credential=${SECRET}` }]);
    expect(response.content[0].text).toContain("request-ok");
    expect(JSON.stringify(output)).not.toContain(SECRET);
    expect(h.approver.secretCards[0].repo).toBe("mcp-http:mcp@api.example.test");
    expect(JSON.stringify(h.approver.secretCards)).not.toContain(SECRET);
  });

  test("secret_proxy_lease mints fake credentials and revoke/list remain client-scoped", async () => {
    const h = harness({});
    const lease = result(await h.call("secret_proxy_lease", { item: "Sample API", fields: ["password"], target_base_url: TARGET, ttl_s: 60, reason: REASON }));
    expect(lease.lease_id).toEqual(expect.any(String));
    expect(lease.proxy_base_url).toContain("https://broker.example.test");
    expect(JSON.stringify(lease)).toContain("sec_ph_");
    expect(JSON.stringify(lease)).not.toContain(SECRET);
    expect(result(await h.call("secret_proxy_revoke", {})).leases).toHaveLength(1);
    expect(result(await h.call("secret_proxy_revoke", {}, OTHER_CLIENT)).leases).toHaveLength(0);
    expect(result(await h.call("secret_proxy_revoke", { lease_id: lease.lease_id }, OTHER_CLIENT))).toEqual({ revoked: false });
    expect(result(await h.call("secret_proxy_revoke", { lease_id: lease.lease_id, list_only: true })).leases).toHaveLength(1);
    expect(result(await h.call("secret_proxy_revoke", { lease_id: lease.lease_id }))).toEqual({ revoked: true });
    expect(result(await h.call("secret_proxy_revoke", {})).leases).toHaveLength(0);
  });

  test("secret HTTP and lease approval waits are bounded and never execute abandoned HTTP calls", async () => {
    for (const [name, args, finalStatus] of [
      ["secret_http", { item: "Sample API", method: "GET", url: `${TARGET}/echo`, headers: { Authorization: "Bearer {{password}}" }, reason: REASON }, "ok"],
      ["secret_proxy_lease", { item: "Sample API", fields: ["password"], target_base_url: TARGET, reason: REASON }, "ready"],
    ] as Array<[string, Record<string, unknown>, string]>) {
      const h = harness({ approvalWaitMs: 1 });
      const decision = deferred<ApprovalDecision>();
      h.approver.secretDecision = decision.promise;
      const pending = result(await h.call(name, args));
      expect(pending.status).toBe("pending");
      expect(pending.request_id).toEqual(expect.any(String));
      expect(h.upstreamRequests).toHaveLength(0);
      decision.resolve({ approved: true, ttl: "1h", decided_at: new Date().toISOString() });
      await Bun.sleep(2);
      expect(h.upstreamRequests).toHaveLength(0);
      expect(result(await h.call(name, args)).status).toBe(finalStatus);
      expect(h.approver.secretCards).toHaveLength(1);
    }
    const denied = harness({});
    denied.approver.secretDecision = { approved: false, reason: "denied" };
    const error = await denied.call("secret_http", { item: "Sample API", method: "GET", url: TARGET,
      headers: { Authorization: "Bearer {{password}}" }, reason: REASON });
    expect(error.isError).toBe(true);
    expect(JSON.parse(error.content[0].text).status).toBe("denied");
    expect(denied.upstreamRequests).toHaveLength(0);
  });

  test("metadata updates and removal return pending promptly while real approvals continue", async () => {
    const h = harness({ approvalWaitMs: 1 });
    const decision = deferred<WriteDecision>();
    h.approver.writeDecision = decision.promise;
    const pending = result(await h.call("secret_update_meta", { item: "Sample API", description: "Updated sample service credentials", reason: REASON }));
    expect(pending.status).toBe("pending");
    expect(pending.request_id).toMatch(/^[0-9a-f-]{36}$/);
    expect(h.approver.writeCards[0].repo).toBe("mcp");
    expect((await h.vault.catalog())[0].description).toBe("Sample service integration credentials");
    decision.resolve({ approved: true, decided_at: new Date().toISOString() });
    for (let attempt = 0; attempt < 100 && (await h.vault.catalog())[0].description !== "Updated sample service credentials"; attempt++) await Bun.sleep(1);
    expect((await h.vault.catalog())[0].description).toBe("Updated sample service credentials");
    const removeDecision = deferred<WriteDecision>();
    h.approver.writeDecision = removeDecision.promise;
    expect(result(await h.call("secret_remove", { item: "Sample API", reason: REASON })).status).toBe("pending");
    removeDecision.resolve({ approved: false, reason: "denied" });
    await Bun.sleep(1);
    expect(await h.vault.catalog()).toHaveLength(1);
  });
});

describe("MCP privileged environment tools", () => {
  test("env_caps and a real broker lifecycle open -> exec -> grant -> status -> close", async () => {
    const h = harness({ envs: true });
    expect(result(await h.call("env_caps", {})).capabilities.map((cap: { name: string }) => cap.name)).toEqual(["k8s:audit", "k8s:read"]);
    const opened = result(await h.call("env_open", { capabilities: ["k8s:read"], ttl: "15m", reason: REASON }));
    expect(opened.status).toBe("ready");
    const env_id = opened.env.env_id;
    expect(h.k8s.pods.size).toBe(1);
    expect(h.approver.envCards[0].repo).toBe("mcp");
    expect(result(await h.call("env_exec", { env_id, command: ["kubectl", "get", "nodes"], cwd: "/work", timeout_s: 5 }))).toEqual({
      exit_code: 0, stdout: "kubectl get nodes\n", stderr: "", duration_ms: 12,
    });
    expect((await h.call("env_exec", { env_id, command: ["kubectl", "get", "nodes"] }, OTHER_CLIENT)).isError).toBe(true);
    expect(result(await h.call("env_grant", { env_id, capabilities: ["k8s:audit"], reason: REASON })).status).toBe("granted");
    expect(result(await h.call("env_status", { env_id })).env.capabilities.map((cap: { name: string }) => cap.name).sort()).toEqual(["k8s:audit", "k8s:read"]);
    expect(result(await h.call("env_status", {})).envs).toHaveLength(1);
    expect(result(await h.call("env_status", {}, OTHER_CLIENT)).envs).toHaveLength(0);
    expect(result(await h.call("env_close", { env_id })).env.status).toBe("closed");
    expect(h.k8s.pods.size).toBe(0);
    expect((await h.call("env_open", { capabilities: ["unknown:cap"], reason: REASON })).isError).toBe(true);
  });

  test("env_open and env_grant stop waiting without cancelling approval", async () => {
    const h = harness({ envs: true, approvalWaitMs: 1 });
    const decision = deferred<EnvApprovalDecision>();
    h.approver.envDecision = decision.promise;
    const pending = result(await h.call("env_open", { capabilities: ["k8s:read"], reason: REASON }));
    expect(pending).toEqual({ status: "pending", env_id: expect.stringMatching(/^env_[a-f0-9]{12}$/),
      message: "Approval card is still active; call env_status(env_id) after Owner approves" });
    expect(h.k8s.pods.size).toBe(0);
    expect(result(await h.call("env_status", { env_id: pending.env_id })).env.status).toBe("pending");
    decision.resolve({ approved: true, ttl: "15m", decided_at: new Date().toISOString() });
    await untilRunning(h.call, pending.env_id);
    const grantDecision = deferred<EnvApprovalDecision>();
    h.approver.envDecision = grantDecision.promise;
    const grant = result(await h.call("env_grant", { env_id: pending.env_id, capabilities: ["k8s:audit"], reason: REASON }));
    expect(grant.status).toBe("pending");
    expect(grant.env_id).toBe(pending.env_id);
    grantDecision.resolve({ approved: false, reason: "denied" });
    await Bun.sleep(1);
    expect(result(await h.call("env_status", { env_id: pending.env_id })).env.capabilities).toHaveLength(1);
    await h.call("env_close", { env_id: pending.env_id });
  });

  test("late approval rejection is handled after a pending MCP response", async () => {
    const h = harness({ envs: true, approvalWaitMs: 1 });
    const decision = deferred<EnvApprovalDecision>();
    h.approver.envDecision = decision.promise;
    expect(result(await h.call("env_open", { capabilities: ["k8s:read"], reason: REASON })).status).toBe("pending");
    decision.reject(new Error("External approver unavailable"));
    await Bun.sleep(2);
    expect(h.k8s.pods.size).toBe(0);
  });

  test("startHttpServer wires POST /mcp (bearer-gated) and /p/<lease_id>/* (placeholder-gated)", async () => {
    const db = new Database(":memory:");
    const clients = new ClientRegistry(db);
    const enrolled = clients.add("mcp-client");
    const h = harness({ envs: true });
    const server = startHttpServer({
      clients,
      broker: new RequestBroker({ vault: h.vault, grants: h.grants, approver: h.approver, approvalTimeoutMs: 5000, log: () => {} }),
      writes: h.writes,
      vault: h.vault,
      envs: h.envs,
      secretProxy: h.secretProxy,
      mcp: h.handler,
      hostname: "127.0.0.1",
      port: 0,
      log: () => {},
    });
    try {
      const base = `http://127.0.0.1:${server.port}`;
      // 1. /mcp requires bearer auth
      const unauth = await fetch(`${base}/mcp`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
      });
      expect(unauth.status).toBe(401);

      // 2. Mint a proxy lease over /mcp
      const leaseRes = await fetch(`${base}/mcp`, {
        method: "POST",
        headers: { Authorization: `Bearer ${enrolled.token}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: {
            name: "secret_proxy_lease",
            arguments: {
              item: "Sample API",
              fields: ["password"],
              target_base_url: TARGET,
              reason: REASON,
            },
          },
        }),
      });
      expect(leaseRes.status).toBe(200);
      const leaseRpc = (await leaseRes.json()) as { result: { content: Array<{ text: string }> } };
      const lease = JSON.parse(leaseRpc.result.content[0].text) as {
        status: string;
        lease_id: string;
        proxy_path: string;
        placeholders: { password: string };
      };
      expect(lease.status).toBe("ready");
      expect(lease.placeholders.password).toMatch(/^sec_ph_/);
      expect(JSON.stringify(lease)).not.toContain(SECRET);

      // 3. Call /p/<lease_id>/hello without broker Bearer token, carrying only the fake placeholder
      const proxied = await fetch(`${base}${lease.proxy_path}/hello`, {
        headers: { Authorization: `Bearer ${lease.placeholders.password}` },
      });
      expect(proxied.status).toBe(200);
      const proxiedText = await proxied.text();
      expect(h.upstreamRequests.map((r) => r.authorization)).toEqual([`Bearer ${SECRET}`]);
      expect(proxiedText).not.toContain(SECRET);
      expect(proxiedText).toContain("[REDACTED]");
    } finally {
      server.stop(true);
    }
  });
});
