import { afterEach, describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { WebhookApprover, type WebhookEventPayload } from "../src/approver_webhook.ts";
import { buildApprovalMessages, buildSightingMessages, TELEGRAM_MESSAGE_LIMIT } from "../src/approver_telegram.ts";
import { ClientRegistry } from "../src/clients.ts";
import { GrantStore } from "../src/grants.ts";
import { startHttpServer } from "../src/http.ts";
import { parseExecContext, parseRequestBody, RequestBroker, RequestError } from "../src/requests.ts";
import type { ExecContext } from "../src/types.ts";
import type { BwItem, ResolvedItem, SecretField, Vault, VaultItemSnapshot } from "../src/vault.ts";
import { resolveNamesAgainstCatalog, snapshotItemsNamed, valueKey } from "../src/vault.ts";
import { WriteBroker } from "../src/writes.ts";

const VALID_SHA256 = "a".repeat(64);
const WEBHOOK_SECRET = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

const SAMPLE_EXEC_CONTEXT: ExecContext = {
  cwd: "/home/dev/src/secretary",
  script: {
    path: "./scripts/deploy.py",
    resolved_path: "/home/dev/src/secretary/scripts/deploy.py",
    sha256: VALID_SHA256,
    bytes: 42,
    preview: "import os\nprint('deploying')\n",
    truncated: false,
    git_status: "tracked_clean",
  },
  caller: {
    hermes_profile: "ops",
    cotree_tree: "triage.ts",
    cotree_run_id: "run-42",
    parent_process: "hermes",
  },
  git: {
    branch: "feat/exec-context",
    commit: "abcdef1234567890",
    dirty: false,
    repo_rel_cwd: ".",
  },
};

class FakeVault implements Vault {
  items: Array<ResolvedItem & { values: Partial<Record<SecretField, string>> }> = [
    {
      item_id: "11111111-aaaa-bbbb-cccc-000000000001",
      revision: "2030-01-01T00:00:00.000Z",
      created_at: "2030-01-01T00:00:00.000Z",
      how_to_get: "",
      name: "Example API",
      description: "test item",
      fields: ["password"],
      values: { password: "secret-val" },
    },
  ];
  bwItems: BwItem[] = [];
  async catalog() {
    return this.items.map(({ name, description, fields, created_at, how_to_get }) => ({
      name, description, fields, created_at, how_to_get,
    }));
  }
  async resolveByName(names: string[]) {
    return resolveNamesAgainstCatalog(names, this.items);
  }
  async itemNames() {
    return new Map(this.items.map((i) => [i.item_id, i.name]));
  }
  async readValues(units: Array<{ item_id: string; field: SecretField }>) {
    const map = new Map<string, string>();
    for (const u of units) {
      const item = this.items.find((c) => c.item_id === u.item_id);
      const val = item?.values[u.field];
      if (val === undefined) throw new Error("missing");
      map.set(valueKey(u.item_id, u.field), val);
    }
    return map;
  }
  async findItemsByName(name: string): Promise<VaultItemSnapshot[]> {
    return snapshotItemsNamed(this.bwItems, name);
  }
  async createItem(): Promise<void> {}
  async replaceItem(): Promise<void> {}
  async trashItem(): Promise<void> {}
}

async function makeClientKey() {
  const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  return { privateKey: pair.privateKey, publicKeyJwk: await crypto.subtle.exportKey("jwk", pair.publicKey) };
}

const cleanups: Array<() => void> = [];
afterEach(() => {
  while (cleanups.length) cleanups.pop()!();
});

describe("parseExecContext validation", () => {
  test("accepts undefined (backward compatible) and valid full exec_context", () => {
    expect(parseExecContext(undefined)).toBeUndefined();
    expect(parseExecContext({})).toBeUndefined();
    expect(parseExecContext(SAMPLE_EXEC_CONTEXT)).toEqual(SAMPLE_EXEC_CONTEXT);

    const stdinCtx: ExecContext = {
      cwd: "/repo",
      stdin_code: {
        sha256: VALID_SHA256,
        bytes: 18,
        preview: "print('from stdin')",
        truncated: false,
      },
    };
    expect(parseExecContext(stdinCtx)).toEqual(stdinCtx);
  });

  test("rejects malformed, unknown-key, and oversized exec_context payloads", () => {
    const invalidCases: Array<[string, unknown]> = [
      ["non-object", "bad"],
      ["array", []],
      ["unknown top-level key", { cwd: "/repo", extra: 1 }],
      ["oversized cwd", { cwd: "/" + "a".repeat(500) }],
      ["control char in cwd", { cwd: "/repo\nnewline" }],
      ["invalid script sha256", { script: { ...SAMPLE_EXEC_CONTEXT.script, sha256: "not-hex" } }],
      ["invalid script git_status", { script: { ...SAMPLE_EXEC_CONTEXT.script, git_status: "modified" } }],
      ["oversized script preview", { script: { ...SAMPLE_EXEC_CONTEXT.script, preview: "x".repeat(4097) } }],
      ["script bytes past cap", { script: { ...SAMPLE_EXEC_CONTEXT.script, bytes: 1024 * 1024 + 1 } }],
      ["stdin_code bytes past 64 KiB cap", {
        stdin_code: { sha256: VALID_SHA256, bytes: 65537, preview: "x", truncated: true },
      }],
      ["stdin_code preview past 4096", {
        stdin_code: { sha256: VALID_SHA256, bytes: 5000, preview: "x".repeat(4097), truncated: true },
      }],
      ["stdin_code control char", {
        stdin_code: { sha256: VALID_SHA256, bytes: 4, preview: "a\u0000b", truncated: false },
      }],
      ["unknown caller key", { caller: { unknown_field: "x" } }],
      ["oversized caller field", { caller: { hermes_profile: "x".repeat(201) } }],
      ["invalid git commit", { git: { branch: "main", commit: "not-a-sha!", dirty: false, repo_rel_cwd: "." } }],
      ["non-boolean git dirty", { git: { branch: "main", commit: "abcdef1", dirty: "yes", repo_rel_cwd: "." } }],
    ];

    for (const [label, input] of invalidCases) {
      expect(() => parseExecContext(input), label).toThrow(RequestError);
    }
  });

  test("parseRequestBody stays backward-compatible when exec_context is omitted", async () => {
    const key = await makeClientKey();
    const parsed = parseRequestBody({
      request_id: "10000000-0000-4000-8000-000000000001",
      reason: "older cli without exec_context field",
      repo: "github.com/org/repo",
      host: "devbox",
      user: "dev",
      command_argv: ["gh", "api", "user"],
      items: [{ name: "Example API", bindings: [{ field: "password", env: "API_PASS" }] }],
      client_public_key_jwk: key.publicKeyJwk,
    });
    expect(parsed.exec_context).toBeUndefined();
  });
});

describe("exec_context forwarding through Broker -> WebhookApprover & TelegramApprover", () => {
  test("forwards exec_context into approval.requested, /v1/approver/pending, and sighting.notified; rejects invalid with 400", async () => {
    const events: WebhookEventPayload[] = [];
    const receiver = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(req) {
        events.push(JSON.parse(await req.text()) as WebhookEventPayload);
        return Response.json({ ok: true });
      },
    });
    const db = new Database(":memory:");
    const grants = new GrantStore(db);
    const clients = new ClientRegistry(db);
    const { token } = clients.add("cli-client");
    const vault = new FakeVault();
    const approver = new WebhookApprover(
      { webhookUrl: `http://127.0.0.1:${receiver.port}/hook`, secret: WEBHOOK_SECRET, retryDelayMs: 10 },
      {},
      { log: () => {} },
    );
    approver.start();
    const broker = new RequestBroker({ vault, grants, approver, approvalTimeoutMs: 5000, log: () => {} });
    const writes = new WriteBroker({ vault, grants, approver, approvalTimeoutMs: 5000, entryTtlMs: 5000, log: () => {} });
    const server = startHttpServer({
      clients, broker, writes, vault, hostname: "127.0.0.1", port: 0, webhookApprover: approver, log: () => {},
    });
    cleanups.push(() => {
      approver.stop();
      server.stop(true);
      receiver.stop(true);
      db.close();
    });

    const baseUrl = `http://127.0.0.1:${server.port}`;
    const key = await makeClientKey();

    // Oversized/malformed exec_context returns HTTP 400 synchronously.
    const badRes = await fetch(`${baseUrl}/v1/requests`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        request_id: "10000000-0000-4000-8000-000000000099",
        reason: "invalid exec_context should fail 400",
        repo: "github.com/org/repo",
        host: "devbox",
        user: "dev",
        command_argv: ["python3", "scripts/deploy.py"],
        items: [{ name: "Example API", bindings: [{ field: "password", env: "API_PASS" }] }],
        client_public_key_jwk: key.publicKeyJwk,
        exec_context: { cwd: "x".repeat(600) },
      }),
    });
    expect(badRes.status).toBe(400);

    // Valid exec_context reaches approval.requested and /v1/approver/pending.
    const reqId = "10000000-0000-4000-8000-000000000001";
    const reqPromise = fetch(`${baseUrl}/v1/requests`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        request_id: reqId,
        reason: "deploy with full execution context",
        repo: "github.com/org/repo",
        host: "devbox",
        user: "dev",
        agent: "hermes:ops",
        command_argv: ["python3", "./scripts/deploy.py"],
        items: [{ name: "Example API", bindings: [{ field: "password", env: "API_PASS" }] }],
        client_public_key_jwk: key.publicKeyJwk,
        exec_context: SAMPLE_EXEC_CONTEXT,
      }),
    });

    // Wait for approval.requested
    const deadline = Date.now() + 2000;
    while (!events.some((e) => e.event === "approval.requested") && Date.now() < deadline) {
      await Bun.sleep(15);
    }
    const approvalEvent = events.find((e) => e.event === "approval.requested");
    expect(approvalEvent).toBeDefined();
    if (approvalEvent?.event === "approval.requested") {
      expect(approvalEvent.card.exec_context).toEqual(SAMPLE_EXEC_CONTEXT);
      expect(approvalEvent.card.agent).toBe("hermes:ops");
    }

    const pendingRes = await fetch(`${baseUrl}/v1/approver/pending`, {
      headers: { Authorization: `Bearer ${WEBHOOK_SECRET}` },
    });
    const pendingJson = await pendingRes.json() as { pending: Array<{ card: { exec_context?: ExecContext } }> };
    expect(pendingJson.pending[0].card.exec_context).toEqual(SAMPLE_EXEC_CONTEXT);

    // Approve for 1h
    await fetch(`${baseUrl}/v1/approver/requests/${reqId}/decide`, {
      method: "POST",
      headers: { Authorization: `Bearer ${WEBHOOK_SECRET}`, "Content-Type": "application/json" },
      body: JSON.stringify({ approved: true, ttl: "1h", decided_by: "policy-l0" }),
    });
    const firstResult = JSON.parse((await (await reqPromise).text()).trim());
    expect(firstResult.approved).toBe(true);

    // Second request with a new script triggers sighting.notified carrying exec_context.
    const secondCtx: ExecContext = {
      ...SAMPLE_EXEC_CONTEXT,
      script: { ...SAMPLE_EXEC_CONTEXT.script!, path: "./scripts/verify.py" },
    };
    const fastRes = await fetch(`${baseUrl}/v1/requests`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        request_id: "10000000-0000-4000-8000-000000000002",
        reason: "verify deployment under existing grant",
        repo: "github.com/org/repo",
        host: "devbox",
        user: "dev",
        agent: "hermes:ops",
        command_argv: ["python3", "./scripts/verify.py"],
        items: [{ name: "Example API", bindings: [{ field: "password", env: "API_PASS" }] }],
        client_public_key_jwk: key.publicKeyJwk,
        exec_context: secondCtx,
      }),
    });
    expect(JSON.parse((await fastRes.text()).trim()).grant_reused).toBe(true);

    const sightingDeadline = Date.now() + 2000;
    while (!events.some((e) => e.event === "sighting.notified") && Date.now() < sightingDeadline) {
      await Bun.sleep(15);
    }
    const sightingEvent = events.find((e) => e.event === "sighting.notified");
    expect(sightingEvent).toBeDefined();
    if (sightingEvent?.event === "sighting.notified") {
      expect(sightingEvent.card.exec_context).toEqual(secondCtx);
    }
  });

  test("Telegram approval & sighting cards render bounded safe exec_context summary", () => {
    const approvalMsgs = buildApprovalMessages({
      id: "10000000-0000-4000-8000-000000000010",
      reason: "run stdin code snippet",
      command: "python3 -",
      inline_shell: true,
      items: [{ name: "Example API", bindings: [{ field: "password", env: "API_PASS" }] }],
      repo: "github.com/org/repo",
      host: "devbox",
      user: "dev",
      agent: "hermes:ops",
      client_name: "cli",
      expires_at: "2030-01-01T00:10:00.000Z",
      exec_context: {
        cwd: "/repo",
        caller: { hermes_profile: "ops", parent_process: "hermes" },
        git: { branch: "main", commit: "abcdef1234567890", dirty: true, repo_rel_cwd: "." },
        stdin_code: {
          sha256: VALID_SHA256,
          bytes: 5000,
          preview: "<script>&".repeat(400),
          truncated: true,
        },
      },
    });
    const combined = approvalMsgs.join("\n");
    expect(combined).toContain("hermes=ops");
    expect(combined).toContain("main@abcdef123456 (dirty)");
    expect(combined).toContain("5000B");
    expect(combined).toContain("&lt;script&gt;&amp;");
    expect(combined).not.toContain("<script>");
    expect(approvalMsgs.every((m) => m.length <= TELEGRAM_MESSAGE_LIMIT)).toBe(true);

    const sightingMsgs = buildSightingMessages({
      id: "10000000-0000-4000-8000-000000000011",
      reason: "run tracked script",
      command: "python3 ./scripts/deploy.py",
      inline_shell: false,
      inline_grant: false,
      items: [{ name: "Example API", bindings: [{ field: "password", env: "API_PASS" }] }],
      repo: "github.com/org/repo",
      host: "devbox",
      user: "dev",
      agent: "hermes:ops",
      client_name: "cli",
      expires_at: "2030-01-01T01:00:00.000Z",
      grant_keys: ["k1"],
      exec_context: SAMPLE_EXEC_CONTEXT,
    });
    const sightingCombined = sightingMsgs.join("\n");
    expect(sightingCombined).toContain("./scripts/deploy.py");
    expect(sightingCombined).toContain("tracked_clean");
    expect(sightingMsgs.every((m) => m.length <= TELEGRAM_MESSAGE_LIMIT)).toBe(true);
  });
});
