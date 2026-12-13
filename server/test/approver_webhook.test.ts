// WebhookApprover unit + full HTTP broker integration tests.
// Drives the real RequestBroker + WriteBroker + GrantStore + startHttpServer
// against a local fake webhook receiver (no mocks of secretary's own code).

import { afterEach, describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import {
  signWebhookPayload,
  WEBHOOK_EVENT_HEADER,
  WEBHOOK_SIGNATURE_HEADER,
  WEBHOOK_TIMESTAMP_HEADER,
  WebhookApprover,
  type WebhookEventPayload,
} from "../src/approver_webhook.ts";
import { ClientRegistry } from "../src/clients.ts";
import { decryptCredentialEnvelope } from "../src/envelope.ts";
import { GrantStore, listGrantEntries } from "../src/grants.ts";
import { startHttpServer } from "../src/http.ts";
import { RequestBroker } from "../src/requests.ts";
import type { BwItem, ResolvedItem, SecretField, Vault, VaultItemSnapshot } from "../src/vault.ts";
import { resolveNamesAgainstCatalog, snapshotItemsNamed, valueKey } from "../src/vault.ts";
import { WriteBroker } from "../src/writes.ts";

const WEBHOOK_SECRET = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

class FakeVault implements Vault {
  items: Array<ResolvedItem & { values: Partial<Record<SecretField, string>> }>;
  bwItems: BwItem[] = [];
  constructor() {
    this.items = [
      {
        item_id: "11111111-aaaa-bbbb-cccc-000000000001",
        revision: "2030-01-01T00:00:00.000Z",
        created_at: "2030-01-01T00:00:00.000Z",
        how_to_get: "",
        name: "Example API",
        description: "test item",
        fields: ["username", "password"],
        values: { username: "svc-user", password: "example-secret-value" },
      },
    ];
  }
  async catalog() {
    return this.items.map(({ name, description, fields, created_at, how_to_get }) => ({
      name,
      description,
      fields,
      created_at,
      how_to_get,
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
      if (val === undefined) throw new Error("missing value");
      map.set(valueKey(u.item_id, u.field), val);
    }
    return map;
  }
  async findItemsByName(name: string): Promise<VaultItemSnapshot[]> {
    return snapshotItemsNamed(this.bwItems, name);
  }
  async createItem(payload: unknown): Promise<void> {
    const item = JSON.parse(JSON.stringify(payload)) as BwItem;
    (item as Record<string, unknown>).id = "aaaaaaaa-bbbb-cccc-dddd-000000000001";
    this.bwItems.push(item);
  }
  async replaceItem(): Promise<void> {}
  async trashItem(): Promise<void> {}
}

type CapturedWebhook = {
  event: string | null;
  timestamp: string | null;
  signature: string | null;
  rawBody: string;
  payload: WebhookEventPayload;
};

const cleanups: Array<() => void> = [];
afterEach(() => {
  while (cleanups.length) cleanups.pop()!();
});

async function makeClientKey() {
  const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const publicKeyJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  return { privateKey: pair.privateKey, publicKeyJwk };
}

async function startWebhookStack(opts: {
  approvalTimeoutMs?: number;
  receiverHandler?: (req: Request, captured: CapturedWebhook) => Response | Promise<Response>;
} = {}) {
  const received: CapturedWebhook[] = [];
  const waiters: Array<() => void> = [];

  const receiver = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      const rawBody = await request.text();
      const captured: CapturedWebhook = {
        event: request.headers.get(WEBHOOK_EVENT_HEADER),
        timestamp: request.headers.get(WEBHOOK_TIMESTAMP_HEADER),
        signature: request.headers.get(WEBHOOK_SIGNATURE_HEADER),
        rawBody,
        payload: JSON.parse(rawBody) as WebhookEventPayload,
      };
      received.push(captured);
      while (waiters.length) waiters.shift()!();
      if (opts.receiverHandler) {
        return await opts.receiverHandler(request, captured);
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
  });

  const db = new Database(":memory:");
  const grants = new GrantStore(db);
  const clients = new ClientRegistry(db);
  const { client_id, token } = clients.add("test-agent");
  const vault = new FakeVault();
  const approver = new WebhookApprover(
    {
      webhookUrl: `http://127.0.0.1:${receiver.port}/hook`,
      secret: WEBHOOK_SECRET,
      retryDelayMs: 10,
    },
    {
      onRevoke: (sightingId) => grants.revokeByHandle(sightingId),
      onRevokeInline: (sightingId) => grants.revokeInlineByHandle(sightingId),
      listGrants: () => listGrantEntries(grants, () => vault.itemNames()),
      revokeApproval: (approvalId, scope) =>
        scope === "inline" ? grants.revokeApprovalInline(approvalId) : grants.revokeApproval(approvalId),
    },
    { log: () => {} },
  );
  approver.start();

  const timeoutMs = opts.approvalTimeoutMs ?? 5_000;
  const broker = new RequestBroker({ vault, grants, approver, approvalTimeoutMs: timeoutMs, log: () => {} });
  const writes = new WriteBroker({
    vault,
    grants,
    approver,
    approvalTimeoutMs: timeoutMs,
    entryTtlMs: 10_000,
    log: () => {},
  });
  const server = startHttpServer({
    clients,
    broker,
    writes,
    vault,
    hostname: "127.0.0.1",
    port: 0,
    approvalTimeoutMs: timeoutMs,
    webhookApprover: approver,
    log: () => {},
  });

  cleanups.push(() => {
    approver.stop();
    server.stop(true);
    receiver.stop(true);
    db.close();
  });

  async function waitForEvent(predicate: (e: CapturedWebhook) => boolean, maxMs = 2000): Promise<CapturedWebhook> {
    const deadline = Date.now() + maxMs;
    while (Date.now() < deadline) {
      const hit = received.find(predicate);
      if (hit) return hit;
      await new Promise<void>((r) => {
        const t = setTimeout(r, 25);
        waiters.push(() => {
          clearTimeout(t);
          r();
        });
      });
    }
    throw new Error("timed out waiting for webhook event");
  }

  return {
    url: `http://127.0.0.1:${server.port}`,
    token,
    client_id,
    received,
    waitForEvent,
    vault,
    grants,
    approver,
  };
}

describe("WebhookApprover", () => {
  test("delivers signed approval.requested, accepts callback decision, mints Grant, notifies Sighting, and revokes via API", async () => {
    const stack = await startWebhookStack();
    const key = await makeClientKey();
    const reqId = "10000000-0000-4000-8000-000000000001";

    const reqPromise = fetch(`${stack.url}/v1/requests`, {
      method: "POST",
      headers: { Authorization: `Bearer ${stack.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        request_id: reqId,
        reason: "need api password for staging deploy",
        repo: "github.com/broven/example",
        host: "devbox",
        user: "orca",
        command_argv: ["gh", "api", "user"],
        items: [{ name: "Example API", bindings: [{ field: "password", env: "API_PASS" }] }],
        client_public_key_jwk: key.publicKeyJwk,
      }),
    });

    const event = await stack.waitForEvent((e) => e.event === "approval.requested");
    expect(event.timestamp).toBeTruthy();
    expect(event.signature).toBe(signWebhookPayload(WEBHOOK_SECRET, event.timestamp!, event.rawBody));
    expect(event.payload.event).toBe("approval.requested");
    if (event.payload.event === "approval.requested") {
      expect(event.payload.card.id).toBe(reqId);
      expect(event.payload.card.command).toBe("gh api user");
      // Secret plaintext must never appear in webhook payload.
      expect(event.rawBody).not.toContain("example-secret-value");
    }

    // Ordinary client token cannot access /v1/approver/*
    const clientTry = await fetch(`${stack.url}/v1/approver/pending`, {
      headers: { Authorization: `Bearer ${stack.token}` },
    });
    expect(clientTry.status).toBe(401);

    // Webhook secret lists pending
    const pendingRes = await fetch(`${stack.url}/v1/approver/pending`, {
      headers: { Authorization: `Bearer ${WEBHOOK_SECRET}` },
    });
    expect(pendingRes.status).toBe(200);
    const pendingBody = await pendingRes.json() as { pending: Array<{ id: string; kind: string }> };
    expect(pendingBody.pending.map((p) => p.id)).toEqual([reqId]);

    // Ordinary request rejects ttl="once"
    const badTtl = await fetch(`${stack.url}/v1/approver/requests/${reqId}/decide`, {
      method: "POST",
      headers: { Authorization: `Bearer ${WEBHOOK_SECRET}`, "Content-Type": "application/json" },
      body: JSON.stringify({ approved: true, ttl: "once", decided_by: "cotree:test" }),
    });
    expect(badTtl.status).toBe(400);

    // Approve for 1h
    const decideRes = await fetch(`${stack.url}/v1/approver/requests/${reqId}/decide`, {
      method: "POST",
      headers: { Authorization: `Bearer ${WEBHOOK_SECRET}`, "Content-Type": "application/json" },
      body: JSON.stringify({ approved: true, ttl: "1h", decided_by: "secretary-agent" }),
    });
    expect(decideRes.status).toBe(200);

    // Second decision is rejected (first-decision-wins)
    const duplicate = await fetch(`${stack.url}/v1/approver/requests/${reqId}/decide`, {
      method: "POST",
      headers: { Authorization: `Bearer ${WEBHOOK_SECRET}`, "Content-Type": "application/json" },
      body: JSON.stringify({ approved: false }),
    });
    expect(duplicate.status).toBe(404);

    const response = await reqPromise;
    const result = JSON.parse((await response.text()).trim());
    expect(result.approved).toBe(true);
    expect(result.ttl).toBe("1h");
    expect(result.decided_by).toBe("secretary-agent");
    const decrypted = await decryptCredentialEnvelope(result.credential_envelope, key.privateKey, reqId);
    expect(decrypted).toEqual({ API_PASS: "example-secret-value" });

    // Second request with a new command hits fast path and triggers sighting.notified
    const reqId2 = "10000000-0000-4000-8000-000000000002";
    const fastRes = await fetch(`${stack.url}/v1/requests`, {
      method: "POST",
      headers: { Authorization: `Bearer ${stack.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        request_id: reqId2,
        reason: "second command under existing grant",
        repo: "github.com/broven/example",
        host: "devbox",
        user: "orca",
        command_argv: ["gh", "api", "repos/broven/example"],
        items: [{ name: "Example API", bindings: [{ field: "password", env: "API_PASS" }] }],
        client_public_key_jwk: key.publicKeyJwk,
      }),
    });
    const fastJson = JSON.parse((await fastRes.text()).trim());
    expect(fastJson.approved).toBe(true);
    expect(fastJson.grant_reused).toBe(true);

    const sighting = await stack.waitForEvent((e) => e.event === "sighting.notified");
    expect(sighting.payload.event).toBe("sighting.notified");

    // List grants and revoke via /v1/approver/grants*
    const grantsRes = await fetch(`${stack.url}/v1/approver/grants`, {
      headers: { Authorization: `Bearer ${WEBHOOK_SECRET}` },
    });
    const grantsJson = await grantsRes.json() as { grants: Array<{ approval_id: string }> };
    expect(grantsJson.grants.length).toBe(1);
    expect(grantsJson.grants[0].approval_id).toBe(reqId);

    const revokeRes = await fetch(`${stack.url}/v1/approver/grants/revoke`, {
      method: "POST",
      headers: { Authorization: `Bearer ${WEBHOOK_SECRET}`, "Content-Type": "application/json" },
      body: JSON.stringify({ approval_id: reqId, scope: "all" }),
    });
    expect(revokeRes.status).toBe(200);
    const revokeJson = await revokeRes.json() as { ok: boolean; removed: number };
    expect(revokeJson.removed).toBe(1);
  });

  test("inline shell approval rejects permanent ttl and supports once", async () => {
    const stack = await startWebhookStack();
    const key = await makeClientKey();
    const reqId = "20000000-0000-4000-8000-000000000001";

    const reqPromise = fetch(`${stack.url}/v1/requests`, {
      method: "POST",
      headers: { Authorization: `Bearer ${stack.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        request_id: reqId,
        reason: "one-off inline shell verification",
        repo: "github.com/broven/example",
        host: "devbox",
        user: "orca",
        command_argv: ["sh", "-c", "curl -fsS https://example.com"],
        items: [{ name: "Example API", bindings: [{ field: "password", env: "API_PASS" }] }],
        client_public_key_jwk: key.publicKeyJwk,
      }),
    });

    await stack.waitForEvent((e) => e.event === "approval.requested");

    const badPerm = await fetch(`${stack.url}/v1/approver/requests/${reqId}/decide`, {
      method: "POST",
      headers: { Authorization: `Bearer ${WEBHOOK_SECRET}`, "Content-Type": "application/json" },
      body: JSON.stringify({ approved: true, ttl: "permanent", decided_by: "secretary-agent" }),
    });
    expect(badPerm.status).toBe(400);

    const okOnce = await fetch(`${stack.url}/v1/approver/requests/${reqId}/decide`, {
      method: "POST",
      headers: { Authorization: `Bearer ${WEBHOOK_SECRET}`, "Content-Type": "application/json" },
      body: JSON.stringify({ approved: true, ttl: "once", decided_by: "secretary-agent" }),
    });
    expect(okOnce.status).toBe(200);

    const result = JSON.parse((await (await reqPromise).text()).trim());
    expect(result.approved).toBe(true);
    expect(result.ttl).toBe("once");
  });

  test("write approval flow works end-to-end via write.requested and /v1/approver/writes/:id/decide", async () => {
    const stack = await startWebhookStack();
    const reqId = "30000000-0000-4000-8000-000000000001";

    const writePromise = fetch(`${stack.url}/v1/writes`, {
      method: "POST",
      headers: { Authorization: `Bearer ${stack.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        request_id: reqId,
        operation: "create",
        item: "New Service Key",
        description: "new service api key for staging",
        reason: "store newly generated staging token",
        repo: "github.com/broven/example",
        host: "devbox",
        user: "orca",
        fields: [{ name: "password", source: "inline" }],
        values: { password: "super-secret-write-value" },
      }),
    });

    const event = await stack.waitForEvent((e) => e.event === "write.requested");
    expect(event.rawBody).not.toContain("super-secret-write-value");

    const decide = await fetch(`${stack.url}/v1/approver/writes/${reqId}/decide`, {
      method: "POST",
      headers: { Authorization: `Bearer ${WEBHOOK_SECRET}`, "Content-Type": "application/json" },
      body: JSON.stringify({ approved: true, decided_by: "owner:42" }),
    });
    expect(decide.status).toBe(200);

    const result = JSON.parse((await (await writePromise).text()).trim());
    expect(result.status).toBe("applied");
    expect(stack.vault.bwItems.length).toBe(1);
  });

  test("fails closed immediately when webhook delivery fails after retries", async () => {
    const stack = await startWebhookStack({
      approvalTimeoutMs: 10_000,
      receiverHandler: () => new Response("down", { status: 503 }),
    });
    const key = await makeClientKey();
    const reqId = "40000000-0000-4000-8000-000000000001";

    const res = await fetch(`${stack.url}/v1/requests`, {
      method: "POST",
      headers: { Authorization: `Bearer ${stack.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        request_id: reqId,
        reason: "should fail closed when receiver is down",
        repo: "github.com/broven/example",
        host: "devbox",
        user: "orca",
        command_argv: ["gh", "api", "user"],
        items: [{ name: "Example API", bindings: [{ field: "password", env: "API_PASS" }] }],
        client_public_key_jwk: key.publicKeyJwk,
      }),
    });
    const result = JSON.parse((await res.text()).trim());
    expect(result.approved).toBe(false);
    expect(result.denied_reason).toBe("timeout");
    expect(stack.received.length).toBe(3);
  });

  test("returns 404 on /v1/approver/* when webhookApprover is not enabled", async () => {
    const db = new Database(":memory:");
    const grants = new GrantStore(db);
    const clients = new ClientRegistry(db);
    const vault = new FakeVault();
    const dummyApprover = {
      async requestApproval() { return { approved: false as const, reason: "denied" as const }; },
      async requestWriteApproval() { return { approved: false as const, reason: "denied" as const }; },
      async notifySighting() {},
      async notifyWrite() {},
      start() {},
      stop() {},
    };
    const broker = new RequestBroker({ vault, grants, approver: dummyApprover, approvalTimeoutMs: 1000, log: () => {} });
    const writes = new WriteBroker({ vault, grants, approver: dummyApprover, approvalTimeoutMs: 1000, entryTtlMs: 1000, log: () => {} });
    const server = startHttpServer({ clients, broker, writes, vault, hostname: "127.0.0.1", port: 0, log: () => {} });
    cleanups.push(() => {
      server.stop(true);
      db.close();
    });

    const res = await fetch(`http://127.0.0.1:${server.port}/v1/approver/pending`, {
      headers: { Authorization: `Bearer ${WEBHOOK_SECRET}` },
    });
    expect(res.status).toBe(404);
  });
});
