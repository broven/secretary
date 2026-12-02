// Integration: the real broker stack (http.ts + requests.ts + grants.ts +
// clients.ts + envelope.ts + TelegramApprover) with only the mandated fakes —
// a fake Telegram Bot API server and an injected fake vault layer.

import { afterEach, describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { ClientRegistry } from "../src/clients.ts";
import { decryptCredentialEnvelope } from "../src/envelope.ts";
import { GrantStore, listGrantEntries } from "../src/grants.ts";
import { startHttpServer } from "../src/http.ts";
import { RequestBroker } from "../src/requests.ts";
import { TelegramApprover } from "../src/approver_telegram.ts";
import { createAutoApprover } from "../src/approver_auto.ts";
import { SpecBroker } from "../src/spec_approvals.ts";
import { SpecGrantStore } from "../src/spec_grants.ts";
import type { ResolvedItem, SecretField, Vault } from "../src/vault.ts";
import { resolveNamesAgainstCatalog, valueKey } from "../src/vault.ts";
import { WriteBroker } from "../src/writes.ts";
import { startFakeTelegram, type FakeTelegram } from "./helpers/fake_telegram.ts";

const OWNER = 42;

/** Metadata a test does not care about is optional and filled with neutral defaults. */
type FakeItem =
  & Omit<ResolvedItem, "created_at" | "how_to_get">
  & { created_at?: string; how_to_get?: string; values: Partial<Record<SecretField, string>> };

class FakeVault implements Vault {
  syncCount = 0;
  private readonly items: Array<ResolvedItem & { values: Partial<Record<SecretField, string>> }>;
  private readonly resolveDelayMs: number;
  constructor(items: FakeItem[], resolveDelayMs = 0) {
    this.items = items.map((item) => ({ created_at: item.revision, how_to_get: "", ...item }));
    this.resolveDelayMs = resolveDelayMs;
  }
  async catalog(query = "") {
    const normalized = query.trim().toLowerCase();
    return this.items
      .filter((item) => !normalized || item.name.toLowerCase().includes(normalized))
      .map(({ name, description, fields, created_at, how_to_get }) =>
        ({ name, description, fields, created_at, how_to_get }));
  }
  // These read-path tests never write; the write surface exists only to satisfy
  // the Vault contract, and is loud if a test reaches it by accident.
  async findItemsByName(): Promise<never> {
    throw new Error("fake vault: read-only");
  }
  async createItem(): Promise<never> {
    throw new Error("fake vault: read-only");
  }
  async replaceItem(): Promise<never> {
    throw new Error("fake vault: read-only");
  }
  async trashItem(): Promise<never> {
    throw new Error("fake vault: read-only");
  }
  async resolveByName(names: string[]) {
    if (this.resolveDelayMs > 0) await Bun.sleep(this.resolveDelayMs);
    return resolveNamesAgainstCatalog(names, this.items);
  }
  async itemNames() {
    return new Map(this.items.map((item) => [item.item_id, item.name]));
  }
  async readValues(units: Array<{ item_id: string; field: SecretField }>) {
    this.syncCount++;
    const map = new Map<string, string>();
    for (const unit of units) {
      const item = this.items.find((candidate) => candidate.item_id === unit.item_id);
      const value = item?.values[unit.field];
      if (value === undefined) throw new Error("fake vault: missing value");
      map.set(valueKey(unit.item_id, unit.field), value);
    }
    return map;
  }
}

type Stack = {
  url: string;
  token: string;
  client_id: string;
  /** The registry, so a test can register a second Client's token. */
  clients: ClientRegistry;
  telegram: FakeTelegram;
  approver: TelegramApprover;
  grants: GrantStore;
  specs: SpecGrantStore;
  /** The shared in-memory database, for expiry/clocks the API cannot reach. */
  db: Database;
  vault: FakeVault;
  stop(): void;
};

const cleanups: Array<() => void> = [];
afterEach(() => {
  while (cleanups.length) cleanups.pop()!();
});

async function startStack(options: { approvalTimeoutMs?: number; vaultResolveDelayMs?: number } = {}): Promise<Stack> {
  const db = new Database(":memory:");
  const grants = new GrantStore(db);
  const specs = new SpecGrantStore(db);
  const clients = new ClientRegistry(db);
  const { client_id, token } = clients.add("test-agent");
  const vault = new FakeVault([
    {
      item_id: "11111111-aaaa-bbbb-cccc-000000000001",
      revision: "2030-01-01T00:00:00.000Z",
      name: "Example API",
      description: "test item",
      fields: ["username", "password", "api_key"],
      values: { username: "svc-user", password: "example-secret-value", api_key: "custom-field-value" },
    },
    {
      item_id: "11111111-aaaa-bbbb-cccc-000000000002",
      revision: "2030-01-01T00:00:00.000Z",
      name: "Other API",
      description: "",
      fields: ["password"],
      values: { password: "other-secret-value" },
    },
  ], options.vaultResolveDelayMs ?? 0);
  const telegram = await startFakeTelegram();
  const approver = new TelegramApprover(
    { botToken: "test-bot-token", chatId: "100", allowedUserIds: [OWNER], apiBase: telegram.url },
    // Wired as main.ts wires it.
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
  const broker = new RequestBroker({
    vault,
    grants,
    specs,
    approver,
    approvalTimeoutMs: options.approvalTimeoutMs ?? 5_000,
    log: () => {},
  });
  const specBroker = new SpecBroker({
    vault,
    specs,
    grants,
    approver,
    approvalTimeoutMs: options.approvalTimeoutMs ?? 5_000,
    log: () => {},
  });
  const writes = new WriteBroker({
    vault,
    grants,
    approver,
    approvalTimeoutMs: options.approvalTimeoutMs ?? 5_000,
    entryTtlMs: 60_000,
    log: () => {},
  });
  const server = startHttpServer({
    clients,
    broker,
    writes,
    specs: specBroker,
    vault,
    hostname: "127.0.0.1",
    port: 0,
    log: () => {},
  });
  const stack: Stack = {
    url: `http://127.0.0.1:${server.port}`,
    token,
    client_id,
    clients,
    telegram,
    approver,
    grants,
    specs,
    db,
    vault,
    stop() {
      approver.stop();
      telegram.stop();
      server.stop(true);
    },
  };
  cleanups.push(() => stack.stop());
  return stack;
}

async function clientKeys() {
  const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  return { privateKey: pair.privateKey, publicKeyJwk: await crypto.subtle.exportKey("jwk", pair.publicKey) };
}

function requestBody(overrides: Record<string, unknown>, publicKeyJwk: JsonWebKey) {
  return {
    request_id: crypto.randomUUID(),
    reason: "integration test exercising the approval path",
    repo: "github.com/example/repo",
    host: "test-host",
    user: "test-user",
    agent: "code-agent",
    command_argv: ["deploy-tool", "--push"],
    items: [{ name: "Example API", bindings: [{ field: "password", env: "EXAMPLE_TOKEN" }] }],
    ...overrides,
    client_public_key_jwk: publicKeyJwk,
  };
}

async function postRequest(stack: Stack, body: unknown, token = stack.token) {
  const response = await fetch(`${stack.url}/v1/requests`, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const text = await response.text();
  return { status: response.status, body: JSON.parse(text.trim()) };
}

const SPEC = "broven/secretary#25";

async function postSpecApproval(stack: Stack, body: unknown, token = stack.token) {
  const response = await fetch(`${stack.url}/v1/spec-approvals`, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const text = await response.text();
  return { status: response.status, body: JSON.parse(text.trim()) };
}

async function getSpecStatus(stack: Stack, spec: string, token = stack.token) {
  const response = await fetch(`${stack.url}/v1/spec-grants?spec=${encodeURIComponent(spec)}`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  const text = await response.text();
  return { status: response.status, body: JSON.parse(text.trim()) };
}

function specApprovalBody(overrides: Record<string, unknown> = {}) {
  return {
    request_id: crypto.randomUUID(),
    spec: SPEC,
    reason: "unattended development needs this credential for 7 days",
    items: [{ name: "Example API", fields: ["password"] }],
    ...overrides,
  };
}

function specButtons(telegram: FakeTelegram, index: number) {
  const markup = telegram.sentMessages[index].reply_markup as {
    inline_keyboard: Array<Array<{ text: string; callback_data: string }>>;
  };
  return markup.inline_keyboard.flat();
}

/** Wait until the fake telegram has recorded `count` sent messages. */
async function waitForMessages(telegram: FakeTelegram, count: number, timeoutMs = 5_000) {
  const deadline = Date.now() + timeoutMs;
  while (telegram.sentMessages.length < count) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${count} telegram messages`);
    await Bun.sleep(20);
  }
}

function firstCallback(telegram: FakeTelegram, index: number, prefix: string): string {
  const markup = telegram.sentMessages[index].reply_markup as {
    inline_keyboard: Array<Array<{ text: string; callback_data: string }>>;
  };
  const buttons = markup.inline_keyboard.flat();
  const match = buttons.find((button) => button.callback_data.includes(prefix));
  if (!match) throw new Error(`no button matching ${prefix} in ${JSON.stringify(buttons)}`);
  return match.callback_data;
}

describe("broker integration (fake telegram + fake vault)", () => {
  test("approve → grant written → second request takes the fast path", async () => {
    const stack = await startStack();
    const keys = await clientKeys();
    const body = requestBody({}, keys.publicKeyJwk);

    const pending = postRequest(stack, body);
    await waitForMessages(stack.telegram, 1);
    expect(stack.telegram.sentMessages[0].text).toContain("Example API");
    stack.telegram.pressButton(firstCallback(stack.telegram, 0, ":approve_8h"), OWNER);

    const { status, body: result } = await pending;
    expect(status).toBe(200);
    expect(result.approved).toBe(true);
    expect(result.ttl).toBe("8h");
    expect(result.grant_reused).toBeUndefined();
    const credentials = await decryptCredentialEnvelope(
      result.credential_envelope,
      keys.privateKey,
      body.request_id as string,
    );
    expect(credentials).toEqual({ EXAMPLE_TOKEN: "example-secret-value" });

    // Second request, same identity/item/field, different command: fast path,
    // no new approval card; the unseen command fires exactly one sighting.
    const keys2 = await clientKeys();
    const body2 = requestBody({ command_argv: ["other-tool", "run"] }, keys2.publicKeyJwk);
    const started = Date.now();
    const second = await postRequest(stack, body2);
    const fastPathMs = Date.now() - started;
    expect(second.status).toBe(200);
    expect(second.body.approved).toBe(true);
    expect(second.body.grant_reused).toBe(true);
    const credentials2 = await decryptCredentialEnvelope(
      second.body.credential_envelope,
      keys2.privateKey,
      body2.request_id as string,
    );
    expect(credentials2).toEqual({ EXAMPLE_TOKEN: "example-secret-value" });
    expect(fastPathMs).toBeLessThan(1000);

    await waitForMessages(stack.telegram, 2);
    const sighting = stack.telegram.sentMessages[1];
    expect(sighting.text).toContain("免审");
    const revokeData = firstCallback(stack.telegram, 1, "rv:");

    // Revoke via the sighting button, then the next request must re-approve.
    const answeredBefore = stack.telegram.answeredCallbacks.length;
    stack.telegram.pressButton(revokeData, OWNER);
    const revokeDeadline = Date.now() + 3_000;
    while (stack.telegram.answeredCallbacks.length <= answeredBefore) {
      if (Date.now() > revokeDeadline) throw new Error("revoke callback was never processed");
      await Bun.sleep(20);
    }
    const body3 = requestBody({ command_argv: ["third-tool"] }, (await clientKeys()).publicKeyJwk);
    const third = postRequest(stack, body3);
    await waitForMessages(stack.telegram, 3);
    stack.telegram.pressButton(firstCallback(stack.telegram, 2, ":deny"), OWNER);
    expect((await third).body).toEqual({ approved: false, denied_reason: "denied" });
  }, 20_000);

  test("the sighting revoke button survives a broker restart (P1-c)", async () => {
    const stack = await startStack();
    const keys = await clientKeys();
    // Approve once, then hit the fast path with a new command to emit a sighting.
    const first = postRequest(stack, requestBody({}, keys.publicKeyJwk));
    await waitForMessages(stack.telegram, 1);
    stack.telegram.pressButton(firstCallback(stack.telegram, 0, ":approve_7d"), OWNER);
    expect((await first).body.approved).toBe(true);
    const reused = await postRequest(stack, requestBody(
      { command_argv: ["another-tool"] },
      (await clientKeys()).publicKeyJwk,
    ));
    expect(reused.body.grant_reused).toBe(true);
    await waitForMessages(stack.telegram, 2);
    const revokeData = firstCallback(stack.telegram, 1, "rv:");

    // "Restart" the broker: a fresh approver with EMPTY memory over the same
    // SQLite — the revoke handle must resolve durably.
    stack.approver.stop();
    const approver2 = new TelegramApprover(
      { botToken: "test-bot-token", chatId: "100", allowedUserIds: [OWNER], apiBase: stack.telegram.url },
      { onRevoke: (sightingId) => stack.grants.revokeByHandle(sightingId) },
      { log: () => {} },
    );
    approver2.start();
    cleanups.push(() => approver2.stop());
    const answeredBefore = stack.telegram.answeredCallbacks.length;
    stack.telegram.pressButton(revokeData, OWNER);
    const deadline = Date.now() + 3_000;
    while (stack.telegram.answeredCallbacks.length <= answeredBefore) {
      if (Date.now() > deadline) throw new Error("revoke callback was never processed");
      await Bun.sleep(20);
    }
    expect(stack.telegram.answeredCallbacks.at(-1)!.text).toContain("已吊销");
    expect(stack.telegram.answeredCallbacks.at(-1)!.text).not.toContain("0 行");
  }, 20_000);

  test("reject → fail closed, no grant written", async () => {
    const stack = await startStack();
    const keys = await clientKeys();
    const body = requestBody({}, keys.publicKeyJwk);
    const pending = postRequest(stack, body);
    await waitForMessages(stack.telegram, 1);
    stack.telegram.pressButton(firstCallback(stack.telegram, 0, ":deny"), OWNER);
    const { status, body: result } = await pending;
    expect(status).toBe(200);
    expect(result).toEqual({ approved: false, denied_reason: "denied" });

    // A follow-up request must go to approval again (no grant was written).
    const body2 = requestBody({}, (await clientKeys()).publicKeyJwk);
    const pending2 = postRequest(stack, body2);
    await waitForMessages(stack.telegram, 2);
    stack.telegram.pressButton(firstCallback(stack.telegram, 1, ":deny"), OWNER);
    expect((await pending2).body.approved).toBe(false);
  }, 15_000);

  test("timeout → fail closed", async () => {
    const stack = await startStack({ approvalTimeoutMs: 400 });
    const keys = await clientKeys();
    const { status, body: result } = await postRequest(stack, requestBody({}, keys.publicKeyJwk));
    expect(status).toBe(200);
    expect(result).toEqual({ approved: false, denied_reason: "timeout" });
  }, 15_000);

  test("inline shell approved once writes no grant", async () => {
    const stack = await startStack();
    const keys = await clientKeys();
    const body = requestBody({ command_argv: ["sh", "-c", "echo $EXAMPLE_TOKEN | tool"] }, keys.publicKeyJwk);
    const pending = postRequest(stack, body);
    await waitForMessages(stack.telegram, 1);
    stack.telegram.pressButton(firstCallback(stack.telegram, 0, ":approve_once"), OWNER);
    const { body: result } = await pending;
    expect(result.approved).toBe(true);
    expect(result.ttl).toBe("once");

    // Same command again: still needs approval (no grant was written).
    const body2 = requestBody({
      command_argv: ["sh", "-c", "echo $EXAMPLE_TOKEN | tool"],
    }, (await clientKeys()).publicKeyJwk);
    const pending2 = postRequest(stack, body2);
    await waitForMessages(stack.telegram, 2);
    stack.telegram.pressButton(firstCallback(stack.telegram, 1, ":deny"), OWNER);
    expect((await pending2).body.approved).toBe(false);
  }, 15_000);

  test("inline approved for a period: fast path for any inline code, silent sighting, inline-only revoke", async () => {
    const stack = await startStack();
    const inlineBody = async (code: string) =>
      requestBody({ command_argv: ["sh", "-c", code] }, (await clientKeys()).publicKeyJwk);

    // An ordinary grant does not cover inline code.
    const ordinary = postRequest(stack, requestBody({}, (await clientKeys()).publicKeyJwk));
    await waitForMessages(stack.telegram, 1);
    stack.telegram.pressButton(firstCallback(stack.telegram, 0, ":approve_1h"), OWNER);
    expect((await ordinary).body.ttl).toBe("1h");
    const first = postRequest(stack, await inlineBody("tool --one"));
    await waitForMessages(stack.telegram, 2);
    stack.telegram.pressButton(firstCallback(stack.telegram, 1, ":approve_8h"), OWNER);
    const approved = (await first).body;
    expect(approved).toMatchObject({ approved: true, ttl: "8h" });
    expect(approved.grant_reused).toBeUndefined();

    // Different inline code: fast path, and a silent Sighting carrying the code.
    const keys = await clientKeys();
    const second = requestBody({ command_argv: ["sh", "-c", "tool --two"] }, keys.publicKeyJwk);
    const reused = await postRequest(stack, second);
    expect(reused.body).toMatchObject({ approved: true, grant_reused: true });
    expect(await decryptCredentialEnvelope(reused.body.credential_envelope, keys.privateKey, second.request_id as string))
      .toEqual({ EXAMPLE_TOKEN: "example-secret-value" });
    // Effective expiry is the inline one (8h), not the 1h ordinary one.
    expect(Date.parse(reused.body.expires_at) - Date.now()).toBeGreaterThan(7 * 60 * 60 * 1000);
    await waitForMessages(stack.telegram, 3);
    const sighting = stack.telegram.sentMessages[2];
    expect(sighting.disable_notification).toBe(true);
    expect(sighting.text).toContain("tool --two");
    expect(sighting.text).toContain("内联代码免审复用");
    // Approval cards, by contrast, ring.
    expect(stack.telegram.sentMessages[1].disable_notification).toBeUndefined();

    // Revoke only the inline permission: inline asks again, ordinary still flies.
    const answered = stack.telegram.answeredCallbacks.length;
    stack.telegram.pressButton(firstCallback(stack.telegram, 2, "ri:"), OWNER);
    const deadline = Date.now() + 3_000;
    while (stack.telegram.answeredCallbacks.length <= answered) {
      if (Date.now() > deadline) throw new Error("inline revoke was never processed");
      await Bun.sleep(20);
    }
    expect(stack.telegram.answeredCallbacks.at(-1)!.text).toBe("已撤销 1 行的内联权限");
    const ordinaryAgain = await postRequest(stack, requestBody(
      { command_argv: ["deploy-tool", "--push"] },
      (await clientKeys()).publicKeyJwk,
    ));
    expect(ordinaryAgain.body.grant_reused).toBe(true);
    const third = postRequest(stack, await inlineBody("tool --three"));
    await waitForMessages(stack.telegram, 4);
    stack.telegram.pressButton(firstCallback(stack.telegram, 3, ":deny"), OWNER);
    expect((await third).body).toEqual({ approved: false, denied_reason: "denied" });
  }, 20_000);

  test("/grants lists live approvals by item name and revokes from the listing", async () => {
    const stack = await startStack();
    const pending = postRequest(stack, requestBody({
      command_argv: ["sh", "-c", "tool"],
      items: [
        { name: "Example API", bindings: [{ field: "password", env: "A_TOKEN" }, { field: "username", env: "A_USER" }] },
      ],
    }, (await clientKeys()).publicKeyJwk));
    await waitForMessages(stack.telegram, 1);
    stack.telegram.pressButton(firstCallback(stack.telegram, 0, ":approve_7d"), OWNER);
    expect((await pending).body.approved).toBe(true);

    stack.telegram.sendText("/grants", OWNER, "100");
    await waitForMessages(stack.telegram, 2);
    const listing = stack.telegram.sentMessages[1];
    expect(listing.text).toContain("Example API（password、username）");
    expect(listing.text).toContain("内联到期");
    expect(listing.text).toContain("test-agent");

    stack.telegram.pressButton(firstCallback(stack.telegram, 1, "ga:"), OWNER, listing.message_id);
    const deadline = Date.now() + 3_000;
    while (stack.telegram.editedTexts.length === 0) {
      if (Date.now() > deadline) throw new Error("listing was never refreshed");
      await Bun.sleep(20);
    }
    expect(stack.telegram.editedTexts[0].text).toBe("当前没有生效中的授权。");
    expect(await listGrantEntries(stack.grants)).toEqual([]);
  }, 20_000);

  test("auth and validation: bad token 401, unknown item 400-ish error, reserved env rejected", async () => {
    const stack = await startStack();
    const keys = await clientKeys();
    const unauthorized = await fetch(`${stack.url}/v1/requests`, {
      method: "POST",
      headers: { Authorization: "Bearer wrong-token-wrong-token", "Content-Type": "application/json" },
      body: JSON.stringify(requestBody({}, keys.publicKeyJwk)),
    });
    expect(unauthorized.status).toBe(401);

    const unknownItem = await postRequest(stack, requestBody({
      items: [{ name: "No Such Item", bindings: [{ field: "password", env: "X_TOKEN" }] }],
    }, keys.publicKeyJwk));
    expect(unknownItem.body.error).toContain("No Such Item");
    expect(unknownItem.body.approved).toBeUndefined();

    const reserved = await postRequest(stack, requestBody({
      items: [{ name: "Example API", bindings: [{ field: "password", env: "BW_SESSION" }] }],
    }, keys.publicKeyJwk));
    expect(reserved.status).toBe(400);
    expect(reserved.body.error).toContain("reserved");

    const catalog = await fetch(`${stack.url}/v1/catalog?query=example`, {
      headers: { Authorization: `Bearer ${stack.token}` },
    });
    expect(catalog.status).toBe(200);
    const catalogBody = await catalog.json() as { items: Array<{ name: string }> };
    expect(catalogBody.items.map((item) => item.name)).toEqual(["Example API"]);
    expect(JSON.stringify(catalogBody)).not.toContain("example-secret-value");

    const health = await fetch(`${stack.url}/healthz`);
    expect(health.status).toBe(200);
  }, 15_000);

  test("a client disconnect mid-long-poll never crashes the broker", async () => {
    const stack = await startStack();
    const keys = await clientKeys();
    const body = requestBody({}, keys.publicKeyJwk);

    // Start a request, then drop the connection while it is parked.
    const abort = new AbortController();
    const doomed = fetch(`${stack.url}/v1/requests`, {
      method: "POST",
      headers: { Authorization: `Bearer ${stack.token}`, "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal: abort.signal,
    }).catch(() => null);
    await waitForMessages(stack.telegram, 1);
    abort.abort();
    await doomed;
    await Bun.sleep(50);

    // The Owner answers AFTER the client is gone: the decision must still be
    // processed (grant written per documented semantics) and, critically, the
    // resolve path must not blow up the process on the dead stream.
    stack.telegram.pressButton(firstCallback(stack.telegram, 0, ":approve_8h"), OWNER);
    await Bun.sleep(200);

    // Broker still alive and serving…
    const health = await fetch(`${stack.url}/healthz`);
    expect(health.status).toBe(200);
    // …and the late decision wrote the grant: a fresh request takes the fast path.
    const keys2 = await clientKeys();
    const body2 = requestBody({ command_argv: ["post-disconnect-tool"] }, keys2.publicKeyJwk);
    const second = await postRequest(stack, body2);
    expect(second.status).toBe(200);
    expect(second.body.approved).toBe(true);
    expect(second.body.grant_reused).toBe(true);
    const credentials = await decryptCredentialEnvelope(
      second.body.credential_envelope,
      keys2.privateKey,
      body2.request_id as string,
    );
    expect(credentials).toEqual({ EXAMPLE_TOKEN: "example-secret-value" });
  }, 15_000);

  test("chunked bodies past 256 KiB are rejected while streaming (P2-i)", async () => {
    const stack = await startStack();
    const chunk = new TextEncoder().encode("x".repeat(64 * 1024));
    // A streamed body with no content-length: the server must cut it off at
    // the cap instead of buffering it fully.
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        for (let index = 0; index < 6; index++) controller.enqueue(chunk);
        controller.close();
      },
    });
    const response = await fetch(`${stack.url}/v1/requests`, {
      method: "POST",
      headers: { Authorization: `Bearer ${stack.token}`, "Content-Type": "application/json" },
      body,
    });
    expect(response.status).toBe(413);
    expect(((await response.json()) as { error: string }).error).toContain("too large");
  }, 15_000);

  test("duplicate request_id shares one execution (idempotent delivery)", async () => {
    const stack = await startStack();
    const keys = await clientKeys();
    const body = requestBody({}, keys.publicKeyJwk);
    const first = postRequest(stack, body);
    const second = postRequest(stack, body);
    await waitForMessages(stack.telegram, 1);
    // Only ONE approval card despite two deliveries.
    await Bun.sleep(100);
    expect(stack.telegram.sentMessages.length).toBe(1);
    stack.telegram.pressButton(firstCallback(stack.telegram, 0, ":approve_1h"), OWNER);
    const [a, b] = await Promise.all([first, second]);
    expect(a.body.approved).toBe(true);
    expect(b.body.approved).toBe(true);
  }, 15_000);

  test("custom fields flow end to end (P2-1)", async () => {
    const stack = await startStack();
    const keys = await clientKeys();
    const body = requestBody({
      items: [{
        name: "Example API",
        bindings: [
          { field: "password", env: "EXAMPLE_TOKEN" },
          { field: "api_key", env: "EXAMPLE_API_KEY" },
        ],
      }],
    }, keys.publicKeyJwk);
    const pending = postRequest(stack, body);
    await waitForMessages(stack.telegram, 1);
    stack.telegram.pressButton(firstCallback(stack.telegram, 0, ":approve_1h"), OWNER);
    const { body: result } = await pending;
    expect(result.approved).toBe(true);
    const credentials = await decryptCredentialEnvelope(
      result.credential_envelope,
      keys.privateKey,
      body.request_id as string,
    );
    expect(credentials).toEqual({
      EXAMPLE_TOKEN: "example-secret-value",
      EXAMPLE_API_KEY: "custom-field-value",
    });
    // A field the item does not offer is rejected before approval.
    const bad = await postRequest(stack, requestBody({
      items: [{ name: "Other API", bindings: [{ field: "nope", env: "X_TOKEN" }] }],
    }, (await clientKeys()).publicKeyJwk));
    expect(bad.body.error).toContain("nope");
  }, 15_000);

  test("credential payloads past the client decrypt cap fail closed server-side (P2-8)", async () => {
    const db = new Database(":memory:");
    const grants = new GrantStore(db);
    const clients = new ClientRegistry(db);
    const { token } = clients.add("big-agent");
    // 10 items × 2 fields × 65,536-byte values ≈ 1.31 MB serialized — past the cap.
    const bigItems = Array.from({ length: 10 }, (_, index) => ({
      item_id: `11111111-aaaa-bbbb-cccc-9000000000${String(index).padStart(2, "0")}`,
      revision: "r",
      name: `Big ${index}`,
      description: "",
      fields: ["username", "password"],
      values: { username: "u".repeat(65_536), password: "p".repeat(65_536) },
    }));
    const vault = new FakeVault(bigItems);
    const approver = createAutoApprover({ env: { SECRETARY_DEV_AUTO_APPROVE: "1" }, log: () => {} });
    const broker = new RequestBroker({ vault, grants, approver, approvalTimeoutMs: 2_000, log: () => {} });
    const keys = await clientKeys();
    const body = requestBody({
      items: bigItems.map((item, index) => ({
        name: item.name,
        bindings: [
          { field: "username", env: `BIG_USER_${index}` },
          { field: "password", env: `BIG_PASS_${index}` },
        ],
      })),
    }, keys.publicKeyJwk);
    expect(broker.handle(body, { client_id: "c-big", name: "big-agent" }))
      .rejects.toThrow("credential payload too large");
  }, 15_000);

  test("dev auto-approver approves without telegram (gated)", async () => {
    const db = new Database(":memory:");
    const grants = new GrantStore(db);
    const clients = new ClientRegistry(db);
    const { token } = clients.add("dev-agent");
    const vault = new FakeVault([{
      item_id: "11111111-aaaa-bbbb-cccc-000000000009",
      revision: "r",
      name: "Dev Item",
      description: "",
      fields: ["password"],
      values: { password: "dev-secret" },
    }]);
    expect(() => createAutoApprover({ env: {}, log: () => {} })).toThrow();
    expect(() => createAutoApprover({
      env: { SECRETARY_DEV_AUTO_APPROVE: "1", NODE_ENV: "production" },
      log: () => {},
    })).toThrow();
    const approver = createAutoApprover({ env: { SECRETARY_DEV_AUTO_APPROVE: "1" }, log: () => {} });
    const broker = new RequestBroker({ vault, grants, approver, approvalTimeoutMs: 2_000, log: () => {} });
    const writes = new WriteBroker({
      vault,
      grants,
      approver,
      approvalTimeoutMs: 2_000,
      entryTtlMs: 60_000,
      log: () => {},
    });
    const server = startHttpServer({
      clients,
      broker,
      writes,
      vault,
      hostname: "127.0.0.1",
      port: 0,
      log: () => {},
    });
    cleanups.push(() => server.stop(true));
    const keys = await clientKeys();
    const body = requestBody({
      items: [{ name: "Dev Item", bindings: [{ field: "password", env: "DEV_TOKEN" }] }],
    }, keys.publicKeyJwk);
    const response = await fetch(`http://127.0.0.1:${server.port}/v1/requests`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const result = JSON.parse((await response.text()).trim());
    expect(result.approved).toBe(true);
    expect(result.decided_by).toBe("dev-auto-approver");
    const credentials = await decryptCredentialEnvelope(
      result.credential_envelope,
      keys.privateKey,
      body.request_id as string,
    );
    expect(credentials).toEqual({ DEV_TOKEN: "dev-secret" });
  }, 15_000);

  test("an all-clients permanent Grant covers another client's ordinary request and is revocable from its Sighting", async () => {
    const stack = await startStack();
    const [item] = await stack.vault.resolveByName(["Example API"]);
    stack.grants.saveLongTerm(
      "github.com/example/repo",
      [{ item_id: item!.item_id, field: "password" }],
      "permanent",
      stack.grants.newLongTermApprovalId(),
      "owner",
      new Date().toISOString(),
    );

    const keys = await clientKeys();
    const body = requestBody({ command_argv: ["deploy-tool", "run"] }, keys.publicKeyJwk);
    const fast = await postRequest(stack, body);
    expect(fast.status).toBe(200);
    expect(fast.body.approved).toBe(true);
    expect(fast.body.grant_reused).toBe(true);
    expect(fast.body.ttl).toBe("permanent");
    // The permanent sentinel on the wire, not a far-future timestamp.
    expect(fast.body.expires_at).toBe(0);
    const credentials = await decryptCredentialEnvelope(
      fast.body.credential_envelope,
      keys.privateKey,
      body.request_id as string,
    );
    expect(credentials).toEqual({ EXAMPLE_TOKEN: "example-secret-value" });

    // No approval card: the only message is a silent Sighting that names the
    // permanent reuse and carries the all-clients row's revoke handle.
    await waitForMessages(stack.telegram, 1);
    expect(stack.telegram.sentMessages[0].disable_notification).toBe(true);
    expect(stack.telegram.sentMessages[0].text).toContain("免审");
    expect(stack.telegram.sentMessages[0].text).toContain("永久");

    const revokeData = firstCallback(stack.telegram, 0, "rv:");
    const answeredBefore = stack.telegram.answeredCallbacks.length;
    stack.telegram.pressButton(revokeData, OWNER);
    const deadline = Date.now() + 3_000;
    while (stack.telegram.answeredCallbacks.length <= answeredBefore) {
      if (Date.now() > deadline) throw new Error("revoke callback was never processed");
      await Bun.sleep(20);
    }
    expect(await listGrantEntries(stack.grants)).toEqual([]);

    // Revoked: the next identical request must ask again.
    const pending = postRequest(stack, requestBody(
      { command_argv: ["deploy-tool", "run"] },
      (await clientKeys()).publicKeyJwk,
    ));
    await waitForMessages(stack.telegram, 2);
    stack.telegram.pressButton(firstCallback(stack.telegram, 1, ":deny"), OWNER);
    expect((await pending).body).toEqual({ approved: false, denied_reason: "denied" });
  }, 20_000);

  test("an all-clients ordinary Grant covers neither inline code nor another repo", async () => {
    const stack = await startStack();
    const [item] = await stack.vault.resolveByName(["Example API"]);
    stack.grants.saveLongTerm(
      "github.com/example/repo",
      [{ item_id: item!.item_id, field: "password" }],
      "permanent",
      stack.grants.newLongTermApprovalId(),
      "owner",
      new Date().toISOString(),
    );

    // Inline code needs the separate inline permission (ADR-0009); the grant
    // is ordinary-only, so this must park.
    const inline = postRequest(stack, requestBody(
      { command_argv: ["sh", "-c", "echo hi"] },
      (await clientKeys()).publicKeyJwk,
    ));
    await waitForMessages(stack.telegram, 1);
    expect(stack.telegram.sentMessages[0].text).toContain("内联");
    stack.telegram.pressButton(firstCallback(stack.telegram, 0, ":deny"), OWNER);
    expect((await inline).body).toEqual({ approved: false, denied_reason: "denied" });

    // Same Item and Client, different repo: the repo is part of the Grant key.
    const otherRepo = postRequest(stack, requestBody(
      { repo: "github.com/example/other", command_argv: ["deploy-tool", "run"] },
      (await clientKeys()).publicKeyJwk,
    ));
    await waitForMessages(stack.telegram, 2);
    stack.telegram.pressButton(firstCallback(stack.telegram, 1, ":deny"), OWNER);
    expect((await otherRepo).body).toEqual({ approved: false, denied_reason: "denied" });
  }, 20_000);
  test("a finite approval on an already-permanent row still reports ttl permanent", async () => {
    const stack = await startStack();
    const [item] = await stack.vault.resolveByName(["Example API"]);
    const identity = {
      caller_id: "test-agent",
      client_id: stack.client_id,
      repo: "github.com/example/repo",
    };
    const unit = [{ item_id: item!.item_id, field: "password" as const }];
    stack.grants.save(identity, unit, "permanent", "approval_perm0001");
    // A later finite approval on the same row must not shorten it, and the
    // wire must not claim a finite TTL while `expires_at` is the 0 sentinel.
    const [after] = stack.grants.save(identity, unit, "1h", "approval_hour0001");
    expect(after.permanent).toBe(true);

    const keys = await clientKeys();
    const body = requestBody({ command_argv: ["deploy-tool", "run"] }, keys.publicKeyJwk);
    const fast = await postRequest(stack, body);
    expect(fast.status).toBe(200);
    expect(fast.body.grant_reused).toBe(true);
    expect(fast.body.ttl).toBe("permanent");
    expect(fast.body.expires_at).toBe(0);
    const credentials = await decryptCredentialEnvelope(
      fast.body.credential_envelope,
      keys.privateKey,
      body.request_id as string,
    );
    expect(credentials).toEqual({ EXAMPLE_TOKEN: "example-secret-value" });
  }, 20_000);

  test("approve_permanent on an ordinary card grants this one Client a permanent Grant, listed as 永久 and revocable", async () => {
    const stack = await startStack();
    const keys = await clientKeys();
    const body = requestBody({}, keys.publicKeyJwk);

    const pending = postRequest(stack, body);
    await waitForMessages(stack.telegram, 1);
    stack.telegram.pressButton(firstCallback(stack.telegram, 0, ":approve_permanent"), OWNER);
    const result = await pending;
    expect(result.status).toBe(200);
    expect(result.body.approved).toBe(true);
    expect(result.body.ttl).toBe("permanent");
    // The 0 sentinel on the wire, not a far-future timestamp.
    expect(result.body.expires_at).toBe(0);

    // One row, for THIS Client: the all-clients wildcard is a different scope
    // that only the Owner's page/admin CLI write (ADR-0011).
    const rows = stack.grants.listAliveGrants();
    expect(rows).toHaveLength(1);
    expect(rows[0].client_id).toBe(stack.client_id);
    expect(rows[0].permanent).toBe(true);

    // Same Client, same repo/Item/Field, new command: fast path, no card.
    const body2 = requestBody({ command_argv: ["other-tool", "run"] }, (await clientKeys()).publicKeyJwk);
    const fast = await postRequest(stack, body2);
    expect(fast.body.approved).toBe(true);
    expect(fast.body.grant_reused).toBe(true);
    expect(fast.body.ttl).toBe("permanent");
    expect(fast.body.expires_at).toBe(0);
    // Its Sighting names the permanent coverage.
    await waitForMessages(stack.telegram, 2);
    expect(stack.telegram.sentMessages[1].text).toContain("永久");

    // /grants shows 永久 for this Client, and revoking from there works.
    stack.telegram.sendText("/grants", OWNER, "100");
    await waitForMessages(stack.telegram, 3);
    const listing = stack.telegram.sentMessages[2];
    expect(listing.text).toContain("普通到期：永久");
    expect(listing.text).toContain("客户端：test-agent");
    expect(listing.text).not.toContain("所有客户端");

    stack.telegram.pressButton(firstCallback(stack.telegram, 2, "ga:"), OWNER, listing.message_id);
    const deadline = Date.now() + 3_000;
    while (stack.telegram.editedTexts.length === 0) {
      if (Date.now() > deadline) throw new Error("listing was never refreshed after revoke");
      await Bun.sleep(20);
    }
    expect(stack.telegram.editedTexts[0].text).toBe("当前没有生效中的授权。");
    expect(await listGrantEntries(stack.grants)).toEqual([]);

    // Revoked: the identical request asks again.
    const again = postRequest(stack, requestBody(
      { command_argv: ["other-tool", "run"] },
      (await clientKeys()).publicKeyJwk,
    ));
    await waitForMessages(stack.telegram, 4);
    stack.telegram.pressButton(firstCallback(stack.telegram, 3, ":deny"), OWNER);
    expect((await again).body).toEqual({ approved: false, denied_reason: "denied" });
  }, 20_000);

  test("a permanent card grant covers only the Client that asked; a second Client still needs approval", async () => {
    const stack = await startStack();
    const first = postRequest(stack, requestBody({}, (await clientKeys()).publicKeyJwk));
    await waitForMessages(stack.telegram, 1);
    stack.telegram.pressButton(firstCallback(stack.telegram, 0, ":approve_permanent"), OWNER);
    expect((await first).body.ttl).toBe("permanent");

    // Same repo, Item and Field, same command shape — a different registered
    // Client. The card grant is scoped to the card's Client (ADR-0011), so this
    // must park for approval instead of reusing the perennial row.
    const second = stack.clients.add("second-agent");
    const pending = postRequest(stack, requestBody({}, (await clientKeys()).publicKeyJwk), second.token);
    await waitForMessages(stack.telegram, 2);
    const card = stack.telegram.sentMessages[1];
    expect(card.text).toContain("second-agent");
    expect(card.reply_markup).toBeDefined();
    stack.telegram.pressButton(firstCallback(stack.telegram, 1, ":deny"), OWNER);
    expect((await pending).body).toEqual({ approved: false, denied_reason: "denied" });

    // No row was minted for the second Client, and the first Client's row is
    // untouched.
    const rows = stack.grants.listAliveGrants();
    expect(rows).toHaveLength(1);
    expect(rows[0].client_id).toBe(stack.client_id);
    expect(rows[0].permanent).toBe(true);
  }, 20_000);

  test("a permanent card grant covers no inline code, and a later 1h card press cannot shorten it", async () => {
    const stack = await startStack();
    const first = postRequest(stack, requestBody({}, (await clientKeys()).publicKeyJwk));
    await waitForMessages(stack.telegram, 1);
    stack.telegram.pressButton(firstCallback(stack.telegram, 0, ":approve_permanent"), OWNER);
    expect((await first).body.ttl).toBe("permanent");

    // Inline code needs its own, always-expiring permission (ADR-0009): the
    // permanent ordinary row does not cover it and the inline card offers no
    // permanent button.
    const inlinePending = postRequest(stack, requestBody(
      { command_argv: ["sh", "-c", "echo hi"] },
      (await clientKeys()).publicKeyJwk,
    ));
    await waitForMessages(stack.telegram, 2);
    const inlineCard = stack.telegram.sentMessages[1];
    expect(inlineCard.text).toContain("内联");
    const inlineButtons = (inlineCard.reply_markup as {
      inline_keyboard: Array<Array<{ text: string; callback_data: string }>>;
    }).inline_keyboard.flat();
    expect(inlineButtons.some((button) => button.callback_data.endsWith(":approve_permanent"))).toBe(false);
    stack.telegram.pressButton(firstCallback(stack.telegram, 1, ":deny"), OWNER);
    expect((await inlinePending).body).toEqual({ approved: false, denied_reason: "denied" });

    // Never shortens: a 1h press on a card that includes the permanently
    // granted row (plus an uncovered Item, so the request parks) leaves that
    // row at the 0 sentinel.
    const both = postRequest(stack, requestBody({
      command_argv: ["deploy-tool", "--both"],
      items: [
        { name: "Example API", bindings: [{ field: "password", env: "A_TOKEN" }] },
        { name: "Other API", bindings: [{ field: "password", env: "B_TOKEN" }] },
      ],
    }, (await clientKeys()).publicKeyJwk));
    await waitForMessages(stack.telegram, 3);
    stack.telegram.pressButton(firstCallback(stack.telegram, 2, ":approve_1h"), OWNER);
    expect((await both).body.approved).toBe(true);

    const rows = stack.grants.listAliveGrants();
    const permanentRow = rows.find((row) => row.item_id === "11111111-aaaa-bbbb-cccc-000000000001");
    expect(permanentRow!.permanent).toBe(true);
    expect(permanentRow!.ttl).toBe("1h");
    const otherRow = rows.find((row) => row.item_id === "11111111-aaaa-bbbb-cccc-000000000002");
    expect(otherRow!.permanent).toBe(false);
    expect(otherRow!.ttl).toBe("1h");

    // /grants must not hide the finite unit behind the permanent one.
    stack.telegram.sendText("/grants", OWNER, "100");
    await waitForMessages(stack.telegram, 4);
    const listing = stack.telegram.sentMessages[3].text;
    expect(listing).toContain("普通到期：部分永久（最早有限到期 ");
    expect(listing).toContain("UTC）");
    expect(listing).toContain("Other API（password）");

    // The wire still reports permanent coverage for the untouched row.
    const fast = await postRequest(stack, requestBody(
      { command_argv: ["third-tool", "run"] },
      (await clientKeys()).publicKeyJwk,
    ));
    expect(fast.body.ttl).toBe("permanent");
    expect(fast.body.expires_at).toBe(0);
  }, 20_000);

  test("a forged approve_permanent on an inline card is refused and mints no permanent grant", async () => {
    const stack = await startStack();
    // Ordinary cards do offer the button now (#22); inline ones never do, and a
    // forged callback must be refused here — reaching save() would answer with
    // "inline permission cannot be permanent", a 5xx in-band error.
    const inlineBody = requestBody(
      { command_argv: ["sh", "-c", "echo hi"] },
      (await clientKeys()).publicKeyJwk,
    );
    const inlinePending = postRequest(stack, inlineBody);
    await waitForMessages(stack.telegram, 1);
    stack.telegram.pressButton(`ap:${inlineBody.request_id}:approve_permanent`, OWNER);
    const deadline = Date.now() + 3_000;
    while (!stack.telegram.answeredCallbacks.some((answer) => answer.text === "未知操作")) {
      if (Date.now() > deadline) throw new Error("forged permanent callback on an inline card was not rejected");
      await Bun.sleep(20);
    }
    // Still parked: a denial is the only way to settle it.
    stack.telegram.pressButton(`ap:${inlineBody.request_id}:deny`, OWNER);
    const inlineResult = await inlinePending;
    expect(inlineResult.status).toBe(200);
    expect(inlineResult.body).toEqual({ approved: false, denied_reason: "denied" });
    expect(stack.grants.listAliveGrants()).toHaveLength(0);
  }, 20_000);
});

  describe("spec grants (ADR-0012)", () => {
  test("approving a spec card grants 7 days to every client and every repo, inline code included", async () => {
    const stack = await startStack();
    const second = stack.clients.add("second-agent");
    const pending = postSpecApproval(stack, specApprovalBody());
    await waitForMessages(stack.telegram, 1);

    // The card: the spec reference, every item/field, the 7-day term, and the
    // warning that the spec number is self-reported and covers inline code.
    const card = stack.telegram.sentMessages[0];
    expect(card.text).toContain("批准 spec");
    expect(card.text).toContain(SPEC);
    expect(card.text).toContain("Example API");
    expect(card.text).toContain("password");
    expect(card.text).toContain("7 天");
    expect(card.text).toContain("任意内联代码");
    expect(card.text).toContain("spec 号可自报");
    const buttons = specButtons(stack.telegram, 0);
    expect(buttons).toHaveLength(2);
    expect(buttons.every((button) => button.callback_data.startsWith("sp:"))).toBe(true);
    expect(buttons.map((button) => button.callback_data.split(":")[2]).sort()).toEqual(["approve", "deny"]);
    for (const button of buttons) {
      expect(new TextEncoder().encode(button.callback_data).length).toBeLessThanOrEqual(64);
    }

    stack.telegram.pressButton(buttons.find((button) => button.callback_data.endsWith(":approve"))!.callback_data, OWNER);
    const approved = await pending;
    expect(approved.status).toBe(200);
    expect(approved.body.approved).toBe(true);
    const remaining = (Date.parse(approved.body.expires_at) - Date.now()) / 1000;
    expect(remaining).toBeGreaterThan(6.9 * 24 * 3600);
    expect(remaining).toBeLessThanOrEqual(7 * 24 * 3600 + 10);

    const status = await getSpecStatus(stack, SPEC, second.token);
    expect(status.status).toBe(200);
    expect(status.body.spec).toBe(SPEC);
    expect(status.body.approved).toHaveLength(1);
    expect(status.body.approved[0]).toMatchObject({ item: "Example API", field: "password", expires_at: approved.body.expires_at });
    expect(status.body.approved[0].remaining_seconds).toBeGreaterThan(6.9 * 24 * 3600);

    // Another Client, another repo, an ordinary command: the spec grant covers it.
    const keys = await clientKeys();
    const body = requestBody({
      repo: "github.com/another/repo",
      spec: SPEC,
      command_argv: ["deploy-tool", "verify"],
    }, keys.publicKeyJwk);
    const fast = await postRequest(stack, body, second.token);
    expect(fast.status).toBe(200);
    expect(fast.body.approved).toBe(true);
    expect(fast.body.grant_reused).toBe(true);
    expect(await decryptCredentialEnvelope(fast.body.credential_envelope, keys.privateKey, body.request_id as string))
      .toEqual({ EXAMPLE_TOKEN: "example-secret-value" });

    // The Sighting is silent and has NO revoke button: spec grants have no
    // active revocation (ADR-0012).
    await waitForMessages(stack.telegram, 2);
    const sighting = stack.telegram.sentMessages[1];
    expect(sighting.disable_notification).toBe(true);
    expect(sighting.text).toContain("免审");
    expect(sighting.reply_markup?.inline_keyboard.flat() ?? []).toHaveLength(0);

    // Inline code is covered by the same spec grant (Q25).
    const inlineKeys = await clientKeys();
    const inline = requestBody({
      repo: "github.com/another/repo",
      spec: SPEC,
      command_argv: ["sh", "-c", "echo $EXAMPLE_TOKEN"],
    }, inlineKeys.publicKeyJwk);
    const inlineFast = await postRequest(stack, inline, second.token);
    expect(inlineFast.body.approved).toBe(true);
    expect(inlineFast.body.grant_reused).toBe(true);
    expect(await decryptCredentialEnvelope(inlineFast.body.credential_envelope, inlineKeys.privateKey, inline.request_id as string))
      .toEqual({ EXAMPLE_TOKEN: "example-secret-value" });
    await waitForMessages(stack.telegram, 3);
    expect(stack.telegram.sentMessages[2].disable_notification).toBe(true);
  }, 20_000);

  test("containment: an unlisted field, a missing spec, and an expired grant all ask again", async () => {
    const stack = await startStack();
    const pending = postSpecApproval(stack, specApprovalBody());
    await waitForMessages(stack.telegram, 1);
    stack.telegram.pressButton(firstCallback(stack.telegram, 0, ":approve"), OWNER);
    expect((await pending).body.approved).toBe(true);

    // A field this spec never approved: parks, and the ordinary card says where
    // the request came from.
    const unlisted = postRequest(stack, requestBody({
      spec: SPEC,
      items: [{ name: "Example API", bindings: [{ field: "username", env: "EXAMPLE_USER" }] }],
    }, (await clientKeys()).publicKeyJwk));
    await waitForMessages(stack.telegram, 2);
    expect(stack.telegram.sentMessages[1].text).toContain(`来自 spec <code>${SPEC}</code>`);
    stack.telegram.pressButton(firstCallback(stack.telegram, 1, ":deny"), OWNER);
    expect((await unlisted).body).toEqual({ approved: false, denied_reason: "denied" });

    // No SECRETARY_SPEC/spec: the password is covered by a spec grant, but a
    // request that does not carry the reference must not use it.
    const withoutSpec = postRequest(stack, requestBody({
      repo: "github.com/another/repo",
      command_argv: ["deploy-tool", "run"],
    }, (await clientKeys()).publicKeyJwk));
    await waitForMessages(stack.telegram, 3);
    stack.telegram.pressButton(firstCallback(stack.telegram, 2, ":deny"), OWNER);
    expect((await withoutSpec).body).toEqual({ approved: false, denied_reason: "denied" });

    // Expiry is a clock fact: push it into the past and the same call parks.
    stack.db.run("UPDATE secret_spec_grants SET expires_at = ? WHERE spec = ?", [Date.now() - 1_000, SPEC]);
    const expired = postRequest(stack, requestBody({
      spec: SPEC,
      command_argv: ["expired-tool", "run"],
    }, (await clientKeys()).publicKeyJwk));
    await waitForMessages(stack.telegram, 4);
    stack.telegram.pressButton(firstCallback(stack.telegram, 3, ":deny"), OWNER);
    expect((await expired).body).toEqual({ approved: false, denied_reason: "denied" });

    const status = await getSpecStatus(stack, SPEC);
    expect(status.body.approved).toEqual([]);
  }, 20_000);

  test("a spec approval whose units are all covered returns approved without another card", async () => {
    const stack = await startStack();
    const first = postSpecApproval(stack, specApprovalBody());
    await waitForMessages(stack.telegram, 1);
    stack.telegram.pressButton(firstCallback(stack.telegram, 0, ":approve"), OWNER);
    expect((await first).body.approved).toBe(true);

    const second = await postSpecApproval(stack, specApprovalBody());
    expect(second.status).toBe(200);
    expect(second.body.approved).toBe(true);
    expect(Date.parse(second.body.expires_at)).toBeGreaterThan(Date.now() + 6.9 * 24 * 3600 * 1000);
    await Bun.sleep(100);
    expect(stack.telegram.sentMessages).toHaveLength(1);
  }, 20_000);

  test("denied and timed-out spec requests are reported under denied with a decision time", async () => {
    const stack = await startStack({ approvalTimeoutMs: 600 });
    const denied = postSpecApproval(stack, specApprovalBody());
    await waitForMessages(stack.telegram, 1);
    // While parked, status lists it as pending with the request id and deadline.
    const pendingStatus = await getSpecStatus(stack, SPEC);
    expect(pendingStatus.body.pending).toHaveLength(1);
    expect(pendingStatus.body.pending[0]).toMatchObject({ item: "Example API", field: "password" });
    expect(pendingStatus.body.pending[0].request_id).toBeString();
    expect(pendingStatus.body.pending[0].deadline).toBeString();

    stack.telegram.pressButton(firstCallback(stack.telegram, 0, ":deny"), OWNER);
    expect((await denied).body).toEqual({ approved: false, reason: "denied" });

    const timedOut = await postSpecApproval(stack, specApprovalBody({
      items: [{ name: "Example API", fields: ["username"] }],
    }));
    expect(timedOut.body).toEqual({ approved: false, reason: "timeout" });

    const status = await getSpecStatus(stack, SPEC);
    expect(status.body.approved).toEqual([]);
    expect(status.body.pending).toEqual([]);
    expect(status.body.denied).toEqual(expect.arrayContaining([
      expect.objectContaining({ item: "Example API", field: "password", decided_at: expect.any(String) }),
      expect.objectContaining({ item: "Example API", field: "username", decided_at: expect.any(String) }),
    ]));
  }, 20_000);

  test("a mixed Grant + spec hit tells the Owner the revoke button leaves the spec authorization in place", async () => {
    const stack = await startStack();
    // Both units covered by an ordinary Grant first…
    const ordinary = postRequest(stack, requestBody({
      items: [{
        name: "Example API",
        bindings: [
          { field: "password", env: "EXAMPLE_TOKEN" },
          { field: "username", env: "EXAMPLE_USER" },
        ],
      }],
    }, (await clientKeys()).publicKeyJwk));
    await waitForMessages(stack.telegram, 1);
    stack.telegram.pressButton(firstCallback(stack.telegram, 0, ":approve_1h"), OWNER);
    expect((await ordinary).body.approved).toBe(true);
    // …and username ALSO covered by the spec. The selected hit for username is
    // the Grant, but revoking it must not hide the spec coverage underneath.
    const specPending = postSpecApproval(stack, specApprovalBody({
      items: [{ name: "Example API", fields: ["username"] }],
    }));
    await waitForMessages(stack.telegram, 2);
    stack.telegram.pressButton(firstCallback(stack.telegram, 1, ":approve"), OWNER);
    expect((await specPending).body.approved).toBe(true);

    const body = requestBody({
      spec: SPEC,
      command_argv: ["mixed-coverage-tool", "run"],
      items: [{
        name: "Example API",
        bindings: [
          { field: "password", env: "EXAMPLE_TOKEN" },
          { field: "username", env: "EXAMPLE_USER" },
        ],
      }],
    }, (await clientKeys()).publicKeyJwk);
    const fast = await postRequest(stack, body);
    expect(fast.body.grant_reused).toBe(true);

    await waitForMessages(stack.telegram, 3);
    const sighting = stack.telegram.sentMessages[2];
    expect(sighting.disable_notification).toBe(true);
    expect(sighting.text).toContain("另有 spec");
    expect(sighting.text).toContain(SPEC);
    expect(sighting.text).toContain("Example API.username");
    expect(sighting.text).toContain("吊销按钮不影响 spec 授权");
    // The ordinary row is still revocable, so the button stays.
    expect(sighting.reply_markup?.inline_keyboard.flat().length ?? 0).toBeGreaterThan(0);
  }, 20_000);

  test("two HTTP deliveries of one request_id share one card instead of 500ing", async () => {
    const stack = await startStack({ vaultResolveDelayMs: 100 });
    const body = specApprovalBody();
    // Both deliveries must be in preflight at once for the old race to show.
    const first = postSpecApproval(stack, body);
    const second = postSpecApproval(stack, body);
    await waitForMessages(stack.telegram, 1);
    stack.telegram.pressButton(firstCallback(stack.telegram, 0, ":approve"), OWNER);
    const [a, b] = await Promise.all([first, second]);
    expect(a.status).toBe(200);
    expect(b.status).toBe(200);
    expect(a.body.approved).toBe(true);
    expect(b.body.approved).toBe(true);
    expect(stack.telegram.sentMessages).toHaveLength(1);
  }, 20_000);

  test("a denied renewal shows in both approved (old grant) and denied, until the next approval", async () => {
    const stack = await startStack();
    const initial = postSpecApproval(stack, specApprovalBody());
    await waitForMessages(stack.telegram, 1);
    stack.telegram.pressButton(firstCallback(stack.telegram, 0, ":approve"), OWNER);
    expect((await initial).body.approved).toBe(true);

    // Age the grant to one day left: the next ask is a renewal, not a fresh
    // grant, and a refusal must not hide the still-live old authorization.
    stack.db.run(
      "UPDATE secret_spec_grants SET expires_at = ? WHERE spec = ?",
      [Date.now() + 24 * 60 * 60 * 1000, SPEC],
    );
    const renewal = postSpecApproval(stack, specApprovalBody());
    await waitForMessages(stack.telegram, 2);
    // The old grant is still approved while the renewal ask is pending: status
    // reports both rather than hiding one behind the other.
    const whilePending = await getSpecStatus(stack, SPEC);
    expect(whilePending.body.approved).toHaveLength(1);
    expect(whilePending.body.pending).toEqual([
      expect.objectContaining({ item: "Example API", field: "password" }),
    ]);
    stack.telegram.pressButton(firstCallback(stack.telegram, 1, ":deny"), OWNER);
    expect((await renewal).body).toEqual({ approved: false, reason: "denied" });

    const deniedStatus = await getSpecStatus(stack, SPEC);
    expect(deniedStatus.body.approved).toHaveLength(1);
    expect(deniedStatus.body.approved[0]).toMatchObject({ item: "Example API", field: "password" });
    expect(deniedStatus.body.approved[0].remaining_seconds).toBeGreaterThan(85_000);
    expect(deniedStatus.body.approved[0].remaining_seconds).toBeLessThanOrEqual(86_400);
    expect(deniedStatus.body.denied).toEqual([
      expect.objectContaining({ item: "Example API", field: "password" }),
    ]);

    // A later approval becomes the latest Ask, so the denial clears.
    const retried = postSpecApproval(stack, specApprovalBody());
    await waitForMessages(stack.telegram, 3);
    stack.telegram.pressButton(firstCallback(stack.telegram, 2, ":approve"), OWNER);
    expect((await retried).body.approved).toBe(true);
    const approvedStatus = await getSpecStatus(stack, SPEC);
    expect(approvedStatus.body.denied).toEqual([]);
    expect(approvedStatus.body.approved[0].remaining_seconds).toBeGreaterThan(6.9 * 24 * 3600);
  }, 20_000);

  test("invalid specs and unknown items/fields are 400s", async () => {
    const stack = await startStack();
    const badRequest = await postRequest(stack, requestBody({
      spec: "Broven/Secretary#25",
    }, (await clientKeys()).publicKeyJwk));
    expect(badRequest.status).toBe(400);

    const badApproval = await postSpecApproval(stack, specApprovalBody({ spec: "broven/secretary" }));
    expect(badApproval.status).toBe(400);

    const badStatus = await getSpecStatus(stack, "Broven/Secretary#25");
    expect(badStatus.status).toBe(400);

    const unknownItem = await postSpecApproval(stack, specApprovalBody({
      items: [{ name: "No Such Item", fields: ["password"] }],
    }));
    expect(unknownItem.status).toBe(400);
    expect(unknownItem.body.error).toContain("No Such Item");

    const unknownField = await postSpecApproval(stack, specApprovalBody({
      items: [{ name: "Example API", fields: ["nope"] }],
    }));
    expect(unknownField.status).toBe(400);
    expect(unknownField.body.error).toContain("nope");
  }, 20_000);
});

test("a parked long poll answers with a byte immediately, not after a heartbeat", async () => {
    const stack = await startStack();
    const keys = await clientKeys();
    const abort = new AbortController();

    // A client's fetch does not resolve until the first body byte arrives, so
    // a server that waits a full heartbeat before speaking silently prepends
    // that delay to the caller's own wait. Measured live, that prologue pushed
    // a 100 s wait to 121 s against a 120 s harness timeout (ADR-0006).
    const started = Date.now();
    const response = await fetch(`${stack.url}/v1/requests`, {
      method: "POST",
      headers: { Authorization: `Bearer ${stack.token}`, "Content-Type": "application/json" },
      body: JSON.stringify(requestBody({}, keys.publicKeyJwk)),
      signal: abort.signal,
    });
    const reader = response.body!.getReader();
    await reader.read();
    const elapsed = Date.now() - started;

    // The heartbeat interval is 20 s; anything in that neighbourhood means the
    // first byte is riding on it again.
    expect(elapsed).toBeLessThan(2000);
    expect(response.status).toBe(200);

    await reader.cancel().catch(() => undefined);
    abort.abort();
    await Bun.sleep(50);
  });
