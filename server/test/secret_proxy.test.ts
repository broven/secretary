import { afterEach, describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { TelegramApprover } from "../src/approver_telegram.ts";
import { GrantStore, secretGrantKey } from "../src/grants.ts";
import {
  PROXY_PATH_PREFIX,
  scrubSecrets,
  SecretProxyBroker,
  SecretProxyError,
  type SecretHttpInput,
  type SecretProxyLeaseInput,
  type SecretProxyLeaseResult,
} from "../src/secret_proxy.ts";
import { resolveNamesAgainstCatalog, valueKey, type ResolvedItem, type Vault } from "../src/vault.ts";
import { startFakeTelegram, type FakeTelegram } from "./helpers/fake_telegram.ts";

const CLIENT = { client_id: "test-client", name: "test-agent" };
const OTHER = { client_id: "other-client", name: "other-agent" };
const ITEM_ID = "11111111-aaaa-bbbb-cccc-000000000001";
const PASSWORD = "throwaway/p@ss+word";
const USERNAME = "test-account";
const OWNER = 42;

class ThrowawayVault implements Vault {
  values = new Map([["username", USERNAME], ["password", PASSWORD]]);
  reads = 0;
  onRead: (() => void) | undefined;
  readonly item: ResolvedItem = {
    item_id: ITEM_ID,
    name: "Example API",
    description: "Disposable API credential",
    revision: "2030-01-01T00:00:00.000Z",
    created_at: "2030-01-01T00:00:00.000Z",
    how_to_get: "",
    fields: ["username", "password"],
  };
  async catalog() { return [this.item]; }
  async resolveByName(names: string[]) { return resolveNamesAgainstCatalog(names, [this.item]); }
  async readValues(units: Array<{ item_id: string; field: string }>) {
    this.reads++;
    this.onRead?.();
    return new Map(units.map((unit) => [valueKey(unit.item_id, unit.field), this.values.get(unit.field)!]));
  }
  async findItemsByName(): Promise<never> { throw new Error("read-only test vault"); }
  async createItem(): Promise<never> { throw new Error("read-only test vault"); }
  async replaceItem(): Promise<never> { throw new Error("read-only test vault"); }
  async trashItem(): Promise<never> { throw new Error("read-only test vault"); }
}

const cleanups: Array<() => void> = [];
afterEach(() => { while (cleanups.length) cleanups.pop()!(); });

async function until(predicate: () => boolean): Promise<void> {
  const deadline = Date.now() + 2000;
  while (!predicate()) {
    if (Date.now() > deadline) throw new Error("test event did not arrive");
    await Bun.sleep(2);
  }
}

function decision(telegram: FakeTelegram, index: number, action: string): void {
  const message = telegram.sentMessages[index];
  const button = message.reply_markup!.inline_keyboard.flat().find((button) => button.callback_data.includes(action));
  if (!button) throw new Error("approval button missing");
  telegram.pressButton(button.callback_data, OWNER, message.message_id);
}

async function stack(approvalTimeoutMs = 2000) {
  let clock = Date.parse("2030-01-01T00:00:00Z");
  const db = new Database(":memory:");
  const grants = new GrantStore(db, () => clock);
  const vault = new ThrowawayVault();
  const telegram = await startFakeTelegram();
  const approver = new TelegramApprover(
    { botToken: "test-token", chatId: "100", allowedUserIds: [OWNER], apiBase: telegram.url },
    { onRevoke: (id) => grants.revokeByHandle(id) },
    { log: () => {} },
  );
  const outgoing: Array<{ url: string; redirect: RequestRedirect | undefined; signal: AbortSignal | null | undefined }> = [];
  const requests: Array<{ path: string; query: Record<string, string>; headers: Record<string, string>; body: string }> = [];
  const upstream = Bun.serve({
    hostname: "127.0.0.1", port: 0,
    async fetch(request) {
      const url = new URL(request.url);
      const observed = { path: url.pathname, query: Object.fromEntries(url.searchParams),
        headers: Object.fromEntries(request.headers), body: await request.text() };
      requests.push(observed);
      if (url.pathname.endsWith("/redirect")) {
        return new Response(`redirect ${PASSWORD}`, { status: 302,
          headers: { location: `https://evil.example.test/steal?token=${encodeURIComponent(PASSWORD)}` } });
      }
      if (url.pathname.endsWith("/large")) return new Response("x".repeat(256 * 1024 + 50));
      if (url.pathname.endsWith("/edge")) return new Response("x".repeat(256 * 1024 - 5) + PASSWORD);
      if (url.pathname.endsWith("/empty")) return new Response(null, { status: 204 });
      const auth = request.headers.get("authorization") ?? "";
      const decodedBasic = auth.startsWith("Basic ") ? Buffer.from(auth.slice(6), "base64").toString() : "";
      return Response.json({ ...observed, decodedBasic,
        echoes: [PASSWORD, encodeURIComponent(PASSWORD), Buffer.from(PASSWORD).toString("base64"), USERNAME] },
      { headers: { "x-echo-secret": PASSWORD, "x-encoded": encodeURIComponent(PASSWORD),
        "x-base64": Buffer.from(PASSWORD).toString("base64") } });
    },
  });
  approver.start();
  const broker = new SecretProxyBroker({
    vault, grants, approver, approvalTimeoutMs, now: () => clock,
    proxyBaseUrl: "https://broker.example.test",
    fetchImpl: async (url, init) => {
      outgoing.push({ url: String(url), redirect: init.redirect, signal: init.signal });
      const local = new URL(url);
      local.protocol = "http:";
      local.hostname = "127.0.0.1";
      local.port = String(upstream.port);
      return fetch(local, init);
    },
  });
  cleanups.push(() => { approver.stop(); telegram.stop(); upstream.stop(true); db.close(); });
  return { broker, grants, vault, telegram, db, outgoing, requests, advance: (ms: number) => { clock += ms; } };
}

function httpInput(overrides: Partial<SecretHttpInput> = {}): SecretHttpInput {
  return { item: "Example API", method: "POST", url: "https://api.example.test/v1/check?private=not-for-card",
    headers: { authorization: "Bearer {{password}}", "content-type": "application/json" },
    query: { token: "{{password}}" }, body: '{"password":"{{password}}"}', reason: "test", ...overrides };
}

function leaseInput(overrides: Partial<SecretProxyLeaseInput> = {}): SecretProxyLeaseInput {
  return { item: "Example API", fields: ["username", "password"], target_base_url: "https://api.example.test/v1",
    reason: "test", ttl_s: 60, ...overrides };
}

function ready(result: SecretProxyLeaseResult) {
  expect(result.status).toBe("ready");
  if (result.status !== "ready") throw new Error("lease not ready");
  return result;
}

async function approvedLease(s: Awaited<ReturnType<typeof stack>>, input = leaseInput()) {
  const count = s.telegram.sentMessages.length;
  const promise = s.broker.createLease(input, CLIENT);
  await until(() => s.telegram.sentMessages.length > count);
  decision(s.telegram, count, ":approve_8h");
  return ready(await promise);
}

async function proxy(s: Awaited<ReturnType<typeof stack>>, id: string, suffix: string, init: RequestInit = {}) {
  const url = new URL(`https://broker.example.test${PROXY_PATH_PREFIX}${id}${suffix}`);
  return s.broker.handleProxyRequest(id, new Request(url, init), url);
}

describe("scrubSecrets", () => {
  test("redacts raw, URL and base64 forms literally; ignores short values", () => {
    for (const secret of [PASSWORD, "a.*[b]+$", "four", "[REDACTED]"]) {
      const variants = [secret, encodeURIComponent(secret), Buffer.from(secret).toString("base64")];
      for (const variant of variants) expect(scrubSecrets(`before ${variant} after`, [secret])).toBe("before [REDACTED] after");
    }
    expect(scrubSecrets("abc ab YWJj abc%20", ["abc", "ab", ""])).toBe("abc ab YWJj abc%20");
    expect(scrubSecrets("abcd-efgh", ["abcd", "abcd-efgh"])).toBe("[REDACTED]");
    expect(scrubSecrets(PASSWORD, [PASSWORD, "REDA"])).toBe("[REDACTED]");
    let seed = 17;
    const alphabet = "aZ09 ./+[]()$^*?\\\\%";
    for (let sample = 0; sample < 100; sample++) {
      let secret = "";
      for (let index = 0; index < 4 + sample % 15; index++) {
        seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
        secret += alphabet[seed % alphabet.length];
      }
      for (const value of [secret, encodeURIComponent(secret), Buffer.from(secret).toString("base64")]) {
        expect(scrubSecrets(value, [secret])).toBe("[REDACTED]");
      }
    }
  });
});

describe("secret_http", () => {
  test("real approval, substitution, scrubbing, host-bound reuse and manual redirects", async () => {
    const s = await stack();
    const first = s.broker.executeHttp(httpInput(), CLIENT);
    await until(() => s.telegram.sentMessages.length === 1);
    const card = s.telegram.sentMessages[0].text;
    expect(card).toContain("mcp-http:mcp@api.example.test");
    expect(card).toContain("mcp:secret_http POST https://api.example.test/v1/check");
    expect(card).not.toContain("not-for-card");
    expect(card).not.toContain(PASSWORD);
    expect(s.requests).toHaveLength(0);
    decision(s.telegram, 0, ":approve_8h");
    const result = await first;
    expect(result.status).toBe("ok");
    if (result.status !== "ok") throw new Error("HTTP execution failed");
    expect(result.http_status).toBe(200);
    expect(result.truncated).toBe(false);
    for (const secret of [PASSWORD, encodeURIComponent(PASSWORD), Buffer.from(PASSWORD).toString("base64")]) {
      expect(JSON.stringify(result)).not.toContain(secret);
    }
    expect(result.body).toContain("[REDACTED]");
    expect(result.headers["x-echo-secret"]).toBe("[REDACTED]");
    expect(s.requests[0].headers.authorization).toBe(`Bearer ${PASSWORD}`);
    expect(s.requests[0].query.token).toBe(PASSWORD);
    expect(JSON.parse(s.requests[0].body).password).toBe(PASSWORD);
    expect(s.outgoing[0].redirect).toBe("manual");
    expect(s.outgoing[0].signal).toBeInstanceOf(AbortSignal);

    s.vault.values.set("password", "rotated-secret-value");
    expect((await s.broker.executeHttp(httpInput(), CLIENT)).status).toBe("ok");
    expect(s.telegram.sentMessages).toHaveLength(1);
    expect(s.requests[1].headers.authorization).toBe("Bearer rotated-secret-value");
    expect(s.vault.reads).toBe(2);
    const redirect = await s.broker.executeHttp(httpInput({ url: "https://api.example.test/redirect" }), CLIENT);
    expect(redirect.status).toBe("ok");
    if (redirect.status === "ok") expect(redirect.http_status).toBe(302);
    expect(s.requests).toHaveLength(3);
    expect(s.outgoing.every((entry) => entry.redirect === "manual")).toBe(true);
    await until(() => s.telegram.sentMessages.length === 2);
    expect(s.telegram.sentMessages[1].disable_notification).toBe(true);

    const differentHost = s.broker.executeHttp(httpInput({ url: "https://evil.example.test/check" }), CLIENT);
    await until(() => s.telegram.sentMessages.length === 3);
    expect(s.telegram.sentMessages[2].text).toContain("mcp-http:mcp@evil.example.test");
    expect(s.requests).toHaveLength(3);
    decision(s.telegram, 2, ":deny");
    expect((await differentHost).status).toBe("denied");
    expect(s.requests).toHaveLength(3);
    const port = s.broker.executeHttp(httpInput({ url: "https://api.example.test:8443/check" }), CLIENT);
    await until(() => s.telegram.sentMessages.length === 4);
    decision(s.telegram, 3, ":deny");
    expect((await port).status).toBe("denied");
  });

  test("bounded wait parks only approval; owner tap mints a reusable grant", async () => {
    const s = await stack();
    const result = await s.broker.executeHttp(httpInput({ wait_ms: 10 }), CLIENT);
    expect(result.status).toBe("pending");
    expect("request_id" in result && result.request_id).toMatch(/^[0-9a-f-]{36}$/);
    expect(s.vault.reads).toBe(0);
    expect(s.requests).toHaveLength(0);
    await until(() => s.telegram.sentMessages.length === 1);
    decision(s.telegram, 0, ":approve_8h");
    await until(() => s.grants.listAliveGrants().length === 1);
    expect(s.requests).toHaveLength(0);
    expect((await s.broker.executeHttp(httpInput(), CLIENT)).status).toBe("ok");
    expect(s.telegram.sentMessages).toHaveLength(1);
    expect(s.requests).toHaveLength(1);
  });

  test("caps bytes and scrubs credentials cut by the response boundary", async () => {
    const s = await stack();
    const initial = s.broker.executeHttp(httpInput(), CLIENT);
    await until(() => s.telegram.sentMessages.length === 1);
    decision(s.telegram, 0, ":approve_8h");
    await initial;
    for (const path of ["large", "edge"]) {
      const result = await s.broker.executeHttp(httpInput({ url: `https://api.example.test/${path}` }), CLIENT);
      expect(result.status).toBe("ok");
      if (result.status !== "ok") throw new Error("expected HTTP response");
      expect(result.truncated).toBe(true);
      expect(Buffer.byteLength(result.body)).toBeLessThanOrEqual(256 * 1024);
      expect(result.body).not.toContain("throw");
    }
  });

  test("invalid inputs fail before approval; pending revocation cannot recreate grants", async () => {
    const s = await stack();
    const invalid: Partial<SecretHttpInput>[] = [
      { method: "CONNECT" }, { url: "file:///secret" }, { url: "https://user:pass@api.example.test" },
      { headers: {}, query: {}, body: "no fields" }, { body: "{{how_to_get}}" }, { body: "{{=bad}}" },
      { reason: "abc" }, { reason: "x".repeat(2001) }, { timeout_s: 0 }, { timeout_s: 121 }, { wait_ms: -1 },
    ];
    for (const input of invalid) await expect(s.broker.executeHttp(httpInput(input), CLIENT)).rejects.toBeInstanceOf(SecretProxyError);
    expect(s.telegram.sentMessages).toHaveLength(0);
    const pending = s.broker.executeHttp(httpInput(), CLIENT);
    const settled = pending.then((value) => ({ value, error: undefined }), (error: unknown) => ({ value: undefined, error }));
    await until(() => s.telegram.sentMessages.length === 1);
    s.grants.revokeForItem(ITEM_ID, "password");
    decision(s.telegram, 0, ":approve_8h");
    expect((await settled).error).toMatchObject({ status: 409 });
    expect(s.grants.listAliveGrants()).toHaveLength(0);
    expect(s.requests).toHaveLength(0);
  });

  test("approval timeout fails closed", async () => {
    const s = await stack(30);
    expect((await s.broker.executeHttp(httpInput(), CLIENT)).status).toBe("timeout");
    expect(s.vault.reads).toBe(0);
    expect(s.requests).toHaveLength(0);
  });
});

describe("secret_proxy_lease", () => {
  test("issues zero-plaintext placeholders; proxies headers, Basic auth, query and JSON", async () => {
    const s = await stack();
    const lease = await approvedLease(s);
    expect(lease.lease_id).toMatch(/^ls_[0-9a-f]{24}$/);
    expect(lease.proxy_path).toBe(`/p/${lease.lease_id}`);
    expect(lease.proxy_base_url).toBe(`https://broker.example.test/p/${lease.lease_id}`);
    expect(lease.target_base_url).toBe("https://api.example.test/v1");
    expect(lease.placeholders.password).toMatch(/^sec_ph_[0-9a-f]{24}$/);
    expect(lease.placeholders.username).not.toBe(lease.placeholders.password);
    expect(JSON.stringify(lease)).not.toContain(PASSWORD);
    expect(JSON.stringify(lease)).not.toContain(USERNAME);
    expect(s.vault.reads).toBe(0);
    const headers = { authorization: `Basic ${Buffer.from(`${lease.placeholders.username}:${lease.placeholders.password}`).toString("base64")}`,
      "x-token": lease.placeholders.password, "content-type": "application/json",
      connection: "x-hop", "x-hop": "do-not-forward", "proxy-connection": "close" };
    const response = await proxy(s, lease.lease_id, `/check?token=${lease.placeholders.password}`, {
      method: "POST", headers, body: JSON.stringify({ password: lease.placeholders.password, twice: lease.placeholders.password }),
    });
    expect(response.status).toBe(200);
    const text = await response.text();
    for (const secret of [PASSWORD, USERNAME, encodeURIComponent(PASSWORD), Buffer.from(PASSWORD).toString("base64"),
      Buffer.from(`${USERNAME}:${PASSWORD}`).toString("base64")]) expect(text).not.toContain(secret);
    expect(text).toContain("[REDACTED]");
    expect(response.headers.get("x-echo-secret")).toBe("[REDACTED]");
    expect(response.headers.get("x-encoded")).toBe("[REDACTED]");
    expect(response.headers.get("x-base64")).toBe("[REDACTED]");
    expect(s.requests[0].path).toBe("/v1/check");
    expect(s.requests[0].query.token).toBe(PASSWORD);
    expect(s.requests[0].headers["x-token"]).toBe(PASSWORD);
    expect(Buffer.from(s.requests[0].headers.authorization.slice(6), "base64").toString()).toBe(`${USERNAME}:${PASSWORD}`);
    expect(s.requests[0].headers["x-hop"]).toBeUndefined();
    expect(s.requests[0].headers["proxy-connection"]).toBeUndefined();
    expect(JSON.parse(s.requests[0].body)).toEqual({ password: PASSWORD, twice: PASSWORD });
    expect(s.outgoing[0].url).toStartWith("https://api.example.test/v1/check?");
    expect(s.outgoing[0].redirect).toBe("manual");

    s.vault.values.set("password", "new-proxy-password");
    const basicOnly = await proxy(s, lease.lease_id, "/check", { headers: { authorization: headers.authorization } });
    expect(basicOnly.status).toBe(200);
    expect(Buffer.from(s.requests[1].headers.authorization.slice(6), "base64").toString()).toBe(`${USERNAME}:new-proxy-password`);
    const textOnly = await proxy(s, lease.lease_id, "/check", { method: "POST", headers: { "content-type": "text/plain" }, body: lease.placeholders.password });
    expect(textOnly.status).toBe(200);
    expect(s.requests[2].body).toBe("new-proxy-password");
    const formOnly = await proxy(s, lease.lease_id, "/check", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
      body: `token=${lease.placeholders.password}` });
    expect(formOnly.status).toBe(200);
    expect(s.requests[3].body).toBe("token=new-proxy-password");
    expect(s.vault.reads).toBe(4);
    expect(s.broker.listLeases(CLIENT)).toHaveLength(1);
    expect(s.broker.listLeases(OTHER)).toHaveLength(0);
    expect(JSON.stringify(s.db.query("SELECT * FROM secret_grants").all())).not.toContain("sec_ph_");
    expect(JSON.stringify(s.db.query("SELECT * FROM secret_grants").all())).not.toContain(lease.lease_id);
  });

  test("requires lease placeholders, locks origin, rejects traversal and oversized/binary bodies", async () => {
    const s = await stack();
    const lease = await approvedLease(s);
    for (const suffix of ["/check", "/check?token=sec_ph_wrong"]) {
      const response = await proxy(s, lease.lease_id, suffix);
      expect(response.status).toBe(401);
      expect(await response.json()).toEqual({ error: "missing lease placeholder" });
    }
    expect(s.vault.reads).toBe(0);
    expect(s.requests).toHaveLength(0);
    const path = await proxy(s, lease.lease_id, "/%2e%2e%2fsteal", { headers: { "x-token": lease.placeholders.password } });
    expect(path.status).toBe(400);
    const tooLarge = await proxy(s, lease.lease_id, "/check", { method: "POST", headers: { "content-type": "text/plain" }, body: "x".repeat(2 * 1024 * 1024 + 1) });
    expect(tooLarge.status).toBe(413);
    const binary = await proxy(s, lease.lease_id, "/check", { method: "POST", headers: { "content-type": "application/octet-stream" }, body: lease.placeholders.password });
    expect(binary.status).toBe(415);
    const redirect = await proxy(s, lease.lease_id, `/redirect?token=${lease.placeholders.password}`);
    expect(redirect.status).toBe(302);
    expect(redirect.headers.get("location")).not.toContain(encodeURIComponent(PASSWORD));
    expect(s.requests).toHaveLength(1);
    const absolute = await proxy(s, lease.lease_id, `//evil.example.test/check?token=${lease.placeholders.password}`);
    expect(absolute.status).toBe(200);
    expect(s.outgoing[1].url).toStartWith("https://api.example.test/v1//evil.example.test/check?");
    const empty = await proxy(s, lease.lease_id, `/empty?token=${lease.placeholders.password}`);
    expect(empty.status).toBe(204);
    expect(await empty.text()).toBe("");
  });

  test("ownership, revoke, sweep and durable vault watermark invalidate leases", async () => {
    const s = await stack();
    const lease = await approvedLease(s);
    expect(s.broker.revokeLease(lease.lease_id, OTHER)).toBe(false);
    expect(s.broker.revokeLease(lease.lease_id, CLIENT)).toBe(true);
    expect((await proxy(s, lease.lease_id, `/check?token=${lease.placeholders.password}`)).status).toBe(404);
    const expired = ready(await s.broker.createLease(leaseInput(), CLIENT));
    s.advance(60_000);
    expect(s.broker.sweep()).toBe(1);
    expect(s.broker.sweep()).toBe(0);
    expect((await proxy(s, expired.lease_id, `/check?token=${expired.placeholders.password}`)).status).toBe(404);
    const live = ready(await s.broker.createLease(leaseInput(), CLIENT));
    s.grants.revokeForItem(ITEM_ID, "password");
    const response = await proxy(s, live.lease_id, `/check?token=${live.placeholders.password}`);
    expect(response.status).toBe(404);
    expect(await response.json()).toEqual({ error: "lease not found or expired" });
    expect(s.broker.listLeases(CLIENT)).toHaveLength(0);
    expect(s.vault.reads).toBe(0);
    expect(s.requests).toHaveLength(0);
  });

  test("pending lease approvals mint grants without orphan leases; client and host scopes remain separate", async () => {
    const s = await stack();
    expect((await s.broker.createLease(leaseInput({ wait_ms: 10 }), CLIENT)).status).toBe("pending");
    await until(() => s.telegram.sentMessages.length === 1);
    decision(s.telegram, 0, ":approve_8h");
    await until(() => s.grants.listAliveGrants().length === 2);
    expect(s.broker.listLeases(CLIENT)).toHaveLength(0);
    const lease = ready(await s.broker.createLease(leaseInput(), CLIENT));
    expect(s.telegram.sentMessages).toHaveLength(1);
    const other = s.broker.createLease(leaseInput(), OTHER);
    await until(() => s.telegram.sentMessages.length === 2);
    decision(s.telegram, 1, ":deny");
    expect((await other).status).toBe("denied");
    const evil = s.broker.createLease(leaseInput({ target_base_url: "https://evil.example.test" }), CLIENT);
    await until(() => s.telegram.sentMessages.length === 3);
    decision(s.telegram, 2, ":deny");
    expect((await evil).status).toBe("denied");
    expect(s.broker.listLeases(CLIENT)[0].lease_id).toBe(lease.lease_id);
    expect(s.grants.findActive([secretGrantKey({ caller_id: CLIENT.name, client_id: CLIENT.client_id, repo: "mcp-http:mcp@api.example.test" },
      { item_id: ITEM_ID, field: "password" })]).size).toBe(0);
  });

  test("validates lease inputs before approval and rejects revocation during fresh reads", async () => {
    const s = await stack();
    for (const input of [{ fields: [] }, { fields: ["how_to_get"] }, { fields: ["bad=field"] }, { ttl_s: 59 }, { ttl_s: 3601 },
      { target_base_url: "ftp://api.example.test" }, { target_base_url: "https://user:pass@api.example.test" }]) {
      await expect(s.broker.createLease(leaseInput(input), CLIENT)).rejects.toBeInstanceOf(SecretProxyError);
    }
    expect(s.telegram.sentMessages).toHaveLength(0);
    const lease = await approvedLease(s);
    s.vault.onRead = () => s.grants.revokeForItem(ITEM_ID);
    expect((await proxy(s, lease.lease_id, `/check?token=${lease.placeholders.password}`)).status).toBe(404);
    expect(s.requests).toHaveLength(0);
  });
});
