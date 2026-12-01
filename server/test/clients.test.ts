import { describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { ClientRegistry, hashToken } from "../src/clients.ts";
import { GrantStore } from "../src/grants.ts";
import { runAdmin } from "../src/cli_admin.ts";

describe("client registry", () => {
  test("add issues a token whose hash (not value) is stored", () => {
    const db = new Database(":memory:");
    const registry = new ClientRegistry(db);
    const created = registry.add("laptop");
    expect(created.token.length).toBeGreaterThanOrEqual(43);
    const stored = db.query<{ token_hash: string }, []>("SELECT token_hash FROM clients").get()!;
    expect(stored.token_hash).toBe(hashToken(created.token));
    expect(stored.token_hash).not.toBe(created.token);
  });

  test("authenticate maps bearer token to client identity", () => {
    const db = new Database(":memory:");
    const registry = new ClientRegistry(db);
    const created = registry.add("laptop");
    expect(registry.authenticate(created.token)).toEqual({ client_id: created.client_id, name: "laptop" });
    expect(registry.authenticate("wrong-token-wrong-token")).toBeNull();
    expect(registry.authenticate("")).toBeNull();
  });

  test("revoked clients stop authenticating; names are unique while active", () => {
    const db = new Database(":memory:");
    const registry = new ClientRegistry(db);
    const created = registry.add("laptop");
    expect(() => registry.add("laptop")).toThrow("already exists");
    expect(registry.revoke("laptop")).toBe(true);
    expect(registry.authenticate(created.token)).toBeNull();
    expect(registry.revoke("laptop")).toBe(false);
  });

  test("a revoked name can be re-issued as a fresh client (P2-6)", () => {
    const db = new Database(":memory:");
    const registry = new ClientRegistry(db);
    const first = registry.add("laptop");
    registry.revoke("laptop");
    const second = registry.add("laptop");
    expect(second.client_id).not.toBe(first.client_id);
    expect(registry.authenticate(second.token)).toEqual({ client_id: second.client_id, name: "laptop" });
    expect(registry.authenticate(first.token)).toBeNull();
    // Both rows remain for the audit trail.
    expect(registry.list().filter((row) => row.name === "laptop")).toHaveLength(2);
  });

  test("rejects invalid names", () => {
    const registry = new ClientRegistry(new Database(":memory:"));
    expect(() => registry.add("bad name!")).toThrow("invalid");
    expect(() => registry.add("")).toThrow("invalid");
  });
});

describe("admin cli", () => {
  test("add / list / revoke round trip", async () => {
    const db = new Database(":memory:");
    const out: string[] = [];
    const err: string[] = [];
    expect(await runAdmin(["client", "add", "ci-box"], db, (m) => out.push(m), (m) => err.push(m))).toBe(0);
    expect(out.join("\n")).toContain("token:");
    expect(await runAdmin(["client", "list"], db, (m) => out.push(m), (m) => err.push(m))).toBe(0);
    expect(out.join("\n")).toContain("ci-box");
    expect(await runAdmin(["client", "revoke", "ci-box"], db, (m) => out.push(m), (m) => err.push(m))).toBe(0);
    expect(await runAdmin(["client", "revoke", "ci-box"], db, (m) => out.push(m), (m) => err.push(m))).toBe(1);
    expect(await runAdmin(["bogus"], db, (m) => out.push(m), (m) => err.push(m))).toBe(2);
  });

  test("grant add / list / remove creates and deletes an all-clients long-term row", async () => {
    const db = new Database(":memory:");
    const out: string[] = [];
    const err: string[] = [];
    const args = [
      "grant", "add", "--repo", "github.com/acme/repo", "--item-id", "item-aaaa-0001",
      "--field", "password", "--ttl", "permanent", "--all-clients",
    ];
    expect(await runAdmin(args, db, (m) => out.push(m), (m) => err.push(m))).toBe(0);
    expect(out.join("\n")).toContain("ttl:        permanent");
    expect(out.join("\n")).toContain("expires_at: permanent");
    expect(out.join("\n")).toContain("client:     *");
    let rows = new GrantStore(db).listLongTermGrants();
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      repo: "github.com/acme/repo", item_id: "item-aaaa-0001", field: "password", client_id: "*", permanent: true,
    });

    out.length = 0;
    expect(await runAdmin(["grant", "list", "--long-term"], db, (m) => out.push(m), (m) => err.push(m))).toBe(0);
    expect(out.join("\n")).toContain("item-aaaa-0001");

    out.length = 0;
    const remove = [
      "grant", "remove", "--repo", "github.com/acme/repo", "--item-id", "item-aaaa-0001",
      "--field", "password", "--all-clients",
    ];
    expect(await runAdmin(remove, db, (m) => out.push(m), (m) => err.push(m))).toBe(0);
    expect(out.join("\n")).toContain("removed: 1");
    rows = new GrantStore(db).listLongTermGrants();
    expect(rows).toHaveLength(0);
  });

  test("grant remove --key works without --all-clients (escape hatch)", async () => {
    const db = new Database(":memory:");
    const out: string[] = [];
    const err: string[] = [];
    expect(await runAdmin([
      "grant", "add", "--repo", "github.com/acme/repo", "--item-id", "item-aaaa-0001",
      "--field", "password", "--ttl", "8h", "--all-clients",
    ], db, (m) => out.push(m), (m) => err.push(m))).toBe(0);
    const key = out.join("\n").match(/grant_key:\s+([a-f0-9]{64})/)?.[1];
    if (!key) throw new Error("grant add did not print a grant_key");

    out.length = 0;
    expect(await runAdmin(["grant", "remove", "--key", key], db, (m) => out.push(m), (m) => err.push(m))).toBe(0);
    expect(out.join("\n")).toContain("removed: 1");
    expect(new GrantStore(db).listLongTermGrants()).toHaveLength(0);
    expect(err).toHaveLength(0);
  });

  test("grant add can resolve --item through the injected resolver", async () => {
    const db = new Database(":memory:");
    const out: string[] = [];
    const err: string[] = [];
    const resolved: string[] = [];
    const code = await runAdmin([
      "grant", "add", "--repo", "github.com/acme/repo", "--item", "Example API",
      "--field", "username", "--ttl", "7d", "--all-clients",
    ], db, (m) => out.push(m), (m) => err.push(m), {
      resolveItemId: async (name) => {
        resolved.push(name);
        return "item-bbbb-0002";
      },
    });
    expect(code).toBe(0);
    expect(resolved).toEqual(["Example API"]);
    expect(new GrantStore(db).listLongTermGrants()[0]).toMatchObject({ item_id: "item-bbbb-0002", ttl: "7d" });
  });

  test("grant add refuses a non-all-clients scope and an unknown ttl", async () => {
    const db = new Database(":memory:");
    const err: string[] = [];
    expect(await runAdmin([
      "grant", "add", "--repo", "github.com/acme/repo", "--item-id", "item-aaaa-0001",
      "--field", "password", "--ttl", "permanent",
    ], db, () => {}, (m) => err.push(m))).toBe(2);
    expect(err.join("\n")).toContain("--all-clients");
    err.length = 0;
    expect(await runAdmin([
      "grant", "add", "--repo", "github.com/acme/repo", "--item-id", "item-aaaa-0001",
      "--field", "password", "--ttl", "forever", "--all-clients",
    ], db, () => {}, (m) => err.push(m))).toBe(2);
    expect(err.join("\n")).toContain("--ttl");
  });
});
