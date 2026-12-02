import { beforeEach, describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  ALL_CLIENTS,
  assertSecretGrantKey,
  commandFingerprint,
  commandSightingKey,
  grantCoverageExpiry,
  GrantRevokedDuringApprovalError,
  GrantStore,
  listGrantEntries,
  PERMANENT_COVERAGE_MS,
  type SecretGrantIdentity,
  secretGrantKey,
} from "../src/grants.ts";
import { RequestBroker } from "../src/requests.ts";
import type {
  ApprovalCard,
  ApprovalDecision,
  Approver,
  SightingCard,
  SpecApprovalCard,
  SpecApprovalDecision,
  WriteCard,
  WriteDecision,
  WriteNote,
} from "../src/approver.ts";
import type { SecretField, Vault } from "../src/vault.ts";

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;

const identity: SecretGrantIdentity = {
  caller_id: "caller-alpha",
  client_id: "cli",
  repo: "github.com/acme/widgets",
};

const unitA = { item_id: "item-aaaa-0001", field: "password" as const };
const unitB = { item_id: "item-bbbb-0002", field: "username" as const };
const unitC = { item_id: "item-cccc-0003", field: "password" as const };
const unitAUsername = { item_id: unitA.item_id, field: "username" as const };

const APPROVAL_ID = "approval_12345678";

function makeStore(startMs = 1_700_000_000_000) {
  let currentMs = startMs;
  const clock = {
    now: () => currentMs,
    advance: (ms: number) => {
      currentMs += ms;
    },
  };
  const db = new Database(":memory:");
  const store = new GrantStore(db, clock.now);
  return { db, store, clock };
}

describe("GrantStore", () => {
  let db: Database;
  let store: GrantStore;
  let clock: { now: () => number; advance: (ms: number) => void };

  beforeEach(() => {
    ({ db, store, clock } = makeStore());
  });

  describe("containment matching", () => {
    test("approving {A,B} lets a later lookup for just {A} hit", () => {
      store.save(identity, [unitA, unitB], "8h", APPROVAL_ID);
      const keyA = secretGrantKey(identity, unitA);
      const found = store.findActive([keyA]);
      expect(found.size).toBe(1);
      expect(found.get(keyA)?.item_id).toBe(unitA.item_id);
      expect(found.get(keyA)?.field).toBe(unitA.field);
    });

    test("a lookup including an ungranted key misses that key only", () => {
      store.save(identity, [unitA, unitB], "8h", APPROVAL_ID);
      const keyA = secretGrantKey(identity, unitA);
      const keyC = secretGrantKey(identity, unitC);
      const found = store.findActive([keyA, keyC]);
      expect(found.has(keyA)).toBe(true);
      expect(found.has(keyC)).toBe(false);
    });

    test("findActive validates key count and shape", () => {
      expect(() => store.findActive([])).toThrow();
      expect(() => store.findActive(["not-a-key"])).toThrow();
      const keys = Array.from({ length: 21 }, (_, i) =>
        secretGrantKey(identity, { item_id: `item-count-${String(i).padStart(4, "0")}`, field: "password" }));
      expect(() => store.findActive(keys)).toThrow();
    });
  });

  describe("TTL", () => {
    const cases: Array<["1h" | "8h" | "7d" | "30d", number]> = [
      ["1h", 1],
      ["8h", 8],
      ["7d", 168],
      ["30d", 720],
    ];
    for (const [ttl, hours] of cases) {
      test(`${ttl} expires at now + ${hours}h`, () => {
        const [grant] = store.save(identity, [unitA], ttl, APPROVAL_ID);
        expect(Date.parse(grant.expires_at)).toBe(clock.now() + hours * HOUR_MS);
      });
    }
  });

  describe("GREATEST renewal semantics", () => {
    test("re-saving 7d grant with 1h does not shrink expiry", () => {
      const [long] = store.save(identity, [unitA], "7d", APPROVAL_ID);
      const [after] = store.save(identity, [unitA], "1h", "approval_87654321");
      expect(Date.parse(after.expires_at)).toBe(Date.parse(long.expires_at));
      // Other columns still take the latest approval's values.
      expect(after.ttl).toBe("1h");
      expect(after.approval_id).toBe("approval_87654321");
    });

    test("re-saving 7d grant with 30d extends expiry", () => {
      store.save(identity, [unitA], "7d", APPROVAL_ID);
      clock.advance(10 * 60 * 1000);
      const [after] = store.save(identity, [unitA], "30d", "approval_30days");
      expect(Date.parse(after.expires_at)).toBe(clock.now() + 720 * HOUR_MS);
    });

    test("re-saving 1h grant with 8h extends expiry", () => {
      store.save(identity, [unitA], "1h", APPROVAL_ID);
      clock.advance(10 * 60 * 1000);
      const [after] = store.save(identity, [unitA], "8h", APPROVAL_ID);
      expect(Date.parse(after.expires_at)).toBe(clock.now() + 8 * HOUR_MS);
    });
  });

  describe("expiry", () => {
    test("findActive misses once the grant is expired", () => {
      store.save(identity, [unitA], "1h", APPROVAL_ID);
      const keyA = secretGrantKey(identity, unitA);
      clock.advance(HOUR_MS + 1);
      expect(store.findActive([keyA]).size).toBe(0);
    });

    test("sweep deletes expired rows", () => {
      store.save(identity, [unitA], "1h", APPROVAL_ID);
      clock.advance(HOUR_MS + 1);
      store.sweep();
      const count = db.query<{ n: number }, []>("SELECT COUNT(*) AS n FROM secret_grants").get();
      expect(count?.n).toBe(0);
    });
  });

  describe("revoke", () => {
    test("deletes only the given keys", () => {
      store.save(identity, [unitA, unitB], "8h", APPROVAL_ID);
      const keyA = secretGrantKey(identity, unitA);
      const keyB = secretGrantKey(identity, unitB);
      expect(store.revoke([keyA])).toBe(1);
      expect(store.findActive([keyA]).has(keyA)).toBe(false);
      expect(store.findActive([keyB]).has(keyB)).toBe(true);
    });

    test("revoking a missing key returns 0", () => {
      expect(store.revoke([secretGrantKey(identity, unitC)])).toBe(0);
    });

    test("an item revocation rejects every grant issuance that captured the older watermark", () => {
      const snapshot = store.snapshotRevocations([unitA, unitAUsername]);

      store.revokeForItem(unitA.item_id);

      expect(() => store.save(
        identity,
        [unitA, unitAUsername],
        "8h",
        APPROVAL_ID,
        undefined,
        undefined,
        snapshot,
      )).toThrow(GrantRevokedDuringApprovalError);
      expect(store.activeForItem(unitA.item_id)).toHaveLength(0);
    });

    test("a field revocation is durable, atomic across a multi-unit save, and permits a fresh approval", () => {
      const snapshot = store.snapshotRevocations([unitA, unitAUsername]);
      store.revokeForItem(unitA.item_id, unitA.field);

      // A restarted broker sees the same watermark. If one unit is stale, the
      // approval must not partially grant the unaffected unit.
      const restarted = new GrantStore(db, clock.now);
      expect(() => restarted.save(
        identity,
        [unitAUsername, unitA],
        "8h",
        APPROVAL_ID,
        undefined,
        undefined,
        snapshot,
      )).toThrow(GrantRevokedDuringApprovalError);
      expect(restarted.activeForItem(unitA.item_id)).toHaveLength(0);

      // A request begun after the removal (including after field recreation)
      // captures the new generation and can be approved normally.
      const fresh = restarted.snapshotRevocations([unitA]);
      restarted.save(
        identity,
        [unitA],
        "8h",
        "approval_87654321",
        undefined,
        undefined,
        fresh,
      );
      expect(restarted.activeForItem(unitA.item_id, unitA.field)).toHaveLength(1);
    });
  });

  describe("sightings", () => {
    const argv = ["curl", "-H", "Authorization: Bearer $TOKEN", "https://example.com"];
    const hash = commandFingerprint(argv);

    test("first record is seen_before=false, second is true", () => {
      const first = store.recordSighting(identity, hash, [unitA.item_id]);
      expect(first.seen_before).toBe(false);
      const second = store.recordSighting(identity, hash, [unitA.item_id]);
      expect(second.seen_before).toBe(true);
      expect(second.key).toBe(first.key);
    });

    test("same command with a different item set is a new sighting", () => {
      store.recordSighting(identity, hash, [unitA.item_id]);
      const other = store.recordSighting(identity, hash, [unitA.item_id, unitB.item_id]);
      expect(other.seen_before).toBe(false);
    });

    test("retention sweep removes sightings older than 90 days", () => {
      store.recordSighting(identity, hash, [unitA.item_id]);
      clock.advance(91 * DAY_MS);
      store.sweep();
      const again = store.recordSighting(identity, hash, [unitA.item_id]);
      expect(again.seen_before).toBe(false);
    });

    test("a recent sighting survives the sweep", () => {
      store.recordSighting(identity, hash, [unitA.item_id]);
      clock.advance(89 * DAY_MS);
      store.sweep();
      expect(store.recordSighting(identity, hash, [unitA.item_id]).seen_before).toBe(true);
    });
  });

  describe("constructor sweep", () => {
    test("a new store over an existing db removes expired rows", () => {
      store.save(identity, [unitA], "1h", APPROVAL_ID);
      new GrantStore(db, () => clock.now() + 2 * HOUR_MS);
      const count = db.query<{ n: number }, []>("SELECT COUNT(*) AS n FROM secret_grants").get();
      expect(count?.n).toBe(0);
    });
  });
});

test("a read resolved between destructive revocations cannot save its approved grant", async () => {
  const db = new Database(":memory:");
  const grants = new GrantStore(db);
  let decide!: (decision: ApprovalDecision) => void;
  const parked = new Promise<ApprovalDecision>((resolve) => {
    decide = resolve;
  });
  let cardDelivered!: () => void;
  const delivered = new Promise<void>((resolve) => {
    cardDelivered = resolve;
  });
  const approver: Approver = {
    requestApproval(_card: ApprovalCard): Promise<ApprovalDecision> {
      cardDelivered();
      return parked;
    },
    async requestSpecApproval(_card: SpecApprovalCard): Promise<SpecApprovalDecision> {
      throw new Error("not used");
    },
    async notifySighting(_card: SightingCard): Promise<void> {},
    async requestWriteApproval(_card: WriteCard): Promise<WriteDecision> {
      throw new Error("not used");
    },
    async notifyWrite(_note: WriteNote): Promise<void> {},
    start() {},
    stop() {},
  };
  const vault: Vault = {
    async catalog() {
      return [];
    },
    async resolveByName() {
      return [{
        item_id: unitA.item_id,
        revision: "2030-01-01T00:00:00.000Z",
        created_at: "2030-01-01T00:00:00.000Z",
        name: "Example API",
        description: "test item",
        fields: [unitA.field],
        how_to_get: "",
      }];
    },
    async readValues(units: Array<{ item_id: string; field: SecretField }>) {
      return new Map(units.map((unit) => [`${unit.item_id}\0${unit.field}`, "secret"]));
    },
    async findItemsByName() {
      throw new Error("not used");
    },
    async createItem() {
      throw new Error("not used");
    },
    async replaceItem() {
      throw new Error("not used");
    },
    async trashItem() {
      throw new Error("not used");
    },
  };
  const broker = new RequestBroker({ vault, grants, approver, approvalTimeoutMs: 1_000, log: () => {} });
  const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const publicKey = await crypto.subtle.exportKey("jwk", pair.publicKey);
  // The destructive write revoked existing Grants, but its external vault
  // mutation has not completed yet, so this read can still resolve the Item.
  grants.revokeForItem(unitA.item_id);
  const pending = broker.handle({
    request_id: "11111111-2222-4333-8444-555555555555",
    reason: "exercise the pending approval revocation race",
    repo: identity.repo,
    host: "test-host",
    user: "test-user",
    command_argv: ["deploy-tool"],
    items: [{ name: "Example API", bindings: [{ field: unitA.field, env: "EXAMPLE_TOKEN" }] }],
    client_public_key_jwk: publicKey,
  }, { client_id: identity.client_id, name: identity.caller_id });

  await delivered;
  // The vault mutation completed. Its closing revocation must invalidate the
  // generation captured by the read while the Item was still visible.
  grants.revokeForItem(unitA.item_id);
  decide({ approved: true, ttl: "8h", decided_at: "2030-01-01T00:00:00.000Z" });

  await expect(pending).rejects.toThrow("审批期间");
  expect(grants.activeForItem(unitA.item_id)).toHaveLength(0);
});

describe("key functions", () => {
  test("secretGrantKey depends only on identity + item_id + field", () => {
    // No env alias or revision enters the hash: same inputs, same key.
    const a = secretGrantKey(identity, unitA);
    const b = secretGrantKey({ ...identity }, { ...unitA });
    expect(a).toBe(b);
    expect(a).toMatch(/^[a-f0-9]{64}$/);
    // Any component change changes the key.
    expect(secretGrantKey(identity, unitB)).not.toBe(a);
    expect(secretGrantKey({ ...identity, repo: "github.com/acme/other" }, unitA)).not.toBe(a);
    expect(secretGrantKey(identity, { ...unitA, field: "username" })).not.toBe(a);
  });

  test("short client ids are accepted (relaxed from the reference)", () => {
    expect(() => secretGrantKey({ ...identity, client_id: "a" }, unitA)).not.toThrow();
  });

  test("validation errors on bad inputs", () => {
    expect(() => secretGrantKey({ ...identity, caller_id: "bad id!" }, unitA)).toThrow("invalid client_id");
    expect(() => secretGrantKey({ ...identity, repo: "bad\nrepo" }, unitA)).toThrow("invalid repo");
    expect(() => secretGrantKey(identity, { item_id: "short", field: "password" })).toThrow(
      "invalid grant item_id",
    );
    // Custom field names are legal grant fields now; only names that would
    // break the binding syntax (or control chars) are rejected.
    expect(() => secretGrantKey(identity, { item_id: unitA.item_id, field: "totp" })).not.toThrow();
    expect(() => secretGrantKey(identity, { item_id: unitA.item_id, field: "a=b" })).toThrow(
      "invalid grant field",
    );
    expect(() => secretGrantKey(identity, { item_id: unitA.item_id, field: "a,b" })).toThrow(
      "invalid grant field",
    );
    // Different fields of the same item produce different grant keys.
    expect(secretGrantKey(identity, { item_id: unitA.item_id, field: "api_key" }))
      .not.toBe(secretGrantKey(identity, { item_id: unitA.item_id, field: "password" }));
  });

  test("assertSecretGrantKey accepts 64-hex and rejects the rest", () => {
    const key = secretGrantKey(identity, unitA);
    expect(assertSecretGrantKey(key)).toBe(key);
    expect(() => assertSecretGrantKey(key.slice(0, 63))).toThrow();
    expect(() => assertSecretGrantKey(key.toUpperCase())).toThrow();
  });

  test("commandFingerprint hashes argv and rejects empty argv", () => {
    expect(commandFingerprint(["ls"])).toMatch(/^[a-f0-9]{64}$/);
    expect(commandFingerprint(["ls"])).toBe(commandFingerprint(["ls"]));
    expect(commandFingerprint(["ls"])).not.toBe(commandFingerprint(["ls", "-la"]));
    expect(() => commandFingerprint([])).toThrow();
  });

  test("commandSightingKey sorts and dedupes unit keys, caps at 40", () => {
    const hash = commandFingerprint(["ls"]);
    const k1 = commandSightingKey(identity, hash, [unitB.item_id, unitA.item_id]);
    const k2 = commandSightingKey(identity, hash, [unitA.item_id, unitB.item_id, unitA.item_id]);
    expect(k1).toBe(k2);
    expect(() => commandSightingKey(identity, hash, [])).toThrow();
    const many = Array.from({ length: 41 }, (_, i) => `unit-many-${String(i).padStart(4, "0")}`);
    expect(() => commandSightingKey(identity, hash, many)).toThrow();
    expect(() => commandSightingKey(identity, "nothex", [unitA.item_id])).toThrow("invalid command_hash");
    // Grant keys (which encode item AND field) are the intended unit keys:
    // the same command with a different field of the same item is a NEW sighting.
    const passwordKey = secretGrantKey(identity, { item_id: unitA.item_id, field: "password" });
    const usernameKey = secretGrantKey(identity, { item_id: unitA.item_id, field: "username" });
    expect(commandSightingKey(identity, hash, [passwordKey]))
      .not.toBe(commandSightingKey(identity, hash, [usernameKey]));
  });
});

describe("save validation", () => {
  test("rejects bad approval ids, ttls, and unit counts", () => {
    const { store } = makeStore();
    expect(() => store.save(identity, [unitA], "1h", "short")).toThrow("invalid approval_id");
    expect(() => store.save(identity, [unitA], "2h" as never, APPROVAL_ID)).toThrow("invalid grant ttl");
    expect(() => store.save(identity, [], "1h", APPROVAL_ID)).toThrow("invalid grant unit count");
    const many = Array.from({ length: 21 }, (_, i) => ({
      item_id: `item-bulk-${String(i).padStart(4, "0")}`,
      field: "password" as const,
    }));
    expect(() => store.save(identity, many, "1h", APPROVAL_ID)).toThrow("invalid grant unit count");
  });

  test("persists decided_by and decided_at as given", () => {
    const { store } = makeStore();
    const [grant] = store.save(
      identity,
      [unitA],
      "1h",
      APPROVAL_ID,
      "randy",
      "2026-08-21T00:00:00.000Z",
    );
    expect(grant.decided_by).toBe("randy");
    expect(grant.decided_at).toBe("2026-08-21T00:00:00.000Z");
  });
});

describe("durable revoke handles (P1-c)", () => {
  test("a handle persisted in SQLite resolves and revokes across store instances", () => {
    const db = new Database(":memory:");
    let nowMs = Date.parse("2030-01-01T00:00:00.000Z");
    const store = new GrantStore(db, () => nowMs);
    const saved = store.save(identity, [unitA, unitB], "7d", APPROVAL_ID);
    const keys = saved.map((grant) => grant.grant_key);
    const handle = "11111111-2222-4333-8444-555555555555";
    store.saveRevokeHandle(handle, keys);

    // Simulate a broker restart: a brand-new GrantStore over the same db.
    const restarted = new GrantStore(db, () => nowMs);
    expect(restarted.revokeByHandle(handle)).toBe(2);
    expect(restarted.findActive(keys).size).toBe(0);
    // Pressing again is honest but harmless: known handle, zero rows left.
    expect(restarted.revokeByHandle(handle)).toBe(0);
  });

  test("unknown or invalid handles resolve to null, never a fake success", () => {
    const store = new GrantStore(new Database(":memory:"));
    expect(store.revokeByHandle("99999999-2222-4333-8444-555555555555")).toBeNull();
    expect(store.revokeByHandle("not a handle!")).toBeNull();
  });

  test("handles are swept after the retention window", () => {
    const db = new Database(":memory:");
    let nowMs = Date.parse("2030-01-01T00:00:00.000Z");
    const store = new GrantStore(db, () => nowMs);
    const saved = store.save(identity, [unitA], "1h", APPROVAL_ID);
    const handle = "11111111-2222-4333-8444-555555555555";
    store.saveRevokeHandle(handle, saved.map((grant) => grant.grant_key));
    nowMs += 91 * DAY_MS;
    store.sweep();
    expect(store.revokeByHandle(handle)).toBeNull();
  });

  test("handle validation", () => {
    const store = new GrantStore(new Database(":memory:"));
    const key = secretGrantKey(identity, unitA);
    expect(() => store.saveRevokeHandle("bad handle", [key])).toThrow("invalid revoke handle");
    expect(() => store.saveRevokeHandle("11111111-2222-4333-8444-555555555555", [])).toThrow();
    expect(() => store.saveRevokeHandle("11111111-2222-4333-8444-555555555555", ["nothex"])).toThrow();
  });
});

describe("inline permission (ADR-0009)", () => {
  const keyA = secretGrantKey(identity, unitA);
  const keyB = secretGrantKey(identity, unitB);

  /** Until when (unix ms) the stored row for `key` covers a Request of this kind, or null. */
  function covers(store: GrantStore, key: string, inline: boolean, nowMs: number): number | null {
    const grant = store.findActive([key]).get(key);
    return grant ? grantCoverageExpiry(grant, inline, nowMs) : null;
  }

  test("coverage matrix: inline needs inline permission; ordinary takes either", () => {
    const { store, clock } = makeStore();
    const t0 = clock.now();
    store.save(identity, [unitA], "8h", APPROVAL_ID);
    store.save(identity, [unitB], "1h", APPROVAL_ID, undefined, undefined, undefined, { inline: true });

    // Ordinary-only row: covers ordinary commands, never inline code.
    expect(covers(store, keyA, false, t0)).toBe(t0 + 8 * HOUR_MS);
    expect(covers(store, keyA, true, t0)).toBeNull();
    // Inline-only row: covers both, since inline ⊇ ordinary.
    expect(covers(store, keyB, true, t0)).toBe(t0 + HOUR_MS);
    expect(covers(store, keyB, false, t0)).toBe(t0 + HOUR_MS);
  });

  test("an ordinary approval extends only expires_at; an inline one only inline_expires_at", () => {
    const { store, clock } = makeStore();
    const t0 = clock.now();
    store.save(identity, [unitA], "7d", APPROVAL_ID, undefined, undefined, undefined, { inline: true });
    const [afterOrdinary] = store.save(identity, [unitA], "1h", "approval_ordinary1");
    // The shorter ordinary approval neither shortens nor touches the inline expiry.
    expect(Date.parse(afterOrdinary.inline_expires_at!)).toBe(t0 + 168 * HOUR_MS);
    expect(Date.parse(afterOrdinary.expires_at)).toBe(t0 + HOUR_MS);

    const [afterInline] = store.save(identity, [unitA], "8h", "approval_inline22", undefined, undefined, undefined, {
      inline: true,
    });
    // A shorter inline approval cannot shrink either expiry (MAX), and does
    // not stretch the ordinary one to its own length.
    expect(Date.parse(afterInline.inline_expires_at!)).toBe(t0 + 168 * HOUR_MS);
    expect(Date.parse(afterInline.expires_at)).toBe(t0 + HOUR_MS);

    store.save(identity, [unitA], "30d", "approval_inline33", undefined, undefined, undefined, { inline: true });
    expect(covers(store, keyA, true, t0)).toBe(t0 + 720 * HOUR_MS);
  });

  test("the two expiries run out independently", () => {
    const { store, clock, db } = makeStore();
    const t0 = clock.now();
    store.save(identity, [unitA], "8h", APPROVAL_ID, undefined, undefined, undefined, { inline: true });
    store.save(identity, [unitA], "30d", "approval_ordinary1");

    clock.advance(9 * HOUR_MS);
    store.sweep();
    // Inline ran out; the longer ordinary permission is still there.
    expect(covers(store, keyA, true, clock.now())).toBeNull();
    expect(covers(store, keyA, false, clock.now())).toBe(t0 + 720 * HOUR_MS);

    // And the reverse: an inline-only row outlives its (absent) ordinary expiry
    // through the sweep, then goes once inline runs out.
    store.save(identity, [unitB], "1h", "approval_inline44", undefined, undefined, undefined, { inline: true });
    clock.advance(30 * 60 * 1000);
    store.sweep();
    expect(covers(store, keyB, false, clock.now())).not.toBeNull();
    clock.advance(31 * 60 * 1000);
    store.sweep();
    const rows = db.query<{ n: number }, [string]>("SELECT COUNT(*) AS n FROM secret_grants WHERE grant_key = ?")
      .get(keyB);
    expect(rows?.n).toBe(0);
  });

  test("revoking inline keeps ordinary permission and drops rows left with nothing", () => {
    const { store, clock } = makeStore();
    store.save(identity, [unitA], "8h", APPROVAL_ID);
    store.save(identity, [unitA, unitB], "7d", "approval_inline55", undefined, undefined, undefined, { inline: true });

    expect(store.revokeInline([keyA, keyB])).toBe(2);
    expect(covers(store, keyA, true, clock.now())).toBeNull();
    expect(covers(store, keyA, false, clock.now())).toBe(clock.now() + 8 * HOUR_MS);
    // B only ever had inline permission: nothing left, nothing listed.
    expect(store.findActive([keyB]).size).toBe(0);
    expect(store.revokeInline([keyA])).toBe(0);
  });

  test("inline revoke handles resolve durably, like full ones", () => {
    const { store, clock } = makeStore();
    store.save(identity, [unitA], "8h", APPROVAL_ID, undefined, undefined, undefined, { inline: true });
    store.save(identity, [unitA], "1h", "approval_ordinary1");
    const handle = "11111111-2222-4333-8444-555555555555";
    store.saveRevokeHandle(handle, [keyA]);
    expect(store.revokeInlineByHandle(handle)).toBe(1);
    expect(covers(store, keyA, false, clock.now())).toBe(clock.now() + HOUR_MS);
    expect(store.revokeInlineByHandle("99999999-2222-4333-8444-555555555555")).toBeNull();
  });

  test("a database from before inline grants gains the column and keeps its rows", () => {
    const db = new Database(":memory:");
    const nowMs = 1_700_000_000_000;
    // The v0.4 schema, verbatim, with one live grant in it.
    db.run(`CREATE TABLE secret_grants (
      grant_key TEXT PRIMARY KEY, caller_id TEXT NOT NULL, client_id TEXT NOT NULL,
      repo TEXT NOT NULL, item_id TEXT NOT NULL, field TEXT NOT NULL, ttl TEXT NOT NULL,
      approval_id TEXT NOT NULL, decided_by TEXT, decided_at TEXT,
      expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`);
    db.run(
      `INSERT INTO secret_grants VALUES (?, ?, ?, ?, ?, ?, '8h', ?, NULL, NULL, ?, ?, ?)`,
      [keyA, identity.caller_id, identity.client_id, identity.repo, unitA.item_id, unitA.field, APPROVAL_ID,
        nowMs + HOUR_MS, nowMs, nowMs],
    );
    const store = new GrantStore(db, () => nowMs);
    const grant = store.findActive([keyA]).get(keyA)!;
    expect(grant.inline_expires_at).toBeUndefined();
    expect(grantCoverageExpiry(grant, false, nowMs)).not.toBeNull();
    expect(grantCoverageExpiry(grant, true, nowMs)).toBeNull();
    // Idempotent: a second boot does not try to add the column again.
    expect(() => new GrantStore(db, () => nowMs)).not.toThrow();
  });
});

describe("permanent grants", () => {
  const keyA = secretGrantKey(identity, unitA);

  test("stores the 0 sentinel, survives sweep, and covers ordinary requests forever", () => {
    const { store, clock } = makeStore();
    const [grant] = store.save(identity, [unitA], "permanent", APPROVAL_ID);
    expect(grant.permanent).toBe(true);
    expect(grant.ttl).toBe("permanent");
    expect(grant.expires_at).toBe(new Date(0).toISOString());

    // Far past any finite TTL: the row must still be there.
    clock.advance(5 * 365 * DAY_MS);
    store.sweep();
    const found = store.findActive([keyA]).get(keyA)!;
    expect(found.permanent).toBe(true);
    expect(grantCoverageExpiry(found, false, clock.now())).toBe(PERMANENT_COVERAGE_MS);
    // Ordinary permission never implies inline permission (ADR-0009).
    expect(grantCoverageExpiry(found, true, clock.now())).toBeNull();
  });

  test("never shortens: a finite approval cannot cut a permanent row; a finite row can become permanent", () => {
    const { store, db } = makeStore();
    store.save(identity, [unitA], "permanent", APPROVAL_ID);
    const [afterShort] = store.save(identity, [unitA], "1h", "approval_short0001");
    // The ttl label follows the last approval, but the coverage is still the
    // 0 sentinel — which is why permanence is read from expires_at, not ttl.
    expect(afterShort.ttl).toBe("1h");
    expect(afterShort.permanent).toBe(true);
    const raw = db.query<{ expires_at: number }, [string]>(
      "SELECT expires_at FROM secret_grants WHERE grant_key = ?",
    ).get(keyA);
    expect(raw?.expires_at).toBe(0);

    store.save(identity, [unitB], "1h", "approval_short0002");
    const [afterLong] = store.save(identity, [unitB], "permanent", "approval_long00001");
    expect(afterLong.permanent).toBe(true);
  });

  test("inline permission cannot be permanent", () => {
    const { store } = makeStore();
    expect(() => store.save(
      identity, [unitA], "permanent", APPROVAL_ID, undefined, undefined, undefined, { inline: true },
    )).toThrow("inline");
  });

  test("a v3 inline-only row (expires_at 0) is migrated, never read as permanent", () => {
    const db = new Database(":memory:");
    const nowMs = 1_700_000_000_000;
    db.run(`CREATE TABLE secret_grants (
      grant_key TEXT PRIMARY KEY, caller_id TEXT NOT NULL, client_id TEXT NOT NULL,
      repo TEXT NOT NULL, item_id TEXT NOT NULL, field TEXT NOT NULL, ttl TEXT NOT NULL,
      approval_id TEXT NOT NULL, decided_by TEXT, decided_at TEXT,
      expires_at INTEGER NOT NULL, inline_expires_at INTEGER, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`);
    db.run(
      `INSERT INTO secret_grants VALUES (?, ?, ?, ?, ?, ?, '1h', ?, NULL, NULL, 0, ?, ?, ?)`,
      [keyA, identity.caller_id, identity.client_id, identity.repo, unitA.item_id, unitA.field,
        APPROVAL_ID, nowMs + HOUR_MS, nowMs, nowMs],
    );
    const store = new GrantStore(db, () => nowMs);
    const grant = store.findActive([keyA]).get(keyA)!;
    expect(grant.permanent).toBe(false);
    // "No ordinary permission" is now just past the epoch, not the permanent 0.
    expect(Date.parse(grant.expires_at)).toBe(1);
    // Inline permission still covers ordinary commands while it lasts (inline ⊇ ordinary).
    expect(grantCoverageExpiry(grant, false, nowMs)).toBe(nowMs + HOUR_MS);
    expect(grantCoverageExpiry(grant, true, nowMs)).toBe(nowMs + HOUR_MS);
    // And the migration is idempotent across restarts.
    expect(() => new GrantStore(db, () => nowMs)).not.toThrow();
  });

  test("a permanent ordinary row with a finite inline expiry survives a store reopen", () => {
    const dir = mkdtempSync(join(tmpdir(), "secretary-grants-"));
    const path = join(dir, "grants.sqlite");
    const nowMs = 1_700_000_000_000;
    try {
      let db = new Database(path, { create: true });
      const store = new GrantStore(db, () => nowMs);
      store.save(identity, [unitA], "permanent", APPROVAL_ID);
      store.save(identity, [unitA], "1h", "approval_inline99", undefined, undefined, undefined, { inline: true });
      expect(db.query<{ expires_at: number }, [string]>(
        "SELECT expires_at FROM secret_grants WHERE grant_key = ?",
      ).get(keyA)?.expires_at).toBe(0);
      db.close();

      // Reopen: the one-time migration must not rewrite a post-upgrade row.
      db = new Database(path);
      const reopened = new GrantStore(db, () => nowMs);
      const grant = reopened.findActive([keyA]).get(keyA)!;
      expect(grant.permanent).toBe(true);
      expect(Date.parse(grant.inline_expires_at!)).toBe(nowMs + HOUR_MS);
      expect(grantCoverageExpiry(grant, false, nowMs)).toBe(PERMANENT_COVERAGE_MS);
      expect(grantCoverageExpiry(grant, true, nowMs)).toBe(nowMs + HOUR_MS);
      expect(db.query<{ user_version: number }, []>("PRAGMA user_version").get()?.user_version).toBe(1);
      db.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("all-clients grants", () => {
  const keyA = secretGrantKey(identity, unitA);
  const otherClient = { ...identity, caller_id: "other-client", client_id: "another-uuid" };

  test("one wildcard row covers any client; the key hashes client_id *", () => {
    const { store, clock } = makeStore();
    store.saveLongTerm(identity.repo, [unitA], "8h", "admin-abc123456789");
    const hit = store.findActiveForRequest(otherClient, [unitA], false)
      .get(secretGrantKey(otherClient, unitA))!;
    expect(hit.client_id).toBe(ALL_CLIENTS);
    expect(hit.caller_id).toBe(ALL_CLIENTS);
    expect(hit.approval_id).toBe("admin-abc123456789");
    expect(grantCoverageExpiry(hit, false, clock.now())).toBe(clock.now() + 8 * HOUR_MS);
    // Ordinary permission only: an all-clients row never covers inline code.
    expect(grantCoverageExpiry(hit, true, clock.now())).toBeNull();
  });

  test("exact and wildcard rows coexist; coverage takes the longer one, revoke stays scoped", () => {
    const { store } = makeStore();
    store.saveLongTerm(identity.repo, [unitA], "1h", "admin-aaaa11110000");
    store.save(identity, [unitA], "8h", APPROVAL_ID);
    // The exact row lasts longer and wins.
    expect(store.findActiveForRequest(identity, [unitA], false).get(keyA)!.client_id).toBe(identity.client_id);
    // A permanent wildcard row outlasts it.
    store.saveLongTerm(identity.repo, [unitA], "permanent", "admin-bbbb22220000");
    const wildcard = store.findActiveForRequest(identity, [unitA], false).get(keyA)!;
    expect(wildcard.client_id).toBe(ALL_CLIENTS);
    expect(wildcard.permanent).toBe(true);
    // Revoking the wildcard row leaves the ordinary approval untouched.
    expect(store.revokeLongTerm(wildcard.grant_key)).toBe(1);
    expect(store.findActiveForRequest(identity, [unitA], false).get(keyA)!.client_id).toBe(identity.client_id);
  });

  test("revokeLongTerm refuses an ordinary Approval's row", () => {
    const { store } = makeStore();
    store.save(identity, [unitA], "8h", APPROVAL_ID);
    expect(store.revokeLongTerm(keyA)).toBe(0);
    expect(store.findActive([keyA]).size).toBe(1);
  });

  test("long-term listing and known repos stay scoped to what the page owns", () => {
    const { store } = makeStore();
    store.save(identity, [unitA], "8h", APPROVAL_ID);
    store.saveLongTerm("github.com/acme/other", [unitB], "permanent", "admin-cccc33330000");
    const rows = store.listLongTermGrants();
    expect(rows).toHaveLength(1);
    expect(rows[0].repo).toBe("github.com/acme/other");
    expect(rows[0].permanent).toBe(true);
    expect(store.knownRepos()).toContain(identity.repo);
    expect(store.knownRepos()).toContain("github.com/acme/other");
    // /grants revokes by approval id, exactly like a card-minted row.
    expect(store.revokeApproval("admin-cccc33330000")).toBe(1);
    expect(store.listLongTermGrants()).toHaveLength(0);
  });
});

describe("grant listing", () => {
  test("one entry per approval, earliest expiry first, with names resolved best effort", async () => {
    const { store, clock } = makeStore();
    const t0 = clock.now();
    store.save(identity, [unitA, unitAUsername], "7d", "approval_week0001");
    store.save(identity, [unitB], "1h", "approval_hour0001", undefined, undefined, undefined, { inline: true });
    store.save({ ...identity, repo: "github.com/acme/other" }, [unitC], "30d", "approval_month001");

    const entries = await listGrantEntries(store, async () => new Map([[unitA.item_id, "Alpha API"]]));
    expect(entries.map((entry) => entry.approval_id))
      .toEqual(["approval_hour0001", "approval_week0001", "approval_month001"]);
    expect(entries[0]).toMatchObject({
      repo: identity.repo,
      client_name: identity.caller_id,
      // Unknown to the vault: the id stands in rather than hiding the grant.
      items: [{ name: unitB.item_id, fields: ["username"] }],
      inline_expires_at: new Date(t0 + HOUR_MS).toISOString(),
    });
    expect(entries[0].expires_at).toBeUndefined();
    expect(entries[1].items).toEqual([{ name: "Alpha API", fields: ["password", "username"] }]);
    expect(entries[1].inline_expires_at).toBeUndefined();
    expect(entries[2].repo).toBe("github.com/acme/other");

    // A vault that cannot answer still yields the listing.
    const offline = await listGrantEntries(store, async () => {
      throw new Error("vault down");
    });
    expect(offline[1].items[0].name).toBe(unitA.item_id);
  });

  test("revoking by approval removes exactly what that approval holds", async () => {
    const { store } = makeStore();
    store.save(identity, [unitA, unitB], "8h", "approval_first001");
    store.save(identity, [unitC], "8h", "approval_second01", undefined, undefined, undefined, { inline: true });
    store.save(identity, [unitC], "1h", "approval_third001");

    expect(store.revokeApproval("approval_first001")).toBe(2);
    // unitC's row now belongs to the last approval that touched it.
    expect(store.revokeApprovalInline("approval_second01")).toBe(0);
    expect(store.revokeApprovalInline("approval_third001")).toBe(1);
    const entries = await listGrantEntries(store);
    expect(entries).toHaveLength(1);
    expect(entries[0].approval_id).toBe("approval_third001");
    expect(entries[0].inline_expires_at).toBeUndefined();
    expect(store.revokeApproval("not valid!")).toBe(0);
  });
});
