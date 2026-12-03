// Spec approval orchestration: the edge cases the review of #25 called out —
// same-request_id concurrency, renewal near expiry, and no fake pending after a
// card-send failure. Real store, fake vault and approver.

import { expect, test } from "bun:test";
import { Database } from "bun:sqlite";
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
import { GrantStore } from "../src/grants.ts";
import { SpecBroker } from "../src/spec_approvals.ts";
import { SpecGrantStore } from "../src/spec_grants.ts";
import type { ResolvedItem, SecretField, Vault } from "../src/vault.ts";

const ITEM = "Example API";
const ITEM_ID = "11111111-aaaa-bbbb-cccc-000000000001";
const SPEC = "acme/site#42";
const CLIENT = { client_id: "client-abc", name: "laptop" };

class FakeVault implements Vault {
  resolveDelayMs: number;
  constructor(resolveDelayMs = 0) {
    this.resolveDelayMs = resolveDelayMs;
  }
  async resolveByName(names: string[]): Promise<ResolvedItem[]> {
    if (this.resolveDelayMs > 0) await Bun.sleep(this.resolveDelayMs);
    return names.map((name) => ({
      item_id: ITEM_ID,
      revision: "2030-01-01T00:00:00.000Z",
      name,
      description: "",
      fields: ["password", "username"],
      how_to_get: "",
      created_at: "2029-01-01T00:00:00.000Z",
    }));
  }
  async catalog(): Promise<never> { throw new Error("not used"); }
  async readValues(): Promise<never> { throw new Error("not used"); }
  async findItemsByName(): Promise<never> { throw new Error("not used"); }
  async createItem(): Promise<never> { throw new Error("not used"); }
  async replaceItem(): Promise<never> { throw new Error("not used"); }
  async trashItem(): Promise<never> { throw new Error("not used"); }
}

type Behavior = "approve" | "deny" | "throw";

class FakeApprover implements Approver {
  cards: SpecApprovalCard[] = [];
  behaviors: Behavior[];
  beforeDecision?: () => void;
  private readonly now: () => number;
  constructor(behaviors: Behavior[] = [], now: () => number = Date.now) {
    this.behaviors = [...behaviors];
    this.now = now;
  }
  async requestApproval(_card: ApprovalCard): Promise<ApprovalDecision> { throw new Error("not used"); }
  async requestSpecApproval(card: SpecApprovalCard): Promise<SpecApprovalDecision> {
    this.cards.push(card);
    this.beforeDecision?.();
    const behavior = this.behaviors.shift() ?? "approve";
    if (behavior === "throw") throw new Error("telegram send failed");
    return behavior === "deny"
      ? { approved: false, reason: "denied" }
      : { approved: true, decided_by: "owner", decided_at: new Date(this.now()).toISOString() };
  }
  async notifySighting(_card: SightingCard): Promise<void> {}
  async requestWriteApproval(_card: WriteCard): Promise<WriteDecision> { throw new Error("not used"); }
  async notifyWrite(_note: WriteNote): Promise<void> {}
  start(): void {}
  stop(): void {}
}

function uuid(n: number): string {
  return `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
}

function specBody(requestId = uuid(1), fields: SecretField[] = ["password"]) {
  return {
    request_id: requestId,
    spec: SPEC,
    reason: "unattended development needs this credential",
    items: [{ name: ITEM, fields }],
  };
}

function makeStack(options: {
  resolveDelayMs?: number;
  now?: () => number;
  behaviors?: Behavior[];
  grants?: GrantStore;
} = {}) {
  const db = new Database(":memory:");
  const now = options.now ?? Date.now;
  const specs = new SpecGrantStore(db, now);
  const vault = new FakeVault(options.resolveDelayMs ?? 0);
  const approver = new FakeApprover(options.behaviors, now);
  const broker = new SpecBroker({
    vault,
    specs,
    grants: options.grants,
    approver,
    approvalTimeoutMs: 60_000,
    now,
    log: () => {},
  });
  return { db, specs, approver, broker };
}

test("concurrent deliveries of one request_id share one execution and one card", async () => {
  const stack = makeStack({ resolveDelayMs: 30 });
  const first = stack.broker.prepare(specBody(), CLIENT);
  const second = stack.broker.prepare(specBody(), CLIENT);
  const [a, b] = await Promise.all([first, second]);
  expect(stack.approver.cards).toHaveLength(1);
  expect(a.pending).toBe(b.pending);
  await expect(a.pending).resolves.toMatchObject({ approved: true });

  const rows = stack.db.query<{ count: number }, []>(
    "SELECT COUNT(*) AS count FROM secret_spec_requests",
  ).get();
  expect(rows?.count).toBe(1);
});

test("a failed card send settles the request instead of leaving it pending", async () => {
  const stack = makeStack({ behaviors: ["throw"] });
  const { pending } = await stack.broker.prepare(specBody(), CLIENT);
  await expect(pending).rejects.toThrow("telegram send failed");

  const status = stack.specs.status(SPEC);
  expect(status.pending).toEqual([]);
  // A card that never reached the Owner is not a denial: status behaves as if
  // the ask had never existed.
  expect(status.denied).toEqual([]);
  const row = stack.db.query<{ status: string }, []>(
    "SELECT status FROM secret_spec_requests",
  ).get();
  expect(row?.status).toBe("error");
});

test("a ledger settlement failure rolls back the grant instead of leaving approved+denied", async () => {
  const stack = makeStack();
  const originalSettle = stack.specs.settleRequest.bind(stack.specs);
  let failedOnce = false;
  stack.specs.settleRequest = ((requestId: string, status: string, decidedAt?: string) => {
    if (status === "approved" && !failedOnce) {
      failedOnce = true;
      throw new Error("ledger unavailable");
    }
    return originalSettle(requestId, status as never, decidedAt);
  }) as typeof stack.specs.settleRequest;

  const { pending } = await stack.broker.prepare(specBody(), CLIENT);
  await expect(pending).rejects.toThrow("ledger unavailable");

  const status = stack.specs.status(SPEC);
  expect(status.approved).toEqual([]);
  expect(status.pending).toEqual([]);
  expect(status.denied).toEqual([]);
  const row = stack.db.query<{ status: string }, []>(
    "SELECT status FROM secret_spec_requests",
  ).get();
  expect(row?.status).toBe("error");
});

test("an Item removed while the spec card is pending fails the approval without writing a grant", async () => {
  const db = new Database(":memory:");
  const grants = new GrantStore(db);
  const stack = makeStack({ grants });
  stack.approver.beforeDecision = () => {
    // Remove (or any destructive Write) advances the Grant revocation
    // generation for this unit while the card is still parked.
    grants.revokeForItem(ITEM_ID);
  };
  const { pending } = await stack.broker.prepare(specBody(), CLIENT);
  await expect(pending).rejects.toThrow("条目在审批期间被删除");

  const status = stack.specs.status(SPEC);
  expect(status.approved).toEqual([]);
  expect(status.pending).toEqual([]);
  expect(status.denied).toEqual([]);
  const row = stack.db.query<{ status: string }, []>(
    "SELECT status FROM secret_spec_requests",
  ).get();
  expect(row?.status).toBe("error");
});

test("removing a pre-covered unit while the card is parked also fails the whole approval", async () => {
  const db = new Database(":memory:");
  const grants = new GrantStore(db);
  const stack = makeStack({ grants });
  const username = { item_id: ITEM_ID, item: ITEM, field: "username" as const };
  // Username already covered; password is the unit that needs the card.
  stack.specs.save(SPEC, [username], uuid(9), "owner", new Date().toISOString());
  stack.approver.beforeDecision = () => {
    // Remove only the pre-covered unit, exactly as WriteBroker.remove does:
    // advance the Grant generation and delete the pointing spec rows. The
    // request's answer depends on that unit's expiry too, so the whole
    // approval must fail rather than crash on a missing grant.
    grants.revokeForItem(ITEM_ID, "username");
    stack.specs.revokeForItem(ITEM_ID, "username");
  };
  const { pending } = await stack.broker.prepare(specBody(uuid(10), ["password", "username"]), CLIENT);
  await expect(pending).rejects.toThrow("条目在审批期间被删除");

  expect(stack.specs.status(SPEC).approved).toEqual([]);
});

test("a grant with less than 2 days left asks for renewal; more than 2 days does not", async () => {
  let clock = Date.parse("2030-01-01T00:00:00.000Z");
  const stack = makeStack({ now: () => clock });
  const unit = { item_id: ITEM_ID, item: ITEM, field: "password" as const };
  stack.specs.save(SPEC, [unit], uuid(9), "owner", new Date(clock).toISOString());

  // ~6 days left: still covered, no card.
  clock += 24 * 60 * 60 * 1000;
  const covered = await stack.broker.prepare(specBody(uuid(2)), CLIENT);
  await expect(covered.pending).resolves.toMatchObject({ approved: true });
  expect(stack.approver.cards).toHaveLength(0);

  // ~1 day left: inside the 2-day renewal window, so the Owner is asked again.
  clock += 5 * 24 * 60 * 60 * 1000;
  const renewal = await stack.broker.prepare(specBody(uuid(3)), CLIENT);
  expect(stack.approver.cards).toHaveLength(1);
  await expect(renewal.pending).resolves.toMatchObject({ approved: true });
  const expiry = Date.parse(stack.specs.status(SPEC).approved[0]!.expires_at);
  expect(expiry).toBe(clock + 7 * 24 * 60 * 60 * 1000);
});
