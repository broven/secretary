// Spec request ledger ordering: "the latest ask" must follow insertion order,
// not a random UUID tie-break inside one millisecond, and any pending ask keeps
// the unit out of `denied`.

import { expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { SpecGrantStore } from "../src/spec_grants.ts";

const SPEC = "acme/site#42";
const ITEM = "Example API";
const ITEM_ID = "11111111-aaaa-bbbb-cccc-000000000001";
const UNIT = { item_id: ITEM_ID, item: ITEM, field: "password" };

// Same fixed millisecond: only insertion order can tell these apart.
const NOW = Date.parse("2030-01-01T00:00:00.000Z");
const DEADLINE = NOW + 60_000;

function makeStore(now: () => number = () => NOW) {
  const db = new Database(":memory:");
  return { db, store: new SpecGrantStore(db, now) };
}

test("the latest ask is insertion order, not a same-millisecond UUID tie-break", () => {
  const { store } = makeStore();
  // Approved first with a lexicographically larger id, denied second with a
  // smaller one. Ordering by (created_at, request_id DESC) would read the
  // approved row as "latest" and hide the denial.
  const approved = "ffffffff-0000-4000-8000-000000000001";
  const denied = "00000000-0000-4000-8000-000000000002";
  store.recordRequest(approved, SPEC, [UNIT], DEADLINE);
  store.settleRequest(approved, "approved", new Date(NOW).toISOString());
  store.recordRequest(denied, SPEC, [UNIT], DEADLINE);
  store.settleRequest(denied, "denied", new Date(NOW + 1).toISOString());

  expect(store.status(SPEC).denied).toEqual([{
    item: ITEM,
    field: "password",
    decided_at: new Date(NOW + 1).toISOString(),
  }]);
});

test("any pending ask keeps the unit out of denied", () => {
  const { store } = makeStore();
  const denied = "00000000-0000-4000-8000-000000000003";
  const pending = "00000000-0000-4000-8000-000000000004";
  store.recordRequest(denied, SPEC, [UNIT], DEADLINE);
  store.settleRequest(denied, "denied", new Date(NOW).toISOString());
  // A newer pending ask, in the same millisecond: not a denial yet.
  store.recordRequest(pending, SPEC, [UNIT], DEADLINE);

  const status = store.status(SPEC);
  expect(status.denied).toEqual([]);
  expect(status.pending).toHaveLength(1);
  expect(status.pending[0]!.request_id).toBe(pending);
});

test("a later approval clears the denial even when the denied row has a larger id", () => {
  const { store } = makeStore();
  const denied = "ffffffff-0000-4000-8000-000000000005";
  const approved = "00000000-0000-4000-8000-000000000006";
  store.recordRequest(denied, SPEC, [UNIT], DEADLINE);
  store.settleRequest(denied, "denied", new Date(NOW).toISOString());
  store.recordRequest(approved, SPEC, [UNIT], DEADLINE);
  store.settleRequest(approved, "approved", new Date(NOW + 1).toISOString());
  // The approval's grant was never written in this store-level test, so the
  // unit is simply not denied; it also is not "approved" without a grant row.
  expect(store.status(SPEC).denied).toEqual([]);
});

test("a denial after an active approval appears in both approved and denied", () => {
  const { store } = makeStore();
  const approval = "00000000-0000-4000-8000-000000000007";
  store.save(SPEC, [UNIT], approval, "owner", new Date(NOW).toISOString());
  const renewal = "00000000-0000-4000-8000-000000000008";
  store.recordRequest(renewal, SPEC, [UNIT], DEADLINE);
  store.settleRequest(renewal, "denied", new Date(NOW + 1).toISOString());

  const status = store.status(SPEC);
  // The old grant is still live (renewal was refused), but the latest Ask was
  // denied: both facts are true and both are reported.
  expect(status.approved).toHaveLength(1);
  expect(status.denied).toEqual([{
    item: ITEM,
    field: "password",
    decided_at: new Date(NOW + 1).toISOString(),
  }]);
});

test("a pending ask past its deadline is reported as timeout, not pending", () => {
  const { db, store } = makeStore();
  const stale = "00000000-0000-4000-8000-000000000009";
  store.recordRequest(stale, SPEC, [UNIT], NOW - 1_000);

  // A Broker restart leaves the row exactly like this: still pending, deadline
  // long gone. The next status read must treat it as a timeout.
  const restarted = new SpecGrantStore(db, () => NOW);
  const status = restarted.status(SPEC);
  expect(status.pending).toEqual([]);
  expect(status.denied).toEqual([{
    item: ITEM,
    field: "password",
    decided_at: new Date(NOW - 1_000).toISOString(),
  }]);
});

test("an error status is invisible, and an older denial still counts", () => {
  const { store } = makeStore();
  const denied = "00000000-0000-4000-8000-000000000010";
  const failed = "00000000-0000-4000-8000-000000000011";
  store.recordRequest(denied, SPEC, [UNIT], DEADLINE);
  store.settleRequest(denied, "denied", new Date(NOW).toISOString());
  store.recordRequest(failed, SPEC, [UNIT], DEADLINE);
  // A card-send/approval-write failure is not an Owner decision: status must
  // behave as if this ask never existed, so the earlier denial still shows.
  store.settleRequest(failed, "error", new Date(NOW + 1).toISOString());

  const status = store.status(SPEC);
  expect(status.pending).toEqual([]);
  expect(status.denied).toEqual([{
    item: ITEM,
    field: "password",
    decided_at: new Date(NOW).toISOString(),
  }]);
});

test("a newer live pending ask keeps the unit out of denied", () => {
  const { store } = makeStore();
  const denied = "00000000-0000-4000-8000-000000000012";
  store.recordRequest(denied, SPEC, [UNIT], DEADLINE);
  store.settleRequest(denied, "denied", new Date(NOW).toISOString());
  const live = "00000000-0000-4000-8000-000000000013";
  store.recordRequest(live, SPEC, [UNIT], NOW + 60_000);
  expect(store.status(SPEC).denied).toEqual([]);
  expect(store.status(SPEC).pending).toHaveLength(1);
});

test("an approved unit can also have a pending renewal ask", () => {
  const { store } = makeStore();
  const approval = "00000000-0000-4000-8000-000000000014";
  store.save(SPEC, [UNIT], approval, "owner", new Date(NOW).toISOString());
  const renewal = "00000000-0000-4000-8000-000000000015";
  store.recordRequest(renewal, SPEC, [UNIT], NOW + 60_000);

  const status = store.status(SPEC);
  expect(status.approved).toHaveLength(1);
  expect(status.pending).toEqual([{
    item: ITEM,
    field: "password",
    request_id: renewal,
    deadline: new Date(NOW + 60_000).toISOString(),
  }]);
});

test("only the most recent ask decides: an older live pending does not hide a newer denial", () => {
  const { store } = makeStore();
  const olderPending = "00000000-0000-4000-8000-000000000016";
  const newerDenied = "00000000-0000-4000-8000-000000000017";
  store.recordRequest(olderPending, SPEC, [UNIT], NOW + 60_000);
  store.recordRequest(newerDenied, SPEC, [UNIT], DEADLINE);
  store.settleRequest(newerDenied, "denied", new Date(NOW + 1).toISOString());

  const status = store.status(SPEC);
  expect(status.pending).toEqual([]);
  expect(status.denied).toEqual([{
    item: ITEM,
    field: "password",
    decided_at: new Date(NOW + 1).toISOString(),
  }]);
});

test("the reverse order: a newer live pending hides an older denial", () => {
  const { store } = makeStore();
  const olderDenied = "00000000-0000-4000-8000-000000000018";
  const newerPending = "00000000-0000-4000-8000-000000000019";
  store.recordRequest(olderDenied, SPEC, [UNIT], DEADLINE);
  store.settleRequest(olderDenied, "denied", new Date(NOW).toISOString());
  store.recordRequest(newerPending, SPEC, [UNIT], NOW + 60_000);

  const status = store.status(SPEC);
  expect(status.denied).toEqual([]);
  expect(status.pending).toEqual([{
    item: ITEM,
    field: "password",
    request_id: newerPending,
    deadline: new Date(NOW + 60_000).toISOString(),
  }]);
});
