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
