// Spec grants: one Owner approval of a spec reference authorizes a set of
// (item, field) units for 7 days, from any Client and any repository, inline
// code included (CONTEXT.md "Spec grant", ADR-0012).
//
// Deliberately a table of its own, not rows in `secret_grants`: a Grant's key
// names a caller, a client and a repo, and a spec grant names none of them. It
// also stores the Item's name because `spec status` must answer without a vault
// session and without an Approval.
//
// Alongside the grants sits the request ledger that `spec status` reads:
// pending asks (with their deadline) and the last denied/timed-out ask per unit.
// Only the pending/denied bookkeeping is new; no active revocation exists.

import type { Database } from "bun:sqlite";
import { createHash } from "node:crypto";
import {
  isSpecReference,
  SPEC_GRANT_TTL_MS,
  UUID,
  type SecretField,
  type SpecGrantView,
} from "./types.ts";
import { assertSecretItemId } from "./grants.ts";
import { isValidFieldName } from "./vault.ts";

export const SPEC_GRANT_TABLE = "secret_spec_grants";
export const SPEC_REQUEST_TABLE = "secret_spec_requests";

/** One (item, field) unit as the spec approval API sees it. */
export type SpecUnit = {
  item_id: string;
  /** Display name at approval time; names can change, ids cannot. */
  item: string;
  field: SecretField;
};

export type SpecGrant = {
  spec: string;
  item_id: string;
  item_name: string;
  field: SecretField;
  approval_id: string;
  decided_by?: string;
  decided_at?: string;
  /** ISO timestamp; no permanent sentinel exists for spec grants. */
  expires_at: string;
  created_at: string;
};

export type SpecRequestStatus = "pending" | "approved" | "denied" | "timeout" | "error";

type SpecGrantRow = {
  spec: string;
  item_id: string;
  item_name: string;
  field: string;
  approval_id: string;
  decided_by: string | null;
  decided_at: string | null;
  expires_at: number;
  created_at: number;
};

type SpecRequestRow = {
  request_id: string;
  spec: string;
  units_json: string;
  status: string;
  created_at: number;
  deadline: number;
  decided_at: string | null;
};

type StoredUnit = { item_id: string; item: string; field: string };

const SPEC_GRANT_COLUMNS = `spec, item_id, item_name, field, approval_id,
  decided_by, decided_at, expires_at, created_at`;

export function assertSpecReference(value: unknown): string {
  if (!isSpecReference(value)) throw new Error("invalid spec reference");
  return value;
}

/** Key of one unit inside a spec's scope. */
export function specUnitKey(itemId: string, field: string): string {
  return `${itemId}\0${field}`;
}

/**
 * Stable pseudo grant-key for a Sighting unit covered by a spec grant.
 *
 * Sightings key on "which authorization units this command used"; spec grants
 * have no grant_key to offer, but a 64-hex digest fits the same format and the
 * same command + same unit set still collapses to one Sighting.
 */
export function specSightingUnitKey(spec: string, unit: { item_id: string; field: string }): string {
  const digest = createHash("sha256").update(JSON.stringify({
    v: 1,
    spec,
    item_id: unit.item_id,
    field: unit.field,
  })).digest();
  return digest.toString("hex");
}

function rowToGrant(row: SpecGrantRow): SpecGrant {
  return {
    spec: row.spec,
    item_id: assertSecretItemId(row.item_id),
    item_name: row.item_name,
    field: assertField(row.field),
    approval_id: row.approval_id,
    decided_by: row.decided_by ?? undefined,
    decided_at: row.decided_at ?? undefined,
    expires_at: new Date(row.expires_at).toISOString(),
    created_at: new Date(row.created_at).toISOString(),
  };
}

function assertField(value: string): SecretField {
  if (!isValidFieldName(value)) throw new Error("invalid spec grant field");
  return value;
}

function parseUnits(json: string): StoredUnit[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    return [];
  }
  if (!Array.isArray(parsed)) return [];
  const units: StoredUnit[] = [];
  for (const raw of parsed) {
    if (!raw || typeof raw !== "object") continue;
    const unit = raw as Record<string, unknown>;
    if (typeof unit.item_id !== "string" || typeof unit.item !== "string" || typeof unit.field !== "string") continue;
    units.push({ item_id: unit.item_id, item: unit.item, field: unit.field });
  }
  return units;
}

export class SpecGrantStore {
  private readonly db: Database;
  private readonly now: () => number;

  constructor(db: Database, now: () => number = Date.now) {
    this.db = db;
    this.now = now;
    this.ensureTables();
  }

  private ensureTables(): void {
    this.db.run(`
      CREATE TABLE IF NOT EXISTS ${SPEC_GRANT_TABLE} (
        spec TEXT NOT NULL,
        item_id TEXT NOT NULL,
        item_name TEXT NOT NULL,
        field TEXT NOT NULL,
        approval_id TEXT NOT NULL,
        decided_by TEXT,
        decided_at TEXT,
        expires_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        PRIMARY KEY (spec, item_id, field)
      )
    `);
    this.db.run(
      `CREATE INDEX IF NOT EXISTS secret_spec_grants_expires_at_idx ON ${SPEC_GRANT_TABLE} (expires_at)`,
    );
    this.db.run(`
      CREATE TABLE IF NOT EXISTS ${SPEC_REQUEST_TABLE} (
        request_id TEXT PRIMARY KEY,
        spec TEXT NOT NULL,
        units_json TEXT NOT NULL,
        status TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        deadline INTEGER NOT NULL,
        decided_at TEXT
      )
    `);
    this.db.run(
      `CREATE INDEX IF NOT EXISTS secret_spec_requests_spec_idx ON ${SPEC_REQUEST_TABLE} (spec, created_at)`,
    );
  }

  /** Units of this spec currently covered, keyed by specUnitKey. */
  findValid(spec: string, units: SpecUnit[]): Map<string, SpecGrant> {
    const reference = assertSpecReference(spec);
    if (!Array.isArray(units) || units.length === 0 || units.length > 20) {
      throw new Error("invalid spec unit count");
    }
    const wanted = new Set(units.map((unit) => specUnitKey(assertSecretItemId(unit.item_id), assertField(unit.field))));
    const rows = this.db.query<SpecGrantRow, [string, number]>(
      `SELECT ${SPEC_GRANT_COLUMNS} FROM ${SPEC_GRANT_TABLE}
        WHERE spec = ? AND expires_at > ?`,
    ).all(reference, this.now());
    const found = new Map<string, SpecGrant>();
    for (const row of rows) {
      const key = specUnitKey(row.item_id, row.field);
      if (wanted.has(key)) found.set(key, rowToGrant(row));
    }
    return found;
  }

  /**
   * Persist the Owner's approval for one spec. The term is always 7 days from
   * the deciding moment; a repeat approval only ever extends the expiry, never
   * shortens it.
   */
  save(
    spec: string,
    units: SpecUnit[],
    approvalId: string,
    decidedBy?: string,
    decidedAt?: string,
  ): SpecGrant[] {
    const reference = assertSpecReference(spec);
    if (!/^[A-Za-z0-9_-]{8,80}$/.test(approvalId)) throw new Error("invalid approval_id");
    if (!Array.isArray(units) || units.length === 0 || units.length > 20) {
      throw new Error("invalid spec unit count");
    }
    const normalized = units.map((unit) => ({
      item_id: assertSecretItemId(unit.item_id),
      item: String(unit.item || "").trim().slice(0, 200),
      field: assertField(unit.field),
    }));
    if (normalized.some((unit) => !unit.item)) throw new Error("invalid spec item name");
    const decidedMs = decidedAt === undefined ? this.now() : Date.parse(decidedAt);
    if (!Number.isFinite(decidedMs)) throw new Error("invalid decided_at");
    const nowMs = this.now();
    const expiresAt = decidedMs + SPEC_GRANT_TTL_MS;

    const upsert = this.db.query(
      `INSERT INTO ${SPEC_GRANT_TABLE}
         (spec, item_id, item_name, field, approval_id, decided_by, decided_at, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(spec, item_id, field) DO UPDATE SET
         item_name = excluded.item_name,
         approval_id = excluded.approval_id,
         decided_by = excluded.decided_by,
         decided_at = excluded.decided_at,
         expires_at = MAX(${SPEC_GRANT_TABLE}.expires_at, excluded.expires_at)`,
    );
    const readBack = this.db.query<SpecGrantRow, [string, string, string]>(
      `SELECT ${SPEC_GRANT_COLUMNS} FROM ${SPEC_GRANT_TABLE}
        WHERE spec = ? AND item_id = ? AND field = ?`,
    );
    const persist = this.db.transaction(() => {
      const saved: SpecGrant[] = [];
      for (const unit of normalized) {
        upsert.run(
          reference,
          unit.item_id,
          unit.item,
          unit.field,
          approvalId,
          decidedBy || null,
          decidedAt || new Date(decidedMs).toISOString(),
          expiresAt,
          nowMs,
        );
        const row = readBack.get(reference, unit.item_id, unit.field);
        if (!row) throw new Error("failed to save spec grant");
        saved.push(rowToGrant(row));
      }
      return saved;
    });
    return persist.immediate();
  }

  /**
   * Delete spec grants pointing at an Item, or one Field of it. Called by the
   * existing Remove operation: deleting the credential must also end the
   * authorization to use it. This is the Remove semantics applied to a second
   * table, not a new revocation surface (ADR-0012).
   */
  revokeForItem(itemId: string, field?: string): number {
    const item = assertSecretItemId(itemId);
    const result = field === undefined
      ? this.db.run(`DELETE FROM ${SPEC_GRANT_TABLE} WHERE item_id = ?`, [item])
      : this.db.run(
        `DELETE FROM ${SPEC_GRANT_TABLE} WHERE item_id = ? AND field = ?`,
        [item, assertField(field)],
      );
    return result.changes;
  }

  /** Record a parked approval request so `spec status` can report it as pending. */
  recordRequest(requestId: string, spec: string, units: SpecUnit[], deadlineMs: number): void {
    if (typeof requestId !== "string" || !UUID.test(requestId)) throw new Error("invalid request_id");
    const reference = assertSpecReference(spec);
    if (!Number.isFinite(deadlineMs)) throw new Error("invalid deadline");
    const stored: StoredUnit[] = units.map((unit) => ({
      item_id: assertSecretItemId(unit.item_id),
      item: String(unit.item || "").trim().slice(0, 200),
      field: assertField(unit.field),
    }));
    this.db.run(
      `INSERT INTO ${SPEC_REQUEST_TABLE}
         (request_id, spec, units_json, status, created_at, deadline, decided_at)
       VALUES (?, ?, ?, 'pending', ?, ?, NULL)`,
      [requestId, reference, JSON.stringify(stored), this.now(), deadlineMs],
    );
  }

  settleRequest(
    requestId: string,
    status: Exclude<SpecRequestStatus, "pending">,
    decidedAt?: string,
  ): void {
    if (typeof requestId !== "string" || !UUID.test(requestId)) throw new Error("invalid request_id");
    if (status !== "approved" && status !== "denied" && status !== "timeout" && status !== "error") {
      throw new Error("invalid spec request status");
    }
    this.db.run(
      `UPDATE ${SPEC_REQUEST_TABLE} SET status = ?, decided_at = ? WHERE request_id = ? AND status = 'pending'`,
      [status, decidedAt ?? new Date(this.now()).toISOString(), requestId],
    );
  }

  /**
   * What the Owner (or the CLI) sees for one spec: live grants with the time
   * they have left, asks still parked, and units whose *latest* ask was denied
   * or timed out with no approval since.
   */
  status(spec: string): SpecGrantView {
    const reference = assertSpecReference(spec);
    const nowMs = this.now();
    const grants = this.db.query<SpecGrantRow, [string, number]>(
      `SELECT ${SPEC_GRANT_COLUMNS} FROM ${SPEC_GRANT_TABLE}
        WHERE spec = ? AND expires_at > ?
        ORDER BY item_name, field`,
    ).all(reference, nowMs);
    const pendingRows = this.db.query<SpecRequestRow, [string, number]>(
      `SELECT * FROM ${SPEC_REQUEST_TABLE}
        WHERE spec = ? AND status = 'pending' AND deadline > ?
        ORDER BY rowid`,
    ).all(reference, nowMs);
    const pending: SpecGrantView["pending"] = [];
    const pendingKeys = new Set<string>();
    for (const row of pendingRows) {
      for (const unit of parseUnits(row.units_json)) {
        const key = specUnitKey(unit.item_id, unit.field);
        // A unit can be both approved (old grant) and pending (renewal ask):
        // report both rather than hiding the outstanding ask behind the grant.
        if (pendingKeys.has(key)) continue;
        pendingKeys.add(key);
        pending.push({
          item: unit.item,
          field: unit.field,
          request_id: row.request_id,
          deadline: new Date(row.deadline).toISOString(),
        });
      }
    }

    // "Newest request per unit" follows insertion order. created_at is only
    // millisecond-granular, and request ids are random UUIDs, so ordering by
    // (created_at, request_id) can pick an arbitrary row from the same
    // millisecond. rowid is the ledger's monotonic insert order.
    const requestRows = this.db.query<SpecRequestRow, [string]>(
      `SELECT * FROM ${SPEC_REQUEST_TABLE} WHERE spec = ? ORDER BY rowid DESC`,
    ).all(reference);

    // A denial is the answer of the unit's LATEST ask, even when an older
    // approval is still live: a refused renewal must be visible to the caller
    // alongside the old grant. A live pending ask still suppresses it; a
    // pending ask past its deadline is a timeout and is handled below. Error
    // rows are invisible (the ask never reached the Owner), so an older result
    // is allowed to win.
    const denied: SpecGrantView["denied"] = [];
    const seen = new Set<string>();
    for (const row of requestRows) {
      if (row.status === "error") continue;
      const expiredPending = row.status === "pending" && row.deadline <= nowMs;
      for (const unit of parseUnits(row.units_json)) {
        const key = specUnitKey(unit.item_id, unit.field);
        if (seen.has(key) || pendingKeys.has(key)) continue;
        seen.add(key);
        if (row.status === "denied" || row.status === "timeout") {
          denied.push({
            item: unit.item,
            field: unit.field,
            decided_at: row.decided_at ?? new Date(row.created_at).toISOString(),
          });
        } else if (expiredPending) {
          denied.push({
            item: unit.item,
            field: unit.field,
            // It ended when its deadline passed, not when we noticed.
            decided_at: new Date(row.deadline).toISOString(),
          });
        }
      }
    }

    return {
      spec: reference,
      approved: grants.map((row) => ({
        item: row.item_name,
        field: row.field,
        expires_at: new Date(row.expires_at).toISOString(),
        remaining_seconds: Math.max(0, Math.ceil((row.expires_at - nowMs) / 1000)),
      })),
      pending,
      denied,
    };
  }

  /** Drop expired grants and request rows too old to say anything. */
  sweep(): void {
    const nowMs = this.now();
    this.db.run(`DELETE FROM ${SPEC_GRANT_TABLE} WHERE expires_at <= ?`, [nowMs]);
    // Keep a window long enough for the Owner to read a recent denial; the
    // ledger is bookkeeping, not history.
    this.db.run(
      `DELETE FROM ${SPEC_REQUEST_TABLE} WHERE created_at < ?`,
      [nowMs - 30 * 24 * 60 * 60 * 1000],
    );
  }
}
