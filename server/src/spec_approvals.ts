// Spec approval flow: Owner approves one spec reference for 7 days, covering a
// list of (Item, Field) units for every Client and every repository, inline
// code included (CONTEXT.md "Spec grant", ADR-0012).
//
// Same shape as a Write Request: the HTTP call validates synchronously (bad
// spec/item/field is a 400), parks the request, and streams the decision. Only
// units not already covered by a live spec grant are put on the card.

import type {
  Approver,
  SpecApprovalCard,
  SpecApprovalDecision,
} from "./approver.ts";
import {
  GrantRevokedDuringApprovalError,
  type GrantRevocationSnapshot,
  type GrantStore,
} from "./grants.ts";
import {
  assertSpecReference,
  SpecGrantStore,
  specUnitKey,
  type SpecUnit,
} from "./spec_grants.ts";
import { RequestError } from "./requests.ts";
import {
  isSpecReference,
  MAX_ITEMS_PER_REQUEST,
  MAX_REASON_LENGTH,
  UUID,
  type SecretField,
  type SpecApprovalBody,
  type SpecApprovalItem,
  type SpecApprovalResult,
  type SpecGrantView,
} from "./types.ts";
import { isValidFieldName, type ResolvedItem, type Vault } from "./vault.ts";

/** Mirrors MAX_BINDINGS_PER_ITEM in requests.ts; one card must stay renderable. */
export const MAX_SPEC_FIELDS_PER_ITEM = 10;
/** Mirrors MAX_UNITS_PER_REQUEST in requests.ts. */
export const MAX_SPEC_UNITS = 20;
/**
 * Ask again once a unit has less than two days left, so unattended work never
 * hits a cliff mid-run. A unit with more than this keeps its current expiry.
 */
export const SPEC_RENEWAL_WINDOW_MS = 2 * 24 * 60 * 60 * 1000;

/** How long a settled request_id keeps answering duplicate deliveries. */
const COMPLETED_RESULT_TTL_MS = 10 * 60 * 1000;

export type SpecBrokerDeps = {
  vault: Vault;
  specs: SpecGrantStore;
  /**
   * Optional in focused tests; production passes the same store the Write path
   * uses. Its revocation generations are what stops a Remove that lands while
   * a spec card is parked from writing a grant for a deleted Item/Field.
   */
  grants?: GrantStore;
  approver: Approver;
  approvalTimeoutMs: number;
  now?: () => number;
  log?: (message: string) => void;
};

export type AuthedClient = { client_id: string; name: string };

type ParsedSpecApproval = {
  request_id: string;
  spec: string;
  reason: string;
  items: SpecApprovalItem[];
};

function assertShortText(value: unknown, field: string, max: number, required: boolean): string {
  const text = String(value ?? "").trim();
  if (required && !text) throw new RequestError(`${field} required`);
  if (text.length > max || /[\u0000-\u001f\u007f]/.test(text)) throw new RequestError(`${field} invalid`);
  return text;
}

function parseOptionalReason(value: unknown): string {
  const reason = String(value ?? "").trim().replace(/\s+/g, " ");
  if (reason.length > MAX_REASON_LENGTH) throw new RequestError("reason too long");
  if (/[\u0000-\u001f\u007f]/.test(reason)) throw new RequestError("reason invalid");
  return reason;
}

function parseItems(value: unknown): SpecApprovalItem[] {
  if (!Array.isArray(value) || value.length === 0 || value.length > MAX_ITEMS_PER_REQUEST) {
    throw new RequestError(`items must contain 1–${MAX_ITEMS_PER_REQUEST} entries`);
  }
  const seenNames = new Set<string>();
  const seenUnits = new Set<string>();
  const parsed = value.map((raw) => {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new RequestError("item invalid");
    const item = raw as Record<string, unknown>;
    const name = assertShortText(item.name, "item name", 200, true);
    if (seenNames.has(name)) throw new RequestError(`duplicate item: ${name}`);
    seenNames.add(name);
    if (!Array.isArray(item.fields) || item.fields.length === 0 || item.fields.length > MAX_SPEC_FIELDS_PER_ITEM) {
      throw new RequestError(`item fields must contain 1–${MAX_SPEC_FIELDS_PER_ITEM} entries`);
    }
    const seenFields = new Set<string>();
    const fields: SecretField[] = item.fields.map((rawField) => {
      if (!isValidFieldName(rawField)) throw new RequestError("field invalid");
      if (seenFields.has(rawField)) throw new RequestError(`duplicate field in item ${name}`);
      seenFields.add(rawField);
      return rawField;
    });
    for (const field of fields) {
      const key = `${name}\0${field}`;
      if (seenUnits.has(key)) throw new RequestError(`duplicate unit: ${name}.${field}`);
      seenUnits.add(key);
    }
    return { name, fields };
  });
  const unitCount = parsed.reduce((count, item) => count + item.fields.length, 0);
  if (unitCount > MAX_SPEC_UNITS) throw new RequestError(`too many fields (max ${MAX_SPEC_UNITS})`);
  return parsed;
}

export function parseSpecApprovalBody(value: unknown): ParsedSpecApproval {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new RequestError("request body invalid");
  const body = value as Partial<SpecApprovalBody> & Record<string, unknown>;
  const requestId = String(body.request_id ?? "").toLowerCase();
  if (!UUID.test(requestId)) throw new RequestError("request_id must be a UUID");
  // Uppercase is a different, non-canonical string: the CLI lowercases before
  // sending, and the Broker refuses anything else (ADR-0012).
  if (!isSpecReference(body.spec)) throw new RequestError("spec must be lowercase owner/repo#N");
  return {
    request_id: requestId,
    spec: body.spec,
    reason: parseOptionalReason(body.reason),
    items: parseItems(body.items),
  };
}

type Prepared = {
  units: SpecUnit[];
  needed: SpecUnit[];
  /** Generations observed before the card went out; checked before saving. */
  revocationSnapshot?: GrantRevocationSnapshot;
  /** Set when every unit has enough coverage: answer without sending a card. */
  immediate?: SpecApprovalResult;
};

type InflightSpec = {
  /** Shared by every delivery of this request_id, from the first await onward. */
  preparation: Promise<{ pending: Promise<SpecApprovalResult> }>;
  /** When a settled entry stops answering duplicate deliveries; null while pending. */
  expiresAt: number | null;
};

export class SpecBroker {
  private readonly now: () => number;
  private readonly log: (message: string) => void;
  /** request_id (scoped by client) → in-flight or recently settled result. */
  private readonly inflight = new Map<string, InflightSpec>();

  constructor(private readonly deps: SpecBrokerDeps) {
    this.now = deps.now ?? Date.now;
    this.log = deps.log ?? ((message) => console.log(message));
  }

  /**
   * Validate the request (including vault name/field resolution) before the
   * HTTP layer starts its long poll, so unknown Items/Fields are real 400s.
   * Resolves to the promise that settles with the Owner's decision.
   */
  async prepare(
    body: unknown,
    client: AuthedClient,
  ): Promise<{ pending: Promise<SpecApprovalResult> }> {
    const parsed = parseSpecApprovalBody(body);
    const key = `${client.client_id}\0${parsed.request_id}`;
    const existing = this.inflight.get(key);
    if (existing && (existing.expiresAt === null || existing.expiresAt > this.now())) {
      return await existing.preparation;
    }
    // Register the entry in the SAME tick as the parse, BEFORE the first await
    // (vault resolution). Otherwise a second delivery of the same request_id
    // runs its own preflight and both reach recordRequest(), where one loses on
    // the request-ledger PRIMARY KEY (HTTP 500). Duplicate deliveries must
    // share one execution, exactly like POST /v1/requests.
    const entry: InflightSpec = { preparation: undefined as never, expiresAt: null };
    entry.preparation = this.prepareOnce(parsed, entry);
    this.inflight.set(key, entry);
    try {
      return await entry.preparation;
    } catch (error) {
      if (this.inflight.get(key) === entry) this.inflight.delete(key);
      throw error;
    }
  }

  private async prepareOnce(
    parsed: ParsedSpecApproval,
    entry: InflightSpec,
  ): Promise<{ pending: Promise<SpecApprovalResult> }> {
    const prepared = await this.prepareResolved(parsed);
    if (prepared.immediate) {
      entry.expiresAt = this.now() + COMPLETED_RESULT_TTL_MS;
      this.sweepInflight();
      return { pending: Promise.resolve(prepared.immediate) };
    }
    const pending = this.waitForDecision(parsed, prepared);
    pending.finally(() => {
      entry.expiresAt = this.now() + COMPLETED_RESULT_TTL_MS;
      this.sweepInflight();
    }).catch(() => {
      // The rejection is delivered to the waiting HTTP caller; this handler
      // only exists so the cleanup chain cannot raise an unhandled rejection.
    });
    return { pending };
  }

  private sweepInflight(): void {
    const now = this.now();
    for (const [key, entry] of this.inflight) {
      if (entry.expiresAt !== null && entry.expiresAt <= now) this.inflight.delete(key);
    }
  }

  private async prepareResolved(parsed: ParsedSpecApproval): Promise<Prepared> {
    let resolved: ResolvedItem[];
    try {
      resolved = await this.deps.vault.resolveByName(parsed.items.map((item) => item.name));
    } catch (error) {
      throw error instanceof RequestError
        ? error
        : new RequestError(error instanceof Error ? error.message : String(error));
    }
    const resolvedByName = new Map(resolved.map((item) => [item.name, item]));
    const units: SpecUnit[] = [];
    for (const item of parsed.items) {
      const entry = resolvedByName.get(item.name)!;
      for (const field of item.fields) {
        if (!entry.fields.includes(field)) {
          throw new RequestError(`item "${item.name}" has no ${field} field`);
        }
        units.push({ item_id: entry.item_id, item: item.name, field });
      }
    }
    const revocationSnapshot = this.deps.grants?.snapshotRevocations(units);
    const covered = this.deps.specs.findValid(parsed.spec, units);
    // Two reasons to ask: never covered, or close enough to expiry that an
    // unattended run could outlive the grant. Approving always re-extends to
    // seven days from the decision.
    const needed = units.filter((unit) => {
      const grant = covered.get(specUnitKey(unit.item_id, unit.field));
      if (!grant) return true;
      return Date.parse(grant.expires_at) - this.now() < SPEC_RENEWAL_WINDOW_MS;
    });
    if (needed.length === 0) {
      const earliest = Math.min(
        ...units.map((unit) => Date.parse(covered.get(specUnitKey(unit.item_id, unit.field))!.expires_at)),
      );
      return {
        units,
        needed,
        revocationSnapshot,
        immediate: { approved: true, expires_at: new Date(earliest).toISOString() },
      };
    }
    return { units, needed, revocationSnapshot };
  }

  private async waitForDecision(parsed: ParsedSpecApproval, prepared: Prepared): Promise<SpecApprovalResult> {
    const timeoutMs = this.deps.approvalTimeoutMs;
    const deadline = this.now() + timeoutMs;
    this.deps.specs.recordRequest(parsed.request_id, parsed.spec, prepared.needed, deadline);

    // From here on every exit must settle the ledger row. A rendering or
    // Telegram-send failure means no card reached the Owner; leaving the row
    // pending would make `spec status` claim an ask that nobody can answer.
    let settled = false;
    try {
      const neededKeys = new Set(prepared.needed.map((unit) => specUnitKey(unit.item_id, unit.field)));
      const cardItems = parsed.items.map((item) => ({
        name: item.name,
        fields: item.fields.filter((field) => {
          const resolved = prepared.units.find((unit) => unit.item === item.name && unit.field === field)!;
          return neededKeys.has(specUnitKey(resolved.item_id, field));
        }),
      })).filter((item) => item.fields.length > 0);
      const card: SpecApprovalCard = {
        id: parsed.request_id,
        spec: parsed.spec,
        ...(parsed.reason ? { reason: parsed.reason } : {}),
        items: cardItems,
        expires_at: new Date(deadline).toISOString(),
      };
      this.log(
        `spec ${parsed.spec}: awaiting approval (${prepared.needed.length} units, request ${parsed.request_id})`,
      );
      const decision: SpecApprovalDecision = await this.deps.approver.requestSpecApproval(card, timeoutMs);
      if (!decision.approved) {
        this.deps.specs.settleRequest(
          parsed.request_id,
          decision.reason,
          new Date(this.now()).toISOString(),
        );
        settled = true;
        this.log(`spec ${parsed.spec}: ${decision.reason}`);
        return { approved: false, reason: decision.reason };
      }
      // A destructive Write may have advanced the generation while the card
      // was parked. Refuse the whole approval rather than authorize anything
      // from a snapshot whose Item/Field no longer exists.
      if (this.deps.grants && prepared.revocationSnapshot) {
        try {
          // Check every unit, not only the ones needing approval: a unit that
          // was pre-covered can be removed while the card is parked, and the
          // response's "earliest expiry" needs that grant to still exist.
          this.deps.grants.assertNotRevoked(prepared.revocationSnapshot, prepared.units);
        } catch (error) {
          if (error instanceof GrantRevokedDuringApprovalError) {
            throw new RequestError("条目在审批期间被删除", 409);
          }
          throw error;
        }
      }
      // Grant + ledger settle in one transaction: either the Owner sees a new
      // authorization and the request is closed as approved, or neither
      // happened. A half-written pair would leave approved and (after the
      // deadline) a false timeout/denied for the same unit.
      this.deps.specs.transaction(() => {
        this.deps.specs.save(
          parsed.spec,
          prepared.needed,
          parsed.request_id,
          decision.decided_by,
          decision.decided_at,
        );
        this.deps.specs.settleRequest(parsed.request_id, "approved", decision.decided_at);
      });
      settled = true;
      // The answer is when the request set as a whole stops being wholly
      // covered: the earliest expiry among every unit asked for, including
      // pre-covered ones.
      const live = this.deps.specs.findValid(parsed.spec, prepared.units);
      const earliest = Math.min(
        ...prepared.units.map((unit) => Date.parse(live.get(specUnitKey(unit.item_id, unit.field))!.expires_at)),
      );
      this.log(`spec ${parsed.spec}: approved by ${decision.decided_by ?? "?"} until ${new Date(earliest).toISOString()}`);
      return { approved: true, expires_at: new Date(earliest).toISOString() };
    } catch (error) {
      if (!settled) {
        try {
          // Not an Owner decision: a rendering/send/save failure is an
          // infrastructure outcome, so status treats the ask as never having
          // happened and older results keep standing.
          this.deps.specs.settleRequest(
            parsed.request_id,
            "error",
            new Date(this.now()).toISOString(),
          );
        } catch (settleError) {
          this.log(
            `spec ${parsed.spec}: could not settle failed request: ` +
            `${settleError instanceof Error ? settleError.message : String(settleError)}`,
          );
        }
      }
      throw error;
    }
  }

  /** GET /v1/spec-grants?spec=… — canonical validation, then the listing. */
  status(rawSpec: unknown): SpecGrantView {
    if (!isSpecReference(rawSpec)) throw new RequestError("spec must be lowercase owner/repo#N");
    const spec = assertSpecReference(rawSpec);
    return this.deps.specs.status(spec);
  }
}
