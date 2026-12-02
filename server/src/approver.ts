// Approver: the channel interface through which the Owner receives Approvals
// and revocations (see CONTEXT.md). One broker uses one Approver at a time.

import type { ApprovalTtl, SecretField, WireBinding } from "./types.ts";

export type ApprovalCardItem = {
  name: string;
  description?: string;
  bindings: WireBinding[];
};

/** Display-safe context for one pending Approval. Never contains secret values or item ids. */
export type ApprovalCard = {
  /** Request id — used as the callback correlation id. */
  id: string;
  reason: string;
  /** Rendered argv (already truncated/fingerprinted by the caller). */
  command: string;
  inline_shell: boolean;
  items: ApprovalCardItem[];
  repo: string;
  host: string;
  user: string;
  agent?: string;
  client_name: string;
  /** When the pending approval times out, ISO timestamp (display only). */
  expires_at: string;
  /** Canonical spec reference the request named, if any (ADR-0012). */
  spec?: string;
};

export type ApprovalDecision =
  | { approved: true; ttl: ApprovalTtl; decided_by?: string; decided_at: string }
  | { approved: false; reason: "denied" | "timeout" };

/** Non-blocking Sighting notification with a revoke button. */
export type SightingCard = {
  id: string;
  reason: string;
  command: string;
  /** The command is inline code: the card must show all of it. */
  inline_shell: boolean;
  /** Some of these grants carry inline permission, so "revoke only that" is offered. */
  inline_grant: boolean;
  items: ApprovalCardItem[];
  repo: string;
  host: string;
  user: string;
  agent?: string;
  client_name: string;
  /** Grant expiry (the earliest unit), ISO timestamp. */
  expires_at: string;
  /** Grant rows the revoke button deletes. */
  grant_keys: string[];
  /**
   * False when every covering authorization is a Spec grant: spec grants have
   * no active revocation (ADR-0012), so the notification carries no buttons.
   * Absent means true (ordinary Grant rows back the Sighting).
   */
  revocable?: boolean;
  /**
   * Present only when an ordinary Grant and a spec grant both cover parts of
   * this Request. The revoke button deletes Grant rows; the spec authorization
   * survives it, and the Owner must be told (ADR-0012).
   */
  spec_coverage?: {
    spec: string;
    units: Array<{ item: string; field: string }>;
    /** Earliest spec expiry among the covered units, ISO. */
    expires_at: string;
  };
};

/** One entry of the Owner's grant listing: one approval as it stands now. */
export type GrantListEntry = {
  approval_id: string;
  repo: string;
  client_name: string;
  /** Item display names (best effort — falls back to the item id) with their Fields. */
  items: Array<{ name: string; fields: string[] }>;
  /** Earliest live ordinary expiry, ISO; absent when none is live. */
  expires_at?: string;
  /** Earliest live inline expiry, ISO; absent when none is live. */
  inline_expires_at?: string;
  /** At least one ordinary permission in this entry never expires. */
  permanent?: boolean;
};

export interface Approver extends WriteApprover {
  /**
   * Deliver the card and wait for the Owner's decision. Must resolve
   * `{approved:false, reason:"timeout"}` after timeoutMs (fail closed) and
   * must honor first-decision-wins.
   */
  requestApproval(card: ApprovalCard, timeoutMs: number): Promise<ApprovalDecision>;
  /**
   * Deliver a "approve this spec" card (7 days, exactly approve or deny) and
   * wait for the decision. Same timeout and first-decision-wins contract.
   */
  requestSpecApproval(card: SpecApprovalCard, timeoutMs: number): Promise<SpecApprovalDecision>;
  /** Best-effort: failures must be swallowed (log only) — a Sighting never blocks. */
  notifySighting(card: SightingCard): Promise<void>;
  /** Begin any background work (e.g. getUpdates long polling). */
  start(): void;
  stop(): void;
}

// ---------------------------------------------------------------------------
// Spec approval (CONTEXT.md "Spec grant", ADR-0012)
// ---------------------------------------------------------------------------

/** What a spec approval card asks the Owner to authorize for 7 days. */
export type SpecApprovalCard = {
  /** Request id — used only for correlation in logs. */
  id: string;
  /** Canonical lowercase `owner/repo#N`. */
  spec: string;
  reason?: string;
  items: Array<{ name: string; fields: SecretField[] }>;
  /** When the pending approval times out, ISO timestamp (display only). */
  expires_at: string;
};

export type SpecApprovalDecision =
  | { approved: true; decided_by?: string; decided_at: string }
  | { approved: false; reason: "denied" | "timeout" };

// ---------------------------------------------------------------------------
// Write path
// ---------------------------------------------------------------------------

/**
 * Which card to render. The Write Operation alone is not enough: what the Owner
 * needs to see depends on whether the thing being changed is a secret — a
 * Description diff can be shown in the clear, a Field value can only ever be a
 * Fingerprint (CONTEXT.md "Fingerprint").
 */
export type WriteCardKind =
  | "create_item"
  | "create_field"
  | "update_value"
  | "update_rename"
  | "update_description"
  | "update_how_to_get"
  | "remove_item"
  | "remove_field";

export type WriteCardLine = {
  label: string;
  value: string;
  /** True when the value is not a credential and may render as prose. */
  plain?: boolean;
};

/** Display-safe context for one pending Write Approval. Never carries a value. */
export type WriteCard = {
  /** Request id — the callback correlation id. */
  id: string;
  kind: WriteCardKind;
  item: string;
  reason: string;
  /** Decision-critical detail, rendered in full or the card fails closed. */
  lines: WriteCardLine[];
  /** Irreversibility and blast radius, rendered immediately above the buttons. */
  warnings: string[];
  repo: string;
  host: string;
  user: string;
  agent?: string;
  client_name: string;
  expires_at: string;
};

/**
 * A Write Approval carries no TTL choice: approving changes the vault once and
 * grants nothing (CONTEXT.md "Approval").
 */
export type WriteDecision =
  | { approved: true; decided_by?: string; decided_at: string }
  | { approved: false; reason: "denied" | "timeout" };

/**
 * Non-blocking record of something that happened to the vault without a
 * blocking Approval: an Entry Form write completing, or its link expiring
 * unused. Nothing may change the vault silently.
 */
export type WriteNote = {
  id: string;
  headline: string;
  lines: WriteCardLine[];
  repo: string;
  host: string;
  user: string;
  agent?: string;
  client_name: string;
};

export interface WriteApprover {
  /** Deliver the card and wait. Must fail closed on timeout, first decision wins. */
  requestWriteApproval(card: WriteCard, timeoutMs: number): Promise<WriteDecision>;
  /** Best-effort: failures must be swallowed (log only). */
  notifyWrite(note: WriteNote): Promise<void>;
}
