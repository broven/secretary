// Approver: the channel interface through which the Owner receives Approvals
// and revocations (see CONTEXT.md). One broker uses one Approver at a time.

import type { ApprovalTtl, ExecContext, WireBinding } from "./types.ts";
import type { EnvTtl } from "./envs/types.ts";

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
  /** Optional execution context snapshot forwarded from the CLI. */
  exec_context?: ExecContext;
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
  /** Optional execution context snapshot forwarded from the CLI. */
  exec_context?: ExecContext;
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

export interface Approver extends WriteApprover, EnvApprover {
  /**
   * Deliver the card and wait for the Owner's decision. Must resolve
   * `{approved:false, reason:"timeout"}` after timeoutMs (fail closed) and
   * must honor first-decision-wins.
   */
  requestApproval(card: ApprovalCard, timeoutMs: number): Promise<ApprovalDecision>;
  /** Best-effort: failures must be swallowed (log only) — a Sighting never blocks. */
  notifySighting(card: SightingCard): Promise<void>;
  /** Begin any background work (e.g. getUpdates long polling). */
  start(): void;
  stop(): void;
}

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

// ---------------------------------------------------------------------------
// Ephemeral capability-mounted environments (optional feature)
// ---------------------------------------------------------------------------

export type EnvCardCap = {
  name: string;
  kind: string;
  description?: string;
};

export type EnvApprovalCard = {
  id: string;
  env_id: string;
  mode: "open" | "grant";
  requested_ttl: EnvTtl;
  capabilities: EnvCardCap[];
  existing_capabilities?: string[];
  reason: string;
  repo: string;
  host: string;
  user: string;
  agent?: string;
  client_name: string;
  expires_at: string;
};

export type EnvApprovalDecision =
  | { approved: true; ttl: EnvTtl; decided_by?: string; decided_at: string }
  | { approved: false; reason: "denied" | "timeout" };

export type EnvStatusNote = {
  env_id: string;
  headline: string;
  capabilities: string[];
  expires_at?: string;
  client_name: string;
  repo: string;
  /** When true, render an inline kill button on the silent status card. */
  killable?: boolean;
};

export type EnvListEntry = {
  env_id: string;
  status: string;
  client_name: string;
  repo: string;
  reason: string;
  capabilities: Array<{ name: string; expires_at: string }>;
  expires_at?: string;
};

export interface EnvApprover {
  requestEnvApproval?(card: EnvApprovalCard, timeoutMs: number): Promise<EnvApprovalDecision>;
  notifyEnv?(note: EnvStatusNote): Promise<void>;
}
