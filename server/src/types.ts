// Wire contract between the secretary CLI and the broker, plus shared
// validation constants. cli/src/secretary.ts mirrors these types — change both
// sides together.

import type { SecretField } from "./vault.ts";

export type { SecretField };

/**
 * Grant TTL choices; "once" is the inline-shell-only "this run, no grant" pass.
 *
 * "permanent" stores the sentinel `expires_at = 0` instead of a timestamp. It
 * is written by the Owner's Repo Grants page, by the admin CLI, and — for one
 * Client's ordinary permission only — by the "永久" button on an ordinary
 * approval card; inline cards never offer it (ADR-0009, ADR-0011).
 */
export type SecretGrantTtl = "1h" | "8h" | "7d" | "30d" | "permanent";
export type ApprovalTtl = SecretGrantTtl | "once";

export const SECRET_GRANT_TTLS: readonly SecretGrantTtl[] = ["1h", "8h", "7d", "30d", "permanent"];
const TTL_HOURS: Readonly<Record<Exclude<SecretGrantTtl, "permanent">, number>> =
  { "1h": 1, "8h": 8, "7d": 168, "30d": 720 };

export function isSecretGrantTtl(value: unknown): value is SecretGrantTtl {
  return typeof value === "string" && (SECRET_GRANT_TTLS as readonly string[]).includes(value);
}

/** Hours a finite TTL covers; null for the permanent sentinel. */
export function secretGrantTtlHours(ttl: SecretGrantTtl): number | null {
  return ttl === "permanent" ? null : TTL_HOURS[ttl];
}

export type WireBinding = { field: SecretField; env: string };
export type WireItemRequest = { name: string; bindings: WireBinding[] };

/** POST /v1/requests body. */
export type RequestBody = {
  /** Client-generated UUID: idempotency key and Envelope AAD binding. */
  request_id: string;
  reason: string;
  repo: string;
  host: string;
  user: string;
  agent?: string;
  /** Full argv — approval display, command fingerprint, inline-shell detection. */
  command_argv: string[];
  items: WireItemRequest[];
  client_public_key_jwk: JsonWebKey;
  /** Optional canonical spec reference (`owner/repo#N`); see ADR-0012. */
  spec?: string;
  /** Optional cross-check; must match the client the bearer token maps to. */
  client_id?: string;
};

export type CredentialEnvelope = {
  version: 1;
  algorithm: "P256-HKDF-SHA256+A256GCM";
  server_public_key: JsonWebKey;
  salt: string;
  iv: string;
  ciphertext: string;
};

/** POST /v1/requests response body (200). Errors are non-2xx `{ "error": string }`. */
export type RequestResult =
  | {
    approved: true;
    ttl: ApprovalTtl;
    /** ISO timestamp, or the `0` sentinel when the covering Grant is permanent. */
    expires_at: string | 0;
    lease_id: string;
    grant_reused?: boolean;
    decided_by?: string;
    decided_at?: string;
    credential_envelope: CredentialEnvelope;
  }
  | { approved: false; denied_reason: "denied" | "timeout" };

/** GET /v1/catalog response body. */
export type CatalogResponse = {
  items: Array<{ name: string; description: string; fields: SecretField[] }>;
};

export const MIN_REASON_LENGTH = 10;
export const MAX_REASON_LENGTH = 2000;
export const MAX_ITEMS_PER_REQUEST = 10;
export const MAX_ARGV_ENTRIES = 200;
export const MAX_ARGV_ENTRY_LENGTH = 4096;

export const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

// ---------------------------------------------------------------------------
// Spec grants (CONTEXT.md "Spec grant", ADR-0012)
// ---------------------------------------------------------------------------

/**
 * A spec reference: lowercase `owner/repo#N`. The CLI lowercases user input
 * before validating; the Broker accepts only this canonical form, because two
 * spellings of one spec must never become two authorization scopes.
 *
 * The spec is self-reported by the Client and therefore forgeable — the same
 * trust level as `repo` (ADR-0012).
 */
export const SPEC_REFERENCE = /^[a-z0-9][a-z0-9_.-]*\/[a-z0-9][a-z0-9_.-]*#[1-9][0-9]*$/;

export function isSpecReference(value: unknown): value is string {
  return typeof value === "string" && SPEC_REFERENCE.test(value);
}

/** A spec approval always lasts exactly this long, never longer. */
export const SPEC_GRANT_TTL_MS = 7 * 24 * 60 * 60 * 1000;

export type SpecApprovalItem = { name: string; fields: SecretField[] };

/** POST /v1/spec-approvals body. */
export type SpecApprovalBody = {
  request_id: string;
  /** Canonical lowercase `owner/repo#N`. */
  spec: string;
  reason?: string;
  items: SpecApprovalItem[];
};

export type SpecApprovalResult =
  | { approved: true; expires_at: string }
  | { approved: false; reason: "denied" | "timeout" };

/** GET /v1/spec-grants?spec=… response body. */
export type SpecGrantView = {
  spec: string;
  approved: Array<{ item: string; field: SecretField; expires_at: string; remaining_seconds: number }>;
  pending: Array<{ item: string; field: SecretField; request_id: string; deadline: string }>;
  denied: Array<{ item: string; field: SecretField; decided_at: string }>;
};


// Env names the CLI refuses as aliases and the broker refuses again server-side:
// once env names left the grant scope, the server became the last place that can
// hold this line.
export const RESERVED_ENV = new Set([
  "PATH", "HOME", "SHELL", "USER", "LOGNAME", "PWD", "OLDPWD", "TMPDIR",
  "NODE_OPTIONS", "BUN_OPTIONS", "BITWARDENCLI_APPDATA_DIR",
]);
export const RESERVED_ENV_PREFIXES = [
  "SECRETARY_", "WMILL_", "FNOX_", "SENV_", "BW_", "MISE_", "APPROVED_SECRET_",
];
export const ENV_NAME = /^[A-Z][A-Z0-9_]*$/;

export function isReservedSecretEnv(name: string): boolean {
  return RESERVED_ENV.has(name) || RESERVED_ENV_PREFIXES.some((prefix) => name.startsWith(prefix));
}

// ---------------------------------------------------------------------------
// Write path (CONTEXT.md "Write Request" / "Write Operation" / "Field Source")
// ---------------------------------------------------------------------------

export type WriteOperation = "create" | "update" | "remove";

/** Where a Field's value comes from. "owner" is confined to create (ADR-0004). */
export type WriteFieldSource = "inline" | "owner";
export type WireWriteField = { name: SecretField; source: WriteFieldSource };

/** POST /v1/writes body. Inline values live in `values`, never in the field list. */
export type WriteRequestBody = {
  request_id: string;
  operation: WriteOperation;
  /** Item name, matched exactly. */
  item: string;
  reason: string;
  repo: string;
  host: string;
  user: string;
  agent?: string;
  client_id?: string;
  /**
   * create: present iff the caller intends a NEW Item, and then required —
   * its presence is what distinguishes "make item X" from "add a field to the
   * existing item X". update: the Item's new Description.
   */
  description?: string;
  /** update only: the Item's new name. */
  rename?: string;
  /** create: Fields to add. update: Fields whose value changes. */
  fields?: WireWriteField[];
  /** Values for every field whose source is "inline". Never logged or echoed. */
  values?: Record<string, string>;
  /** remove only: the Field to drop; absent means the whole Item. */
  field?: SecretField;
};

export type WriteResult =
  /** The vault changed. */
  | { status: "applied"; operation: WriteOperation; item: string; detail: string }
  /** The vault already held the requested state; the Owner was not disturbed. */
  | { status: "unchanged"; operation: WriteOperation; item: string; detail: string }
  /** Owner-supplied values are outstanding; the Entry Form link completes it. */
  | { status: "pending_entry"; entry_path: string; expires_at: string; fields: SecretField[] }
  | { status: "rejected"; reason: "denied" | "timeout" };

export const MAX_WRITE_FIELDS = 20;
export const MAX_FIELD_VALUE_LENGTH = 65_536;
export const MAX_ITEM_NAME_LENGTH = 500;
export const MAX_DESCRIPTION_LENGTH = 1_000;
export const MIN_DESCRIPTION_LENGTH = 10;

export const WRITE_OPERATIONS: readonly WriteOperation[] = ["create", "update", "remove"];

export function isWriteOperation(value: unknown): value is WriteOperation {
  return typeof value === "string" && (WRITE_OPERATIONS as readonly string[]).includes(value);
}
