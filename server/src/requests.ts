// Request orchestration: parse → inline-shell detection → vault resolution →
// Grant containment check → fast path or Approval path → Envelope → response.
// Ported from the Windmill request.ts reference minus all Windmill
// orchestration: parking is an in-memory Promise, timeout fails closed.

import type { Approver, ApprovalCard, ApprovalCardItem, SightingCard } from "./approver.ts";
import { encryptCredentialEnvelope, parseClientPublicKeyJwk } from "./envelope.ts";
import {
  commandFingerprint,
  grantCoverageExpiry,
  GrantRevokedDuringApprovalError,
  GrantStore,
  PERMANENT_COVERAGE_MS,
  secretGrantKey,
  type SecretGrant,
  type SecretGrantIdentity,
  type SecretGrantUnit,
} from "./grants.ts";
import {
  specSightingUnitKey,
  specUnitKey,
  type SpecGrant,
  type SpecGrantStore,
} from "./spec_grants.ts";
import type { RequestBody, RequestResult, SecretField, WireBinding, WireItemRequest } from "./types.ts";
import {
  ENV_NAME,
  isReservedSecretEnv,
  isSecretGrantTtl,
  MAX_ARGV_ENTRIES,
  MAX_ARGV_ENTRY_LENGTH,
  MAX_ITEMS_PER_REQUEST,
  isSpecReference,
  MAX_REASON_LENGTH,
  MIN_REASON_LENGTH,
  secretGrantTtlHours,
  UUID,
  type ApprovalTtl,
  type SecretGrantTtl,
} from "./types.ts";
import { isValidFieldName, valueKey, type ResolvedItem, type Vault } from "./vault.ts";

export const MAX_BINDINGS_PER_ITEM = 10;
/** Aligned with the grant store's 20-unit cap per save. */
export const MAX_UNITS_PER_REQUEST = 20;
/**
 * Ceiling for the serialized credential payload before envelope encryption.
 * The CLI refuses ciphertexts over 1 MiB; 1,000,000 plaintext bytes plus the
 * 16-byte GCM tag always fits under that.
 */
export const MAX_CREDENTIAL_PLAINTEXT_BYTES = 1_000_000;

export class RequestError extends Error {
  constructor(message: string, readonly status = 400) {
    super(message);
  }
}

/** Telegram messages have a hard length cap; long commands are truncated with the argv fingerprint appended. */
export const MAX_COMMAND_DISPLAY = 900;

const SHELL_BINARIES = new Set(["sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh"]);

/**
 * Inline shell / interpreter code detection.
 *
 * These commands are fully visible in argv, so they are not forbidden —
 * forbidding them would just push agents into opaque temp scripts. The price:
 * they are covered only by a Grant's separate inline permission, which the
 * Owner grants explicitly from a card that says so (ADR-0009). Detection is
 * best-effort (the threat model is mistakes, not malice): `env A=1 sh -c ...`
 * is unwrapped and still detected, deliberate evasion is out of scope.
 */
export function isInlineShellCommand(argv: string[]): boolean {
  if (!Array.isArray(argv) || argv.length === 0) return false;
  let parts = argv;
  // `env` is the most common transparent wrapper: strip it plus VAR=VAL
  // assignments and the env options we understand. Anything we cannot fully
  // parse (notably -S, which re-splits its argument into new words) is treated
  // as inline shell — fail closed on classification uncertainty rather than
  // let an evasion form create or reuse Grants.
  while (parts.length > 1 && (parts[0].split("/").pop() || "") === "env") {
    let index = 1;
    let optionsDone = false;
    while (index < parts.length && !optionsDone) {
      const part = parts[index];
      if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(part)) {
        index++;
      } else if (part === "--") {
        index++;
        optionsDone = true;
      } else if (part === "-i" || part === "--ignore-environment" || part === "-0" || part === "--null") {
        index++;
      } else if (part === "-u" || part === "-C") {
        index += 2; // option + its argument
      } else if (part.startsWith("--unset=") || part.startsWith("--chdir=")) {
        index++;
      } else if (part.startsWith("-")) {
        return true; // unknown env option (e.g. -S): unauditable, always approve
      } else {
        break; // first non-option word is the wrapped command
      }
    }
    if (index >= parts.length) return false;
    parts = parts.slice(index);
  }
  const binary = (parts[0].split("/").pop() || "").toLowerCase();
  const flags = parts.slice(1);
  // A short-option cluster (-cx, -we, -lc…) counts as eval when it contains
  // any of the given letters — combined forms must not slip past detection.
  const clusterHas = (flag: string, letters: string): boolean =>
    /^-[A-Za-z0-9]+$/.test(flag) && [...flag.slice(1)].some((letter) => letters.includes(letter));
  if (SHELL_BINARIES.has(binary)) return flags.some((flag) => clusterHas(flag, "c"));
  if (binary === "python" || binary === "python3") return flags.some((flag) => clusterHas(flag, "c"));
  if (binary === "perl" || binary === "ruby") return flags.some((flag) => clusterHas(flag, "eE"));
  if (binary === "php") return flags.some((flag) => clusterHas(flag, "rR"));
  if (binary === "node" || binary === "bun" || binary === "deno") {
    return flags.some((flag) =>
      clusterHas(flag, "ep") ||
      flag === "--eval" || flag.startsWith("--eval=") ||
      flag === "--print" || flag.startsWith("--print=")
    );
  }
  return false;
}

/** Full command on the approval card; over-long commands keep a verifiable fingerprint. */
export function formatCommandDisplay(argv: string[]): string {
  const rendered = argv
    .map((part) => (/^[A-Za-z0-9_@%+=:,./-]+$/.test(part) ? part : JSON.stringify(part)))
    .join(" ");
  if (rendered.length <= MAX_COMMAND_DISPLAY) return rendered;
  return `${rendered.slice(0, MAX_COMMAND_DISPLAY)}…（已截断；完整 argv sha256=${commandFingerprint(argv)}）`;
}

export function assertReason(value: unknown): string {
  const reason = String(value ?? "").trim().replace(/\s+/g, " ");
  if (reason.length < MIN_REASON_LENGTH) {
    throw new RequestError(`reason must be at least ${MIN_REASON_LENGTH} characters`);
  }
  if (reason.length > MAX_REASON_LENGTH) throw new RequestError("reason too long");
  return reason;
}

function assertShortText(value: unknown, field: string, max: number, required: boolean): string {
  const text = String(value ?? "").trim();
  if (required && !text) throw new RequestError(`${field} required`);
  if (text.length > max || /[\u0000-\u001f\u007f]/.test(text)) throw new RequestError(`${field} invalid`);
  return text;
}

export function parseCommandArgv(value: unknown): string[] {
  if (!Array.isArray(value) || value.length === 0 || value.length > MAX_ARGV_ENTRIES) {
    throw new RequestError("command_argv invalid");
  }
  return value.map((entry) => {
    if (typeof entry !== "string" || entry.length === 0 || entry.length > MAX_ARGV_ENTRY_LENGTH) {
      throw new RequestError("command_argv entry invalid");
    }
    return entry;
  });
}

export function parseItems(value: unknown): WireItemRequest[] {
  if (!Array.isArray(value) || value.length === 0 || value.length > MAX_ITEMS_PER_REQUEST) {
    throw new RequestError(`items must contain 1–${MAX_ITEMS_PER_REQUEST} entries`);
  }
  const seenNames = new Set<string>();
  const seenEnvs = new Set<string>();
  const parsed = value.map((raw) => {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new RequestError("item invalid");
    const item = raw as Record<string, unknown>;
    const name = assertShortText(item.name, "item name", 200, true);
    if (seenNames.has(name)) throw new RequestError(`duplicate item: ${name}`);
    seenNames.add(name);
    if (!Array.isArray(item.bindings) || item.bindings.length === 0 || item.bindings.length > MAX_BINDINGS_PER_ITEM) {
      throw new RequestError("item bindings invalid");
    }
    const seenFields = new Set<string>();
    const bindings: WireBinding[] = item.bindings.map((rawBinding) => {
      if (!rawBinding || typeof rawBinding !== "object") throw new RequestError("binding invalid");
      const binding = rawBinding as Record<string, unknown>;
      // "username", "password", or a custom field name of the login item.
      if (!isValidFieldName(binding.field)) {
        throw new RequestError("binding field invalid");
      }
      if (typeof binding.env !== "string" || binding.env.length > 128 || !ENV_NAME.test(binding.env)) {
        throw new RequestError("binding env invalid");
      }
      // The client already refuses reserved names; the server is the last line
      // that can hold this rule against callers bypassing the client.
      if (isReservedSecretEnv(binding.env)) throw new RequestError(`env name is reserved: ${binding.env}`);
      if (seenFields.has(binding.field)) throw new RequestError(`duplicate field in item ${name}`);
      seenFields.add(binding.field);
      if (seenEnvs.has(binding.env)) throw new RequestError(`duplicate env: ${binding.env}`);
      seenEnvs.add(binding.env);
      return { field: binding.field as SecretField, env: binding.env };
    });
    bindings.sort((a, b) => a.env.localeCompare(b.env));
    return { name, bindings };
  });
  // The grant store writes one row per (item, field) unit and caps a save at
  // 20 units; hold the same line here so approval never exceeds what can be
  // granted.
  if (seenEnvs.size > MAX_UNITS_PER_REQUEST) {
    throw new RequestError(`too many field bindings (max ${MAX_UNITS_PER_REQUEST})`);
  }
  return parsed;
}

export type ParsedRequest = {
  request_id: string;
  reason: string;
  repo: string;
  host: string;
  user: string;
  agent: string;
  command_argv: string[];
  items: WireItemRequest[];
  client_public_key_jwk: JsonWebKey;
  /** Canonical lowercase `owner/repo#N`, when the request names a spec. */
  spec?: string;
  client_id?: string;
};

export function parseRequestBody(value: unknown): ParsedRequest {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new RequestError("request body invalid");
  const body = value as Partial<RequestBody> & Record<string, unknown>;
  const requestId = String(body.request_id ?? "").toLowerCase();
  if (!UUID.test(requestId)) throw new RequestError("request_id must be a UUID");
  return {
    request_id: requestId,
    reason: assertReason(body.reason),
    repo: assertShortText(body.repo, "repo", 200, true),
    host: assertShortText(body.host, "host", 200, false),
    user: assertShortText(body.user, "user", 200, false),
    agent: assertShortText(body.agent, "agent", 200, false),
    command_argv: parseCommandArgv(body.command_argv),
    items: parseItems(body.items),
    client_public_key_jwk: parseClientPublicKeyJwk(body.client_public_key_jwk),
    // The Broker accepts only the canonical lowercase form; the CLI lowercases
    // user input. An invalid reference is a 400, never a silent drop.
    ...(body.spec === undefined
      ? {}
      : isSpecReference(body.spec)
        ? { spec: body.spec }
        : (() => { throw new RequestError("spec must be lowercase owner/repo#N"); })()),
    client_id: body.client_id === undefined ? undefined : assertShortText(body.client_id, "client_id", 128, true),
  };
}

export const ONCE_LEASE_MS = 5 * 60 * 1000;

/**
 * The TTL label the wire should carry for a covering row. A permanent
 * ordinary permission is reported as "permanent" even when a later finite
 * approval overwrote the row's `ttl` label — the label must follow what the
 * row actually covers, not the last decision that touched it (the CLI would
 * otherwise reject `{ttl:"1h", expires_at:0}` as an invalid lease).
 */
function effectiveGrantTtl(grant: SecretGrant, inline: boolean): SecretGrantTtl {
  return !inline && grant.permanent ? "permanent" : grant.ttl;
}

export function leaseExpiresAt(ttl: ApprovalTtl, now: number): string | 0 {
  if (ttl === "permanent") return 0;
  const ms = ttl === "once" ? ONCE_LEASE_MS : secretGrantTtlHours(ttl)! * 60 * 60 * 1000;
  return new Date(now + ms).toISOString();
}

export type AuthedClient = { client_id: string; name: string };

export type BrokerDeps = {
  vault: Vault;
  grants: GrantStore;
  /** Optional so tests of the Grant-only path need not stand up the store. */
  specs?: SpecGrantStore;
  approver: Approver;
  approvalTimeoutMs: number;
  now?: () => number;
  log?: (message: string) => void;
};

/** How long a settled request_id keeps answering duplicate deliveries. */
const COMPLETED_RESULT_TTL_MS = 10 * 60 * 1000;

export class RequestBroker {
  private readonly now: () => number;
  private readonly log: (message: string) => void;
  /** request_id (scoped by client) → in-flight or recently settled result. */
  private readonly inflight = new Map<string, { promise: Promise<RequestResult>; expiresAt: number | null }>();

  constructor(private readonly deps: BrokerDeps) {
    this.now = deps.now ?? Date.now;
    this.log = deps.log ?? ((message) => console.log(message));
  }

  /** Idempotent entry point: duplicate deliveries of one request_id share one execution. */
  handle(body: unknown, client: AuthedClient): Promise<RequestResult> {
    const parsed = parseRequestBody(body);
    if (parsed.client_id !== undefined && parsed.client_id !== client.client_id) {
      throw new RequestError("client_id does not match the presented token", 403);
    }
    const key = `${client.client_id}\0${parsed.request_id}`;
    const existing = this.inflight.get(key);
    if (existing && (existing.expiresAt === null || existing.expiresAt > this.now())) {
      return existing.promise;
    }
    const entry: { promise: Promise<RequestResult>; expiresAt: number | null } = {
      promise: this.execute(parsed, client).finally(() => {
        entry.expiresAt = this.now() + COMPLETED_RESULT_TTL_MS;
        this.sweepInflight();
      }),
      expiresAt: null,
    };
    this.inflight.set(key, entry);
    return entry.promise;
  }

  private sweepInflight(): void {
    const now = this.now();
    for (const [key, entry] of this.inflight) {
      if (entry.expiresAt !== null && entry.expiresAt <= now) this.inflight.delete(key);
    }
  }

  private async execute(request: ParsedRequest, client: AuthedClient): Promise<RequestResult> {
    const inlineShell = isInlineShellCommand(request.command_argv);
    const commandDisplay = formatCommandDisplay(request.command_argv);
    const commandHash = commandFingerprint(request.command_argv);

    let resolved: ResolvedItem[];
    try {
      resolved = await this.deps.vault.resolveByName(request.items.map((item) => item.name));
    } catch (error) {
      // Name-resolution failures are caller-visible: the message names items,
      // never values.
      throw error instanceof RequestError
        ? error
        : new RequestError(error instanceof Error ? error.message : String(error));
    }
    const resolvedByName = new Map(resolved.map((item) => [item.name, item]));
    for (const item of request.items) {
      const entry = resolvedByName.get(item.name)!;
      for (const binding of item.bindings) {
        if (!entry.fields.includes(binding.field)) {
          throw new RequestError(`item "${item.name}" has no ${binding.field} field`);
        }
      }
    }

    const identity: SecretGrantIdentity = {
      caller_id: client.name,
      client_id: client.client_id,
      repo: request.repo,
    };
    const units: SecretGrantUnit[] = request.items.flatMap((item) =>
      item.bindings.map((binding) => ({
        item_id: resolvedByName.get(item.name)!.item_id,
        field: binding.field,
      }))
    );
    // Bind any eventual Grant save to the Item/Field generations observed
    // immediately after vault resolution. A destructive Write can advance a
    // generation while this Request is parked for Approval.
    const revocationSnapshot = this.deps.grants.snapshotRevocations(units);
    const cardItems: ApprovalCardItem[] = request.items.map((item) => ({
      name: item.name,
      description: resolvedByName.get(item.name)!.description || undefined,
      bindings: item.bindings,
    }));
    const namesByItemId = new Map(
      request.items.map((item) => [resolvedByName.get(item.name)!.item_id, item.name]),
    );

    // Fast path. A Grant covers by exact client or all clients, and inline code
    // needs its inline expiry while an ordinary command may use either. A Spec
    // grant covers every Client and every repo, inline code included — the
    // union of both sources is the authorization set (ADR-0012).
    const exactKeys = units.map((unit) => secretGrantKey(identity, unit));
    const active = this.deps.grants.findActiveForRequest(identity, units, inlineShell);
    const specGrants: Map<string, SpecGrant> = request.spec && this.deps.specs
      ? this.deps.specs.findValid(request.spec, units.map((unit) => ({
        item_id: unit.item_id,
        item: namesByItemId.get(unit.item_id) ?? unit.item_id,
        field: unit.field,
      })))
      : new Map();
    type CoveredHit = {
      kind: "grant" | "spec";
      until: number;
      ttl: ApprovalTtl;
      approval_id: string;
      decided_by?: string;
      decided_at?: string;
      /** Feeds the Sighting key set; Grant rows use their real key. */
      sighting_key: string;
      grant?: SecretGrant;
    };
    const covered: Array<CoveredHit | null> = units.map((unit, index) => {
      const grant = active.get(exactKeys[index]);
      if (grant) {
        const until = grantCoverageExpiry(grant, inlineShell, this.now());
        if (until !== null) {
          return {
            kind: "grant",
            until,
            ttl: effectiveGrantTtl(grant, inlineShell),
            approval_id: grant.approval_id,
            decided_by: grant.decided_by,
            decided_at: grant.decided_at,
            sighting_key: grant.grant_key,
            grant,
          };
        }
      }
      const specGrant = request.spec ? specGrants.get(specUnitKey(unit.item_id, unit.field)) : undefined;
      if (specGrant && request.spec) {
        const until = Date.parse(specGrant.expires_at);
        if (until > this.now()) {
          return {
            kind: "spec",
            until,
            // A spec approval is a 7-day scope; it is never permanent.
            ttl: "7d",
            approval_id: specGrant.approval_id,
            decided_by: specGrant.decided_by,
            decided_at: specGrant.decided_at,
            sighting_key: specSightingUnitKey(request.spec, unit),
          };
        }
      }
      return null;
    });
    if (covered.every((hit) => hit !== null)) {
      const hits = covered as CoveredHit[];
      // The reuse window ends when the earliest unit expires — after that the
      // set no longer hits. A permanent unit contributes the sentinel.
      const expiresAtMs = Math.min(...hits.map((hit) => hit.until));
      const expiresAt = expiresAtMs === PERMANENT_COVERAGE_MS
        ? 0
        : new Date(expiresAtMs).toISOString();
      // The effective coverage window decides the TTL label: the earliest
      // expiring unit is the one that bounds this request.
      const ttl = [...hits].sort((a, b) => a.until - b.until)[0].ttl;
      const grantHits = hits.filter((hit) => hit.kind === "grant");
      const hitKeys = grantHits.map((hit) => hit.grant!.grant_key);
      // Mixed coverage: the revoke button only deletes Grant rows, so whenever
      // this request has both a Grant hit and units a spec grant covers, the
      // Owner must see what will still be authorized afterwards. Count a unit
      // even when its selected hit was the Grant: after revoking, the spec row
      // is what keeps the same request flying.
      const specCoveredUnits = request.spec
        ? units.filter((unit) => specGrants.has(specUnitKey(unit.item_id, unit.field)))
        : [];
      const specCoverage = request.spec && grantHits.length > 0 && specCoveredUnits.length > 0
        ? {
          spec: request.spec,
          units: specCoveredUnits.map((unit) => ({
            item: namesByItemId.get(unit.item_id) ?? unit.item_id,
            field: unit.field,
          })),
          expires_at: new Date(Math.min(
            ...specCoveredUnits.map((unit) =>
              Date.parse(specGrants.get(specUnitKey(unit.item_id, unit.field))!.expires_at)),
          )).toISOString(),
        }
        : undefined;
      const sighting = this.deps.grants.recordSighting(
        identity,
        commandHash,
        hits.map((hit) => hit.sighting_key),
      );
      if (!sighting.seen_before) {
        const card: SightingCard = {
          id: request.request_id,
          reason: request.reason,
          command: commandDisplay,
          inline_shell: inlineShell,
          // Offer "revoke only the inline part" whenever there is one to revoke,
          // even when this particular command was an ordinary one.
          inline_grant: grantHits.some((hit) => grantCoverageExpiry(hit.grant!, true, this.now()) !== null),
          items: cardItems,
          repo: request.repo,
          host: request.host,
          user: request.user,
          agent: request.agent || undefined,
          client_name: client.name,
          expires_at: expiresAtMs === PERMANENT_COVERAGE_MS ? "永久" : new Date(expiresAtMs).toISOString(),
          grant_keys: hitKeys,
          // Spec grants have no active revocation; a button that cannot revoke
          // anything is worse than none (ADR-0012).
          revocable: hitKeys.length > 0,
          ...(specCoverage ? { spec_coverage: specCoverage } : {}),
        };
        // Persist the revoke-button mapping BEFORE the notification goes
        // out, so the button resolves even across a broker restart.
        if (hitKeys.length > 0) {
          try {
            this.deps.grants.saveRevokeHandle(request.request_id, hitKeys);
          } catch (error) {
            this.log(`saving revoke handle failed: ${error instanceof Error ? error.message : String(error)}`);
          }
        }
        // Fire and forget: a Sighting informs, it never gates delivery.
        void this.deps.approver.notifySighting(card).catch((error) => {
          this.log(`sighting notification failed: ${error instanceof Error ? error.message : String(error)}`);
        });
      }
      const envelope = await this.encryptForRequest(request, units);
      this.log(
        `request ${request.request_id}: fast path (${client.name} @ ${request.repo}` +
        `${inlineShell ? ", inline shell" : ""}${specCoveredUnits.length > 0 ? `, spec grant ${request.spec}` : ""})`,
      );
      return {
        approved: true,
        ttl,
        expires_at: expiresAt,
        lease_id: hits[0].approval_id,
        grant_reused: true,
        decided_by: hits[0].decided_by,
        decided_at: hits[0].decided_at,
        credential_envelope: envelope,
      };
    }

    // Approval path: park in memory until decision or timeout (fail closed).
    const timeoutMs = this.deps.approvalTimeoutMs;
    const card: ApprovalCard = {
      id: request.request_id,
      reason: request.reason,
      command: commandDisplay,
      inline_shell: inlineShell,
      items: cardItems,
      repo: request.repo,
      host: request.host,
      user: request.user,
      agent: request.agent || undefined,
      client_name: client.name,
      expires_at: new Date(this.now() + timeoutMs).toISOString(),
      ...(request.spec ? { spec: request.spec } : {}),
    };
    this.log(`request ${request.request_id}: awaiting approval (${client.name} @ ${request.repo}${inlineShell ? ", inline shell" : ""})`);
    const decision = await this.deps.approver.requestApproval(card, timeoutMs);
    if (!decision.approved) {
      this.log(`request ${request.request_id}: ${decision.reason}`);
      return { approved: false, denied_reason: decision.reason };
    }

    // Inline: a TTL mints inline permission; anything else is "once" (this
    // run, nothing remembered) — never a wider fallback. Ordinary: always a
    // TTL, "once" is never offered there.
    let ttl: ApprovalTtl = isSecretGrantTtl(decision.ttl) ? decision.ttl : (inlineShell ? "once" : "1h");
    let expiresAt = leaseExpiresAt(ttl, this.now());
    if (ttl !== "once") {
      let saved;
      try {
        saved = this.deps.grants.save(
          identity,
          units,
          ttl,
          request.request_id,
          decision.decided_by,
          decision.decided_at,
          revocationSnapshot,
          { inline: inlineShell },
        );
      } catch (error) {
        if (error instanceof GrantRevokedDuringApprovalError) {
          throw new RequestError(error.message, 409);
        }
        throw error;
      }
      const coverageUntil = Math.min(...saved.map((grant) => grantCoverageExpiry(grant, inlineShell, this.now())!));
      expiresAt = coverageUntil === PERMANENT_COVERAGE_MS ? 0 : new Date(coverageUntil).toISOString();
      // A finite approval that lands on an already-permanent row keeps the
      // row permanent (never-shorten); say so on the wire too.
      if (!inlineShell && coverageUntil === PERMANENT_COVERAGE_MS) ttl = "permanent";
      // The command just reviewed on the card must be remembered, or the next
      // fast-path hit would immediately re-notify.
      this.deps.grants.recordSighting(identity, commandHash, exactKeys);
    }
    const envelope = await this.encryptForRequest(request, units);
    this.log(`request ${request.request_id}: approved ttl=${ttl} by ${decision.decided_by ?? "?"}`);
    return {
      approved: true,
      ttl,
      expires_at: expiresAt,
      lease_id: request.request_id,
      decided_by: decision.decided_by,
      decided_at: decision.decided_at,
      credential_envelope: envelope,
    };
  }

  private async encryptForRequest(request: ParsedRequest, units: SecretGrantUnit[]) {
    const values = await this.deps.vault.readValues(units);
    const credentials: Record<string, string> = {};
    // units was built by iterating items/bindings in this exact order.
    let unitIndex = 0;
    for (const item of request.items) {
      for (const binding of item.bindings) {
        const { item_id } = units[unitIndex++];
        const value = values.get(valueKey(item_id, binding.field));
        if (value === undefined) throw new Error("vault did not return a requested credential");
        credentials[binding.env] = value;
      }
    }
    // Keep the payload under what the CLI will accept to decrypt (fail closed
    // with a clear message instead of an opaque client-side rejection).
    if (new TextEncoder().encode(JSON.stringify(credentials)).length > MAX_CREDENTIAL_PLAINTEXT_BYTES) {
      throw new RequestError("credential payload too large for one request; split it", 500);
    }
    return encryptCredentialEnvelope(credentials, request.client_public_key_jwk, request.request_id);
  }
}

export type { ResolvedItem };
