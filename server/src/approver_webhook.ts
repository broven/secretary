// WebhookApprover: external Approver channel that delivers approval/write
// cards and informational notifications as HMAC-SHA256-signed HTTP webhooks
// and parks pending requests in memory until decided via the broker's
// /v1/approver/* callback API or until timeout (fail closed).
//
// Security notes:
// - The webhook secret is never logged; errors report only HTTP status or
//   transport failure.
// - Cards never contain secret values by construction (see approver.ts).
// - Every callback decision is first-decision-wins; late or duplicate calls
//   return false / 409 without disturbing settled state.
// - Inline approvals reject "permanent" defensively, matching TelegramApprover
//   and ADR-0009/ADR-0011.

import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import type {
  ApprovalCard,
  ApprovalDecision,
  Approver,
  EnvApprovalCard,
  EnvApprovalDecision,
  EnvListEntry,
  EnvStatusNote,
  GrantListEntry,
  SightingCard,
  WriteCard,
  WriteDecision,
  WriteNote,
} from "./approver.ts";
import { isEnvTtl, type EnvTtl } from "./envs/types.ts";
import { isSecretGrantTtl, type ApprovalTtl } from "./types.ts";

export const WEBHOOK_SIGNATURE_HEADER = "X-Secretary-Signature";
export const WEBHOOK_TIMESTAMP_HEADER = "X-Secretary-Timestamp";
export const WEBHOOK_EVENT_HEADER = "X-Secretary-Event";

export type WebhookEventType =
  | "approval.requested"
  | "write.requested"
  | "sighting.notified"
  | "write.notified"
  | "env.requested"
  | "env.notified";

export type WebhookEventPayload =
  | { event: "approval.requested"; timestamp: string; card: ApprovalCard }
  | { event: "write.requested"; timestamp: string; card: WriteCard }
  | { event: "sighting.notified"; timestamp: string; card: SightingCard }
  | { event: "write.notified"; timestamp: string; note: WriteNote }
  | { event: "env.requested"; timestamp: string; card: EnvApprovalCard }
  | { event: "env.notified"; timestamp: string; note: EnvStatusNote };

export type WebhookApproverConfig = {
  webhookUrl: string;
  secret: string;
  /** Per-delivery HTTP timeout; defaults to 10s. */
  deliveryTimeoutMs?: number;
  /** Max delivery attempts for blocking approval/write cards; defaults to 3. */
  maxDeliveryAttempts?: number;
  /** Base retry delay in ms (linear backoff * attempt); defaults to 500ms. */
  retryDelayMs?: number;
};

export type WebhookApproverHooks = {
  /** Revoke all grants covered by a Sighting handle id. */
  onRevoke?: (sightingId: string) => number | null | Promise<number | null>;
  /** Withdraw only inline permission on a Sighting handle id. */
  onRevokeInline?: (sightingId: string) => number | null | Promise<number | null>;
  /** List live approvals/grants for external inspection. */
  listGrants?: () => Promise<GrantListEntry[]>;
  /** Revoke an approval (all or inline-only). */
  revokeApproval?: (approvalId: string, scope: "all" | "inline") => number | Promise<number>;
  /** List live ephemeral environments. */
  listEnvs?: () => EnvListEntry[] | Promise<EnvListEntry[]>;
  /** Kill/close a live ephemeral environment. */
  closeEnv?: (envId: string) => boolean | Promise<boolean>;
};

export type PendingApprovalView = {
  kind: "request";
  id: string;
  card: ApprovalCard;
  created_at: string;
  deadline_at: string;
};

export type PendingWriteView = {
  kind: "write";
  id: string;
  card: WriteCard;
  created_at: string;
  deadline_at: string;
};

export type PendingEnvView = {
  kind: "env";
  id: string;
  card: EnvApprovalCard;
  created_at: string;
  deadline_at: string;
};

export type PendingEntryView = PendingApprovalView | PendingWriteView | PendingEnvView;

export type DecideApprovalInput = {
  approved: boolean;
  ttl?: ApprovalTtl;
  decided_by?: string;
};

export type DecideWriteInput = {
  approved: boolean;
  decided_by?: string;
};

export type DecideEnvInput = {
  approved: boolean;
  ttl?: EnvTtl;
  decided_by?: string;
};

export type DecideOutcome =
  | { ok: true }
  | { ok: false; code: "not_found" | "invalid"; message: string };

type PendingApproval = {
  card: ApprovalCard;
  createdAt: string;
  deadlineAt: string;
  resolve: (decision: ApprovalDecision) => void;
  timer: ReturnType<typeof setTimeout>;
};

type PendingWrite = {
  card: WriteCard;
  createdAt: string;
  deadlineAt: string;
  resolve: (decision: WriteDecision) => void;
  timer: ReturnType<typeof setTimeout>;
};

type PendingEnv = {
  card: EnvApprovalCard;
  createdAt: string;
  deadlineAt: string;
  resolve: (decision: EnvApprovalDecision) => void;
  timer: ReturnType<typeof setTimeout>;
};

type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

const DEFAULT_DELIVERY_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_DELIVERY_ATTEMPTS = 3;
const DEFAULT_RETRY_DELAY_MS = 500;
const DECIDED_BY_MAX_LEN = 128;
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;

/** Sign `timestamp + "\n" + rawBody` with HMAC-SHA256. */
export function signWebhookPayload(secret: string, timestamp: string, rawBody: string): string {
  const digest = createHmac("sha256", secret)
    .update(timestamp, "utf8")
    .update("\n", "utf8")
    .update(rawBody, "utf8")
    .digest("hex");
  return `sha256=${digest}`;
}

/** Constant-time bearer secret check (SHA-256 normalized to fixed 32 bytes). */
export function webhookSecretMatches(expected: string, provided: string): boolean {
  if (!expected || !provided) return false;
  const a = createHash("sha256").update(expected, "utf8").digest();
  const b = createHash("sha256").update(provided, "utf8").digest();
  return timingSafeEqual(a, b);
}

function sanitizeDecidedBy(value: unknown): string | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > DECIDED_BY_MAX_LEN || CONTROL_CHARS.test(trimmed)) return undefined;
  return trimmed;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export class WebhookApprover implements Approver {
  private readonly webhookUrl: string;
  private readonly secret: string;
  private readonly deliveryTimeoutMs: number;
  private readonly maxDeliveryAttempts: number;
  private readonly retryDelayMs: number;
  private readonly hooks: WebhookApproverHooks;
  private readonly fetchImpl: FetchLike;
  private readonly now: () => number;
  private readonly log: (message: string) => void;
  private readonly pendingApprovals = new Map<string, PendingApproval>();
  private readonly pendingWrites = new Map<string, PendingWrite>();
  private readonly pendingEnvs = new Map<string, PendingEnv>();
  private stopped = false;

  constructor(
    config: WebhookApproverConfig,
    hooks: WebhookApproverHooks = {},
    deps: { fetchImpl?: FetchLike; now?: () => number; log?: (message: string) => void } = {},
  ) {
    this.webhookUrl = config.webhookUrl;
    this.secret = config.secret;
    this.deliveryTimeoutMs = config.deliveryTimeoutMs ?? DEFAULT_DELIVERY_TIMEOUT_MS;
    this.maxDeliveryAttempts = Math.max(1, config.maxDeliveryAttempts ?? DEFAULT_MAX_DELIVERY_ATTEMPTS);
    this.retryDelayMs = Math.max(0, config.retryDelayMs ?? DEFAULT_RETRY_DELAY_MS);
    this.hooks = hooks;
    this.fetchImpl = deps.fetchImpl ?? fetch;
    this.now = deps.now ?? Date.now;
    this.log = deps.log ?? ((message) => console.log(`[secretary] ${message}`));
  }

  start(): void {
    this.stopped = false;
    this.log(`webhook approver enabled (target=${this.webhookUrl})`);
  }

  stop(): void {
    this.stopped = true;
    for (const [id, entry] of this.pendingApprovals) {
      clearTimeout(entry.timer);
      this.pendingApprovals.delete(id);
      entry.resolve({ approved: false, reason: "timeout" });
    }
    for (const [id, entry] of this.pendingWrites) {
      clearTimeout(entry.timer);
      this.pendingWrites.delete(id);
      entry.resolve({ approved: false, reason: "timeout" });
    }
    for (const [id, entry] of this.pendingEnvs) {
      clearTimeout(entry.timer);
      this.pendingEnvs.delete(id);
      entry.resolve({ approved: false, reason: "timeout" });
    }
  }

  authenticateCallback(token: string | null): boolean {
    if (!token) return false;
    return webhookSecretMatches(this.secret, token);
  }

  listPending(): PendingEntryView[] {
    const out: PendingEntryView[] = [];
    for (const [id, entry] of this.pendingApprovals) {
      out.push({
        kind: "request",
        id,
        card: entry.card,
        created_at: entry.createdAt,
        deadline_at: entry.deadlineAt,
      });
    }
    for (const [id, entry] of this.pendingWrites) {
      out.push({
        kind: "write",
        id,
        card: entry.card,
        created_at: entry.createdAt,
        deadline_at: entry.deadlineAt,
      });
    }
    for (const [id, entry] of this.pendingEnvs) {
      out.push({
        kind: "env",
        id,
        card: entry.card,
        created_at: entry.createdAt,
        deadline_at: entry.deadlineAt,
      });
    }
    return out;
  }

  decideApproval(id: string, input: DecideApprovalInput): DecideOutcome {
    const entry = this.pendingApprovals.get(id);
    if (!entry) {
      return { ok: false, code: "not_found", message: "pending approval not found or already decided" };
    }
    if (typeof input.approved !== "boolean") {
      return { ok: false, code: "invalid", message: "approved must be a boolean" };
    }
    let decision: ApprovalDecision;
    if (!input.approved) {
      decision = { approved: false, reason: "denied" };
    } else {
      const ttl = input.ttl;
      if (entry.card.inline_shell) {
        if (ttl === "permanent") {
          return { ok: false, code: "invalid", message: "inline shell approvals cannot be permanent" };
        }
        if (ttl !== undefined && ttl !== "once" && !isSecretGrantTtl(ttl)) {
          return { ok: false, code: "invalid", message: "invalid ttl" };
        }
      } else {
        if (ttl === "once") {
          return { ok: false, code: "invalid", message: "ordinary approvals do not accept ttl='once'" };
        }
        if (ttl !== undefined && !isSecretGrantTtl(ttl)) {
          return { ok: false, code: "invalid", message: "invalid ttl" };
        }
      }
      const effectiveTtl: ApprovalTtl = ttl ?? (entry.card.inline_shell ? "once" : "1h");
      const decidedBy = sanitizeDecidedBy(input.decided_by);
      if (input.decided_by !== undefined && decidedBy === undefined) {
        return { ok: false, code: "invalid", message: "decided_by invalid" };
      }
      decision = {
        approved: true,
        ttl: effectiveTtl,
        decided_by: decidedBy,
        decided_at: new Date(this.now()).toISOString(),
      };
    }

    clearTimeout(entry.timer);
    this.pendingApprovals.delete(id);
    entry.resolve(decision);
    return { ok: true };
  }

  decideWrite(id: string, input: DecideWriteInput): DecideOutcome {
    const entry = this.pendingWrites.get(id);
    if (!entry) {
      return { ok: false, code: "not_found", message: "pending write not found or already decided" };
    }
    if (typeof input.approved !== "boolean") {
      return { ok: false, code: "invalid", message: "approved must be a boolean" };
    }
    let decision: WriteDecision;
    if (!input.approved) {
      decision = { approved: false, reason: "denied" };
    } else {
      const decidedBy = sanitizeDecidedBy(input.decided_by);
      if (input.decided_by !== undefined && decidedBy === undefined) {
        return { ok: false, code: "invalid", message: "decided_by invalid" };
      }
      decision = {
        approved: true,
        decided_by: decidedBy,
        decided_at: new Date(this.now()).toISOString(),
      };
    }

    clearTimeout(entry.timer);
    this.pendingWrites.delete(id);
    entry.resolve(decision);
    return { ok: true };
  }

  async listGrants(): Promise<GrantListEntry[]> {
    if (!this.hooks.listGrants) return [];
    return await this.hooks.listGrants();
  }

  async revokeByApproval(approvalId: string, scope: "all" | "inline"): Promise<number> {
    if (!this.hooks.revokeApproval) return 0;
    return await this.hooks.revokeApproval(approvalId, scope);
  }

  async revokeBySighting(sightingId: string, scope: "all" | "inline"): Promise<number | null> {
    const hook = scope === "inline" ? this.hooks.onRevokeInline : this.hooks.onRevoke;
    if (!hook) return null;
    return await hook(sightingId);
  }

  decideEnv(id: string, input: DecideEnvInput): DecideOutcome {
    const entry = this.pendingEnvs.get(id);
    if (!entry) {
      return { ok: false, code: "not_found", message: "pending env approval not found or already decided" };
    }
    if (typeof input.approved !== "boolean") {
      return { ok: false, code: "invalid", message: "approved must be a boolean" };
    }
    let decision: EnvApprovalDecision;
    if (!input.approved) {
      decision = { approved: false, reason: "denied" };
    } else {
      if (input.ttl !== undefined && !isEnvTtl(input.ttl)) {
        return { ok: false, code: "invalid", message: "invalid env ttl" };
      }
      const decidedBy = sanitizeDecidedBy(input.decided_by);
      if (input.decided_by !== undefined && decidedBy === undefined) {
        return { ok: false, code: "invalid", message: "decided_by invalid" };
      }
      decision = {
        approved: true,
        ttl: input.ttl ?? entry.card.requested_ttl,
        decided_by: decidedBy,
        decided_at: new Date(this.now()).toISOString(),
      };
    }
    clearTimeout(entry.timer);
    this.pendingEnvs.delete(id);
    entry.resolve(decision);
    return { ok: true };
  }

  async listEnvs(): Promise<EnvListEntry[]> {
    if (!this.hooks.listEnvs) return [];
    return await this.hooks.listEnvs();
  }

  async closeEnv(envId: string): Promise<boolean> {
    if (!this.hooks.closeEnv) return false;
    return await this.hooks.closeEnv(envId);
  }

  async requestApproval(card: ApprovalCard, timeoutMs: number): Promise<ApprovalDecision> {
    if (this.stopped) return { approved: false, reason: "timeout" };
    const createdAtMs = this.now();
    const createdAt = new Date(createdAtMs).toISOString();
    const deadlineAt = new Date(createdAtMs + timeoutMs).toISOString();

    return await new Promise<ApprovalDecision>((resolve) => {
      const timer = setTimeout(() => {
        if (!this.pendingApprovals.delete(card.id)) return;
        this.log(`webhook approval ${card.id}: timed out`);
        resolve({ approved: false, reason: "timeout" });
      }, timeoutMs);

      this.pendingApprovals.set(card.id, {
        card,
        createdAt,
        deadlineAt,
        resolve,
        timer,
      });

      void this.deliverWithRetry({
        event: "approval.requested",
        timestamp: createdAt,
        card,
      }).then((delivered) => {
        if (delivered) return;
        const stillPending = this.pendingApprovals.get(card.id);
        if (!stillPending) return;
        clearTimeout(stillPending.timer);
        this.pendingApprovals.delete(card.id);
        this.log(`webhook approval ${card.id}: delivery failed after retries — failing closed`);
        resolve({ approved: false, reason: "timeout" });
      });
    });
  }

  async requestWriteApproval(card: WriteCard, timeoutMs: number): Promise<WriteDecision> {
    if (this.stopped) return { approved: false, reason: "timeout" };
    const createdAtMs = this.now();
    const createdAt = new Date(createdAtMs).toISOString();
    const deadlineAt = new Date(createdAtMs + timeoutMs).toISOString();

    return await new Promise<WriteDecision>((resolve) => {
      const timer = setTimeout(() => {
        if (!this.pendingWrites.delete(card.id)) return;
        this.log(`webhook write approval ${card.id}: timed out`);
        resolve({ approved: false, reason: "timeout" });
      }, timeoutMs);

      this.pendingWrites.set(card.id, {
        card,
        createdAt,
        deadlineAt,
        resolve,
        timer,
      });

      void this.deliverWithRetry({
        event: "write.requested",
        timestamp: createdAt,
        card,
      }).then((delivered) => {
        if (delivered) return;
        const stillPending = this.pendingWrites.get(card.id);
        if (!stillPending) return;
        clearTimeout(stillPending.timer);
        this.pendingWrites.delete(card.id);
        this.log(`webhook write approval ${card.id}: delivery failed after retries — failing closed`);
        resolve({ approved: false, reason: "timeout" });
      });
    });
  }

  async notifySighting(card: SightingCard): Promise<void> {
    if (this.stopped) return;
    try {
      await this.deliverOnce({
        event: "sighting.notified",
        timestamp: new Date(this.now()).toISOString(),
        card,
      });
    } catch (error) {
      this.log(`webhook sighting ${card.id} failed (ignored): ${errorMessage(error)}`);
    }
  }

  async notifyWrite(note: WriteNote): Promise<void> {
    if (this.stopped) return;
    try {
      await this.deliverOnce({
        event: "write.notified",
        timestamp: new Date(this.now()).toISOString(),
        note,
      });
    } catch (error) {
      this.log(`webhook write note ${note.id} failed (ignored): ${errorMessage(error)}`);
    }
  }

  async requestEnvApproval(card: EnvApprovalCard, timeoutMs: number): Promise<EnvApprovalDecision> {
    if (this.stopped) return { approved: false, reason: "timeout" };
    const createdAtMs = this.now();
    const createdAt = new Date(createdAtMs).toISOString();
    const deadlineAt = new Date(createdAtMs + timeoutMs).toISOString();

    return await new Promise<EnvApprovalDecision>((resolve) => {
      const timer = setTimeout(() => {
        if (!this.pendingEnvs.delete(card.id)) return;
        this.log(`webhook env approval ${card.id}: timed out`);
        resolve({ approved: false, reason: "timeout" });
      }, timeoutMs);

      this.pendingEnvs.set(card.id, {
        card,
        createdAt,
        deadlineAt,
        resolve,
        timer,
      });

      void this.deliverWithRetry({
        event: "env.requested",
        timestamp: createdAt,
        card,
      }).then((delivered) => {
        if (delivered) return;
        const stillPending = this.pendingEnvs.get(card.id);
        if (!stillPending) return;
        clearTimeout(stillPending.timer);
        this.pendingEnvs.delete(card.id);
        this.log(`webhook env approval ${card.id}: delivery failed after retries — failing closed`);
        resolve({ approved: false, reason: "timeout" });
      });
    });
  }

  async notifyEnv(note: EnvStatusNote): Promise<void> {
    if (this.stopped) return;
    try {
      await this.deliverOnce({
        event: "env.notified",
        timestamp: new Date(this.now()).toISOString(),
        note,
      });
    } catch (error) {
      this.log(`webhook env note ${note.env_id} failed (ignored): ${errorMessage(error)}`);
    }
  }

  private async deliverWithRetry(payload: WebhookEventPayload): Promise<boolean> {
    for (let attempt = 1; attempt <= this.maxDeliveryAttempts; attempt++) {
      if (this.stopped) return false;
      try {
        await this.deliverOnce(payload);
        return true;
      } catch (error) {
        this.log(
          `webhook delivery failed (event=${payload.event}, attempt=${attempt}/${this.maxDeliveryAttempts}): ${errorMessage(error)}`,
        );
        if (attempt < this.maxDeliveryAttempts && this.retryDelayMs > 0) {
          await new Promise((r) => setTimeout(r, this.retryDelayMs * attempt));
        }
      }
    }
    return false;
  }

  private async deliverOnce(payload: WebhookEventPayload): Promise<void> {
    const rawBody = JSON.stringify(payload);
    const timestamp = String(Math.floor(this.now() / 1000));
    const signature = signWebhookPayload(this.secret, timestamp, rawBody);
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.deliveryTimeoutMs);
    try {
      const response = await this.fetchImpl(this.webhookUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [WEBHOOK_EVENT_HEADER]: payload.event,
          [WEBHOOK_TIMESTAMP_HEADER]: timestamp,
          [WEBHOOK_SIGNATURE_HEADER]: signature,
        },
        body: rawBody,
        signal: controller.signal,
      });
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }
    } finally {
      clearTimeout(timeout);
    }
  }
}
