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
import type {
  ExecCallerContext,
  ExecContext,
  ExecGitContext,
  ExecScriptContext,
  ExecStdinCodeContext,
  RequestBody,
  RequestResult,
  ScriptGitStatus,
  SecretField,
  WireBinding,
  WireItemRequest,
} from "./types.ts";
import {
  ENV_NAME,
  EXEC_CONTEXT_LIMITS,
  isReservedSecretEnv,
  isSecretGrantTtl,
  MAX_ARGV_ENTRIES,
  MAX_ARGV_ENTRY_LENGTH,
  MAX_ITEMS_PER_REQUEST,
  MAX_REASON_LENGTH,
  MIN_REASON_LENGTH,
  SCRIPT_GIT_STATUSES,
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
const STDIN_SHELL_BINARIES = new Set(["sh", "bash", "zsh", "dash", "ksh", "fish"]);

/**
 * Strip transparent leading `env` wrappers from argv. Returns `null` when an
 * unrecognized `env` option (such as `-S`) is encountered so callers can fail
 * closed as inline/unauditable.
 */
function unwrapEnv(argv: string[]): string[] | null {
  let parts = argv;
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
        return null; // unknown env option (e.g. -S): unauditable
      } else {
        break; // first non-option word is the wrapped command
      }
    }
    if (index >= parts.length) return [];
    parts = parts.slice(index);
  }
  return parts;
}

const clusterHas = (flag: string, letters: string): boolean =>
  /^-[A-Za-z0-9]+$/.test(flag) && [...flag.slice(1)].some((letter) => letters.includes(letter));

/**
 * Scan interpreter options to determine if the invocation reads code from stdin
 * (e.g. `python3 -`, `bash -s`, `sh -`, `node -`, `perl -`, `ruby -`, `php -`).
 * Stops once a script target is reached so trailing script flags like
 * `python3 script.py --out -` do not trigger false positives.
 */
export function isStdinCodeCommand(argv: string[]): boolean {
  if (!Array.isArray(argv) || argv.length === 0) return false;
  const parts = unwrapEnv(argv);
  if (!parts || parts.length === 0) return false;
  const binary = (parts[0].split("/").pop() || "").toLowerCase();
  const args = parts.slice(1);

  if (STDIN_SHELL_BINARIES.has(binary)) {
    let i = 0;
    while (i < args.length) {
      const arg = args[i];
      if (arg === "--") {
        i++;
        break;
      }
      if (arg === "-") return true;
      if (clusterHas(arg, "s")) return true;
      if (arg === "-o" || arg === "+o") {
        i += 2;
        continue;
      }
      if (arg === "-c" || clusterHas(arg, "c")) return false;
      if (arg.startsWith("-") || arg.startsWith("+")) {
        i++;
        continue;
      }
      // First positional arg is the script file, not stdin.
      return false;
    }
    // After `--`, a `-` target still reads from stdin (and bare `sh` / `bash` with no script does too).
    if (i < args.length) return args[i] === "-";
    return true;
  }

  if (binary === "python" || binary === "python3") {
    const valueFlags = new Set(["-W", "-X", "-m", "-c", "--check-hash-based-pycs"]);
    for (let i = 0; i < args.length; i++) {
      const arg = args[i];
      if (arg === "--") {
        return args[i + 1] === "-";
      }
      if (arg === "-") return true;
      if (arg === "-m" || arg === "-c" || clusterHas(arg, "cm")) return false;
      if (valueFlags.has(arg)) {
        i++;
        continue;
      }
      if (arg.startsWith("-")) continue;
      // Positional script file reached; subsequent `-` belongs to the script.
      return false;
    }
    return false;
  }

  if (binary === "node" || binary === "bun" || binary === "deno") {
    const valueFlags = new Set([
      "-r", "--require", "--import", "--loader", "--conditions", "-C",
      "--env-file", "--preload", "--config", "-c", "--eval", "-e", "--print", "-p",
    ]);
    let start = 0;
    // `bun run -` / `deno run -` / `deno eval`
    if ((binary === "bun" || binary === "deno") && args[0] === "run") {
      start = 1;
    }
    for (let i = start; i < args.length; i++) {
      const arg = args[i];
      if (arg === "--") {
        return args[i + 1] === "-";
      }
      if (arg === "-") return true;
      if (valueFlags.has(arg)) {
        i++;
        continue;
      }
      if (arg.startsWith("-")) continue;
      return false;
    }
    return false;
  }

  if (binary === "perl" || binary === "ruby" || binary === "php") {
    const valueFlags = binary === "perl"
      ? new Set(["-I", "-M", "-m", "-e", "-E", "-x", "-C"])
      : binary === "ruby"
        ? new Set(["-I", "-r", "-C", "-E", "-e", "-K", "-F"])
        : new Set(["-c", "-d", "-B", "-R", "-F", "-E", "-r", "-z"]);
    for (let i = 0; i < args.length; i++) {
      const arg = args[i];
      if (arg === "--") {
        return args[i + 1] === "-";
      }
      if (arg === "-") return true;
      if (binary === "php" && arg === "-f") {
        return args[i + 1] === "-";
      }
      if (valueFlags.has(arg)) {
        i++;
        continue;
      }
      if (arg.startsWith("-")) continue;
      return false;
    }
    return false;
  }

  return false;
}

/**
 * Inline shell / interpreter code detection.
 *
 * These commands are fully visible in argv (or piped over stdin), so they are
 * not forbidden — forbidding them would just push agents into opaque temp
 * scripts. The price: they are covered only by a Grant's separate inline
 * permission, which the Owner grants explicitly from a card that says so
 * (ADR-0009). Detection is best-effort (the threat model is mistakes, not
 * malice): `env A=1 sh -c ...` is unwrapped and still detected, deliberate
 * evasion is out of scope.
 */
export function isInlineShellCommand(argv: string[]): boolean {
  if (!Array.isArray(argv) || argv.length === 0) return false;
  const parts = unwrapEnv(argv);
  if (parts === null) return true; // unknown env option (e.g. -S): unauditable, always approve
  if (parts.length === 0) return false;
  const binary = (parts[0].split("/").pop() || "").toLowerCase();
  const flags = parts.slice(1);
  // A short-option cluster (-cx, -we, -lc…) counts as eval when it contains
  // any of the given letters — combined forms must not slip past detection.
  if (SHELL_BINARIES.has(binary)) {
    if (flags.some((flag) => clusterHas(flag, "c"))) return true;
    return isStdinCodeCommand(parts);
  }
  if (binary === "python" || binary === "python3") {
    if (flags.some((flag) => clusterHas(flag, "c"))) return true;
    return isStdinCodeCommand(parts);
  }
  if (binary === "perl" || binary === "ruby") {
    if (flags.some((flag) => clusterHas(flag, "eE"))) return true;
    return isStdinCodeCommand(parts);
  }
  if (binary === "php") {
    if (flags.some((flag) => clusterHas(flag, "rR"))) return true;
    return isStdinCodeCommand(parts);
  }
  if (binary === "node" || binary === "bun" || binary === "deno") {
    if (
      flags.some((flag) =>
        clusterHas(flag, "ep") ||
        flag === "--eval" || flag.startsWith("--eval=") ||
        flag === "--print" || flag.startsWith("--print=")
      )
    ) {
      return true;
    }
    return isStdinCodeCommand(parts);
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

const SHA256_HEX = /^[0-9a-f]{64}$/;
const GIT_COMMIT_HEX = /^[0-9a-f]{7,64}$/i;
/** Text previews may contain tabs and newlines, but not NUL or other control chars. */
const PREVIEW_CONTROL_CHARS = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;

function assertPlainObject(value: unknown, field: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new RequestError(`${field} must be an object`);
  }
  return value as Record<string, unknown>;
}

function assertAllowedKeys(record: Record<string, unknown>, allowed: ReadonlySet<string>, field: string): void {
  for (const key of Object.keys(record)) {
    if (!allowed.has(key)) throw new RequestError(`${field} contains unknown field: ${key}`);
  }
}

function assertBoundedString(
  value: unknown,
  field: string,
  max: number,
  options: { allowWrap?: boolean; allowEmpty?: boolean } = {},
): string {
  if (typeof value !== "string") throw new RequestError(`${field} must be a string`);
  if (!options.allowEmpty && value.trim().length === 0) throw new RequestError(`${field} must not be empty`);
  if (value.length > max) throw new RequestError(`${field} too long`);
  const badChars = options.allowWrap ? PREVIEW_CONTROL_CHARS : /[\u0000-\u001f\u007f]/;
  if (badChars.test(value)) throw new RequestError(`${field} contains invalid control characters`);
  return value;
}

function assertNonNegativeInt(value: unknown, field: string, max: number): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0 || value > max) {
    throw new RequestError(`${field} invalid`);
  }
  return value;
}

const EXEC_CONTEXT_KEYS = new Set(["cwd", "script", "stdin_code", "caller", "git"]);
const SCRIPT_KEYS = new Set(["path", "resolved_path", "sha256", "bytes", "preview", "truncated", "git_status"]);
const STDIN_CODE_KEYS = new Set(["sha256", "bytes", "preview", "truncated"]);
const CALLER_KEYS = new Set(["hermes_profile", "cotree_tree", "cotree_run_id", "orca_bot", "parent_process"]);
const GIT_KEYS = new Set(["branch", "commit", "dirty", "repo_rel_cwd"]);

export function parseExecContext(value: unknown): ExecContext | undefined {
  if (value === undefined) return undefined;
  const record = assertPlainObject(value, "exec_context");
  assertAllowedKeys(record, EXEC_CONTEXT_KEYS, "exec_context");
  const out: ExecContext = {};

  if (record.cwd !== undefined) {
    out.cwd = assertBoundedString(record.cwd, "exec_context.cwd", EXEC_CONTEXT_LIMITS.MAX_PATH_LENGTH);
  }

  if (record.script !== undefined) {
    const s = assertPlainObject(record.script, "exec_context.script");
    assertAllowedKeys(s, SCRIPT_KEYS, "exec_context.script");
    const sha256 = assertBoundedString(s.sha256, "exec_context.script.sha256", 64);
    if (!SHA256_HEX.test(sha256)) throw new RequestError("exec_context.script.sha256 invalid");
    if (typeof s.truncated !== "boolean") throw new RequestError("exec_context.script.truncated must be boolean");
    if (typeof s.git_status !== "string" || !(SCRIPT_GIT_STATUSES as readonly string[]).includes(s.git_status)) {
      throw new RequestError("exec_context.script.git_status invalid");
    }
    const script: ExecScriptContext = {
      path: assertBoundedString(s.path, "exec_context.script.path", EXEC_CONTEXT_LIMITS.MAX_PATH_LENGTH),
      resolved_path: assertBoundedString(
        s.resolved_path,
        "exec_context.script.resolved_path",
        EXEC_CONTEXT_LIMITS.MAX_PATH_LENGTH,
      ),
      sha256,
      bytes: assertNonNegativeInt(s.bytes, "exec_context.script.bytes", EXEC_CONTEXT_LIMITS.MAX_SCRIPT_BYTES),
      preview: assertBoundedString(s.preview, "exec_context.script.preview", EXEC_CONTEXT_LIMITS.MAX_PREVIEW_CHARS, {
        allowWrap: true,
        allowEmpty: true,
      }),
      truncated: s.truncated,
      git_status: s.git_status as ScriptGitStatus,
    };
    out.script = script;
  }

  if (record.stdin_code !== undefined) {
    const sc = assertPlainObject(record.stdin_code, "exec_context.stdin_code");
    assertAllowedKeys(sc, STDIN_CODE_KEYS, "exec_context.stdin_code");
    const sha256 = assertBoundedString(sc.sha256, "exec_context.stdin_code.sha256", 64);
    if (!SHA256_HEX.test(sha256)) throw new RequestError("exec_context.stdin_code.sha256 invalid");
    if (typeof sc.truncated !== "boolean") throw new RequestError("exec_context.stdin_code.truncated must be boolean");
    const stdinCode: ExecStdinCodeContext = {
      sha256,
      bytes: assertNonNegativeInt(sc.bytes, "exec_context.stdin_code.bytes", EXEC_CONTEXT_LIMITS.MAX_STDIN_CODE_BYTES),
      preview: assertBoundedString(
        sc.preview,
        "exec_context.stdin_code.preview",
        EXEC_CONTEXT_LIMITS.MAX_PREVIEW_CHARS,
        { allowWrap: true, allowEmpty: true },
      ),
      truncated: sc.truncated,
    };
    out.stdin_code = stdinCode;
  }

  if (record.caller !== undefined) {
    const c = assertPlainObject(record.caller, "exec_context.caller");
    assertAllowedKeys(c, CALLER_KEYS, "exec_context.caller");
    const caller: ExecCallerContext = {};
    for (const key of CALLER_KEYS) {
      if (c[key] !== undefined) {
        caller[key as keyof ExecCallerContext] = assertBoundedString(
          c[key],
          `exec_context.caller.${key}`,
          EXEC_CONTEXT_LIMITS.MAX_CALLER_FIELD_LENGTH,
        );
      }
    }
    if (Object.keys(caller).length > 0) out.caller = caller;
  }

  if (record.git !== undefined) {
    const g = assertPlainObject(record.git, "exec_context.git");
    assertAllowedKeys(g, GIT_KEYS, "exec_context.git");
    const commit = assertBoundedString(g.commit, "exec_context.git.commit", EXEC_CONTEXT_LIMITS.MAX_GIT_COMMIT_LENGTH);
    if (!GIT_COMMIT_HEX.test(commit)) throw new RequestError("exec_context.git.commit invalid");
    if (typeof g.dirty !== "boolean") throw new RequestError("exec_context.git.dirty must be boolean");
    const git: ExecGitContext = {
      branch: assertBoundedString(g.branch, "exec_context.git.branch", EXEC_CONTEXT_LIMITS.MAX_GIT_BRANCH_LENGTH),
      commit,
      dirty: g.dirty,
      repo_rel_cwd: assertBoundedString(
        g.repo_rel_cwd,
        "exec_context.git.repo_rel_cwd",
        EXEC_CONTEXT_LIMITS.MAX_PATH_LENGTH,
      ),
    };
    out.git = git;
  }

  return Object.keys(out).length > 0 ? out : undefined;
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
  client_id?: string;
  exec_context?: ExecContext;
};

export function parseRequestBody(value: unknown): ParsedRequest {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new RequestError("request body invalid");
  const body = value as Partial<RequestBody> & Record<string, unknown>;
  const requestId = String(body.request_id ?? "").toLowerCase();
  if (!UUID.test(requestId)) throw new RequestError("request_id must be a UUID");
  const execContext = parseExecContext(body.exec_context);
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
    client_id: body.client_id === undefined ? undefined : assertShortText(body.client_id, "client_id", 128, true),
    ...(execContext ? { exec_context: execContext } : {}),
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
    const grantKeys = units.map((unit) => secretGrantKey(identity, unit));
    const cardItems: ApprovalCardItem[] = request.items.map((item) => ({
      name: item.name,
      description: resolvedByName.get(item.name)!.description || undefined,
      bindings: item.bindings,
    }));

    // Fast path. Inline code is covered only by inline permission; an
    // ordinary command by either kind (grantCoverageExpiry). A request is
    // covered by an exact-client row or an all-clients row; when both would
    // cover it, the one that lasts longer wins (pickCoveredGrant).
    const exactKeys = units.map((unit) => secretGrantKey(identity, unit));
    const active = this.deps.grants.findActiveForRequest(identity, units, inlineShell);
    const covered = units.map((_, index) => {
      const grant = active.get(exactKeys[index]);
      if (!grant) return null;
      const until = grantCoverageExpiry(grant, inlineShell, this.now());
      return until === null ? null : { grant, until };
    });
    if (covered.every((hit) => hit !== null)) {
      const hits = covered as Array<{ grant: SecretGrant; until: number }>;
      // The reuse window ends when the earliest unit expires — after that the
      // set no longer hits. A permanent unit contributes the sentinel.
      const expiresAtMs = Math.min(...hits.map((hit) => hit.until));
      const expiresAt = expiresAtMs === PERMANENT_COVERAGE_MS
        ? 0
        : new Date(expiresAtMs).toISOString();
      // The effective coverage window decides the TTL label: the earliest
      // expiring unit is the one that bounds this request.
      const ttl = hits
        .map((hit) => ({ until: hit.until, ttl: effectiveGrantTtl(hit.grant, inlineShell) }))
        .sort((a, b) => a.until - b.until)[0].ttl;
      const hitKeys = hits.map((hit) => hit.grant.grant_key);
      const sighting = this.deps.grants.recordSighting(identity, commandHash, hitKeys);
      if (!sighting.seen_before) {
        const card: SightingCard = {
          id: request.request_id,
          reason: request.reason,
          command: commandDisplay,
          inline_shell: inlineShell,
          // Offer "revoke only the inline part" whenever there is one to revoke,
          // even when this particular command was an ordinary one.
          inline_grant: hits.some((hit) => grantCoverageExpiry(hit.grant, true, this.now()) !== null),
          items: cardItems,
          repo: request.repo,
          host: request.host,
          user: request.user,
          agent: request.agent || undefined,
          client_name: client.name,
          expires_at: expiresAtMs === PERMANENT_COVERAGE_MS ? "永久" : new Date(expiresAtMs).toISOString(),
          grant_keys: hitKeys,
          ...(request.exec_context ? { exec_context: request.exec_context } : {}),
        };
        // Persist the revoke-button mapping BEFORE the notification goes
        // out, so the button resolves even across a broker restart.
        try {
          this.deps.grants.saveRevokeHandle(request.request_id, hitKeys);
        } catch (error) {
          this.log(`saving revoke handle failed: ${error instanceof Error ? error.message : String(error)}`);
        }
        // Fire and forget: a Sighting informs, it never gates delivery.
        void this.deps.approver.notifySighting(card).catch((error) => {
          this.log(`sighting notification failed: ${error instanceof Error ? error.message : String(error)}`);
        });
      }
      const envelope = await this.encryptForRequest(request, units);
      this.log(`request ${request.request_id}: fast path (${client.name} @ ${request.repo}${inlineShell ? ", inline shell" : ""})`);
      return {
        approved: true,
        ttl,
        expires_at: expiresAt,
        lease_id: hits[0].grant.approval_id,
        grant_reused: true,
        decided_by: hits[0].grant.decided_by,
        decided_at: hits[0].grant.decided_at,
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
      ...(request.exec_context ? { exec_context: request.exec_context } : {}),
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
