// Broker configuration. Everything comes from the environment; every env that
// carries a secret also accepts a `_FILE` variant pointing at a file whose
// contents (minus one trailing newline) are the value (docker secrets are the
// documented default).

import { readFileSync } from "node:fs";

export type ApproverMode = "telegram" | "webhook";

export type BrokerConfig = {
  vault_url: string;
  /**
   * Where newly created Items are placed (CONTEXT.md "Vault placement").
   * null means the vault account's personal space, which is invisible to
   * every other account — that is a legitimate choice for a single-account
   * deployment and the reason the pair is optional.
   */
  vault_placement: { organization_id: string; collection_id: string } | null;
  bw_clientid: string;
  bw_clientsecret: string;
  bw_email: string;
  bw_password: string;
  approver_mode: ApproverMode;
  telegram_bot_token: string;
  telegram_chat_id: string;
  telegram_allowed_user_ids: number[];
  approver_webhook_url: string;
  approver_webhook_secret: string;
  approval_timeout_s: number;
  /** How long an Entry Form link stays usable. The link IS the capability
   * (ADR-0004), so this window is the main thing bounding a leaked one. */
  approval_cards: number;
  entry_ttl_s: number;
  /**
   * Fixed token that unlocks the Owner's Repo Grants page. Empty disables the
   * page entirely (404) — the safest default. Supports the `_FILE` convention.
   * At least 32 characters (`openssl rand -hex 32`).
   *
   * Online guessing is soft-limited: ten failed authentications in a minute
   * put new logins on 429 until the window slides. An existing session cookie
   * bypasses the limiter, so an attacker can briefly block a new login — never
   * the Owner's open page.
   */
  grant_page_token: string;
  /**
   * External base URL used to link the Repo Grants page from `/grants`
   * (e.g. `https://infra.tailaa7c2.ts.net:8787`). Empty means no link is sent.
   */
  public_base_url: string;
  sync_max_age_s: number;
  db_path: string;
  listen_addr: { hostname: string; port: number };
  dev_auto_approve: boolean;
  /** Optional path to YAML/JSON config enabling ephemeral capability envs. */
  env_config_file?: string;
};

// The total window a Request stays parked, across every card the Owner is sent
// (ADR-0006). It is deliberately far longer than any agent will wait: the CLI
// gives up early and tells its caller to re-run, while the Owner keeps a live
// card in the chat.
export const DEFAULT_APPROVAL_TIMEOUT_S = 1500;
export const MAX_APPROVAL_TIMEOUT_S = 3600;
/** How many cards that window is split into; each replaces the one before it. */
export const DEFAULT_APPROVAL_CARDS = 5;
export const MAX_APPROVAL_CARDS = 20;
export const DEFAULT_SYNC_MAX_AGE_S = 60;
/** A fixed page token is a password; below this it is guessable. */
export const MIN_GRANT_PAGE_TOKEN_LENGTH = 32;
/** Shared secret for signing webhook deliveries and authenticating callbacks. */
export const MIN_WEBHOOK_SECRET_LENGTH = 32;
// The Owner routinely follows an Item's How-to-get to a console, generates the
// credential, and only then fills the form (ADR-0007).
export const DEFAULT_ENTRY_TTL_S = 1800;
export const MAX_ENTRY_TTL_S = 3600;

export type Env = Record<string, string | undefined>;

/**
 * Read `NAME` verbatim, or the contents of the file named by `NAME_FILE` with
 * exactly one trailing newline stripped (the editor/echo artifact) — secrets
 * may legitimately contain leading/trailing whitespace, so no trim().
 * Setting both is a configuration error — silently preferring one would make
 * a stale plain-env value shadow the mounted secret (or vice versa).
 */
export function readSecretEnv(
  env: Env,
  name: string,
  readFile: (path: string) => string = (path) => readFileSync(path, "utf8"),
): string {
  const direct = env[name];
  const filePath = env[`${name}_FILE`];
  if (direct !== undefined && filePath !== undefined) {
    throw new Error(`Both ${name} and ${name}_FILE are set; configure exactly one`);
  }
  if (filePath !== undefined) {
    let value: string;
    try {
      value = readFile(filePath);
    } catch (error) {
      throw new Error(`Cannot read ${name}_FILE (${filePath}): ${error instanceof Error ? error.message : String(error)}`);
    }
    return value.replace(/\r?\n$/, "");
  }
  return direct ?? "";
}

function requireValue(value: string, name: string): string {
  if (!value) throw new Error(`Missing required configuration: ${name}`);
  return value;
}

export function parseListenAddr(value: string): { hostname: string; port: number } {
  const raw = value.trim() || "0.0.0.0:8787";
  const separator = raw.lastIndexOf(":");
  if (separator < 0) throw new Error(`LISTEN_ADDR must be host:port, got: ${raw}`);
  const hostname = raw.slice(0, separator) || "0.0.0.0";
  const port = Number(raw.slice(separator + 1));
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`LISTEN_ADDR port invalid: ${raw}`);
  }
  return { hostname, port };
}

export function parseAllowedUserIds(value: string): number[] {
  const ids = value
    .split(",")
    .map((entry) => entry.trim())
    .filter(Boolean)
    .map((entry) => {
      const id = Number(entry);
      if (!Number.isInteger(id) || id <= 0) throw new Error(`TELEGRAM_ALLOWED_USER_IDS entry invalid: ${entry}`);
      return id;
    });
  return [...new Set(ids)];
}

function parseBoundedInt(value: string, name: string, fallback: number, min: number, max: number): number {
  if (!value) return fallback;
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < min || parsed > max) {
    throw new Error(`${name} must be an integer in [${min}, ${max}], got: ${value}`);
  }
  return parsed;
}

const VAULT_ID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

/**
 * Resolve the Organization / Collection every new Item goes into.
 *
 * Both or neither: a placement missing one half cannot be applied, and
 * silently falling back to the personal space would recreate exactly the bug
 * this exists to prevent — Items that only the automation account can see.
 */
export function parseVaultPlacement(
  env: Env,
): { organization_id: string; collection_id: string } | null {
  const organizationId = (env.VAULT_ORG_ID ?? "").trim();
  const collectionId = (env.VAULT_COLLECTION_ID ?? "").trim();
  if (!organizationId && !collectionId) return null;
  if (!organizationId || !collectionId) {
    throw new Error("VAULT_ORG_ID and VAULT_COLLECTION_ID must be set together (or neither)");
  }
  if (!VAULT_ID.test(organizationId)) throw new Error(`VAULT_ORG_ID invalid: ${organizationId}`);
  if (!VAULT_ID.test(collectionId)) throw new Error(`VAULT_COLLECTION_ID invalid: ${collectionId}`);
  return { organization_id: organizationId, collection_id: collectionId };
}

/**
 * The Broker's Own external base URL, used only to build links the Owner
 * receives (`/grants` → Repo Grants page). Empty means "not configured": the
 * link is omitted rather than guessed. A query, fragment, credentials, or a
 * non-http(s) scheme in a base URL would make the built link wrong or leak
 * something, so all are refused.
 */
export function parsePublicBaseUrl(value: string): string {
  const raw = String(value ?? "").trim().replace(/\/+$/, "");
  if (!raw) return "";
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error(`PUBLIC_BASE_URL invalid: ${raw}`);
  }
  if ((url.protocol !== "https:" && url.protocol !== "http:") || url.username || url.password || url.search || url.hash) {
    throw new Error("PUBLIC_BASE_URL must be a bare http(s) origin without credentials, query, or fragment");
  }
  // The Repo Grants page is mounted at the root (GRANT_PAGE_PATH), so a path
  // prefix here would produce a link the Broker never serves. Only an origin
  // is accepted; operators who terminate TLS under a path prefix cannot use
  // the built-in link.
  if (url.pathname !== "/") {
    throw new Error("PUBLIC_BASE_URL must be an origin only (scheme://host[:port]); path prefixes are not supported");
  }
  return url.origin;
}

export function parseVaultUrl(value: string): string {
  const raw = requireValue(value, "VAULT_URL").replace(/\/+$/, "");
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error(`VAULT_URL invalid: ${raw}`);
  }
  // http is allowed for compose-internal vaultwarden; credentials/query never are.
  if ((url.protocol !== "https:" && url.protocol !== "http:") || url.username || url.password || url.search || url.hash) {
    throw new Error("VAULT_URL must be a bare http(s) URL without credentials or query");
  }
  return url.toString().replace(/\/$/, "");
}

export function parseApproverMode(value: string): ApproverMode {
  const raw = String(value ?? "").trim().toLowerCase();
  if (!raw || raw === "telegram") return "telegram";
  if (raw === "webhook") return "webhook";
  throw new Error(`APPROVER_MODE must be "telegram" or "webhook", got: ${value}`);
}

export function parseApproverWebhookUrl(value: string): string {
  const raw = requireValue(String(value ?? "").trim(), "APPROVER_WEBHOOK_URL");
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error(`APPROVER_WEBHOOK_URL invalid: ${raw}`);
  }
  if ((url.protocol !== "https:" && url.protocol !== "http:") || url.username || url.password || url.hash) {
    throw new Error("APPROVER_WEBHOOK_URL must be an http(s) URL without credentials or fragment");
  }
  return url.toString();
}

export function loadConfig(env: Env = process.env): BrokerConfig {
  const devAutoApprove = env.SECRETARY_DEV_AUTO_APPROVE === "1" && env.NODE_ENV !== "production";
  const approverMode = parseApproverMode(env.APPROVER_MODE ?? "");
  const grantPageToken = readSecretEnv(env, "GRANT_PAGE_TOKEN");
  // A fixed page token is a password: a short one is guessable and this page
  // can mint permanent all-clients grants. Refuse at startup, not at use.
  if (grantPageToken.length > 0 && grantPageToken.length < MIN_GRANT_PAGE_TOKEN_LENGTH) {
    throw new Error(
      `GRANT_PAGE_TOKEN must be at least ${MIN_GRANT_PAGE_TOKEN_LENGTH} characters; ` +
      "generate one with: openssl rand -hex 32",
    );
  }
  const telegramBotToken = approverMode === "telegram" ? readSecretEnv(env, "TELEGRAM_BOT_TOKEN") : "";
  const telegramChatId = (env.TELEGRAM_CHAT_ID ?? "").trim();
  const telegramAllowedUserIds = parseAllowedUserIds(env.TELEGRAM_ALLOWED_USER_IDS ?? "");
  const rawWebhookUrl = (env.APPROVER_WEBHOOK_URL ?? "").trim();
  const approverWebhookSecret = approverMode === "webhook" ? readSecretEnv(env, "APPROVER_WEBHOOK_SECRET") : "";
  let approverWebhookUrl = "";

  if (!devAutoApprove) {
    if (approverMode === "telegram") {
      requireValue(telegramBotToken, "TELEGRAM_BOT_TOKEN");
      requireValue(telegramChatId, "TELEGRAM_CHAT_ID");
      if (telegramAllowedUserIds.length === 0) {
        throw new Error("Missing required configuration: TELEGRAM_ALLOWED_USER_IDS");
      }
    } else {
      approverWebhookUrl = parseApproverWebhookUrl(rawWebhookUrl);
      requireValue(approverWebhookSecret, "APPROVER_WEBHOOK_SECRET");
      if (approverWebhookSecret.length < MIN_WEBHOOK_SECRET_LENGTH) {
        throw new Error(
          `APPROVER_WEBHOOK_SECRET must be at least ${MIN_WEBHOOK_SECRET_LENGTH} characters; ` +
          "generate one with: openssl rand -hex 32",
        );
      }
    }
  }
  return {
    vault_url: parseVaultUrl(env.VAULT_URL ?? ""),
    vault_placement: parseVaultPlacement(env),
    bw_clientid: requireValue(readSecretEnv(env, "BW_CLIENTID"), "BW_CLIENTID"),
    bw_clientsecret: requireValue(readSecretEnv(env, "BW_CLIENTSECRET"), "BW_CLIENTSECRET"),
    bw_email: requireValue((env.BW_EMAIL ?? "").trim(), "BW_EMAIL"),
    bw_password: requireValue(readSecretEnv(env, "BW_PASSWORD"), "BW_PASSWORD"),
    approver_mode: approverMode,
    telegram_bot_token: telegramBotToken,
    telegram_chat_id: telegramChatId,
    telegram_allowed_user_ids: telegramAllowedUserIds,
    approver_webhook_url: approverWebhookUrl,
    approver_webhook_secret: approverWebhookSecret,
    approval_timeout_s: parseBoundedInt(
      (env.APPROVAL_TIMEOUT_S ?? "").trim(),
      "APPROVAL_TIMEOUT_S",
      DEFAULT_APPROVAL_TIMEOUT_S,
      1,
      MAX_APPROVAL_TIMEOUT_S,
    ),
    approval_cards: parseBoundedInt(
      (env.APPROVAL_CARDS ?? "").trim(),
      "APPROVAL_CARDS",
      DEFAULT_APPROVAL_CARDS,
      1,
      MAX_APPROVAL_CARDS,
    ),
    entry_ttl_s: parseBoundedInt(
      (env.ENTRY_TTL_S ?? "").trim(),
      "ENTRY_TTL_S",
      DEFAULT_ENTRY_TTL_S,
      60,
      MAX_ENTRY_TTL_S,
    ),
    grant_page_token: grantPageToken,
    public_base_url: parsePublicBaseUrl(env.PUBLIC_BASE_URL ?? ""),
    sync_max_age_s: parseBoundedInt(
      (env.SYNC_MAX_AGE_S ?? "").trim(),
      "SYNC_MAX_AGE_S",
      DEFAULT_SYNC_MAX_AGE_S,
      0,
      24 * 60 * 60,
    ),
    db_path: (env.DB_PATH ?? "").trim() || "/data/secretary.sqlite",
    listen_addr: parseListenAddr(env.LISTEN_ADDR ?? ""),
    dev_auto_approve: devAutoApprove,
    env_config_file: (env.ENV_CONFIG_FILE ?? "").trim() || undefined,
  };
}
