#!/usr/bin/env bun
// Broker admin CLI (run inside the container / next to the same SQLite file):
//   bun run server/src/cli_admin.ts client add <name>
//   bun run server/src/cli_admin.ts client list
//   bun run server/src/cli_admin.ts client revoke <name>
//   bun run server/src/cli_admin.ts grant add    --repo <repo> --item <name> --field password --ttl permanent --all-clients
//   bun run server/src/cli_admin.ts grant add    --repo <repo> --item-id <id> --field password --ttl 7d --all-clients
//   bun run server/src/cli_admin.ts grant list [--long-term]
//   bun run server/src/cli_admin.ts grant remove --repo <repo> --item <name> --field password --all-clients
//   bun run server/src/cli_admin.ts grant remove --key <grant_key>
//
// `grant` exists mainly so the compose smoke test can create and delete a
// long-term grant without Telegram. `--item <name>` resolves through the vault
// (a throwaway `bw` session in its own appdata dir, so the resident broker
// session is untouched); `--item-id` skips that when the caller already has it.

import { Database } from "bun:sqlite";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ClientRegistry } from "./clients.ts";
import { parseVaultUrl, readSecretEnv } from "./config.ts";
import {
  ALL_CLIENTS,
  assertSecretRepo,
  GrantStore,
  secretGrantKey,
  type SecretGrant,
} from "./grants.ts";
import type { SecretField } from "./types.ts";
import { isSecretGrantTtl } from "./types.ts";
import { BwVault } from "./vault.ts";

const USAGE = [
  "usage: secretary-admin client add <name> | client list | client revoke <name>",
  "       secretary-admin grant add --repo <repo> (--item <name> | --item-id <id>) --field username|password --ttl 1h|8h|7d|30d|permanent --all-clients",
  "       secretary-admin grant list [--long-term]",
  "       secretary-admin grant remove --repo <repo> (--item <name> | --item-id <id>) --field username|password --all-clients",
  "       secretary-admin grant remove --key <grant_key>",
].join("\n");

export type AdminDeps = {
  /**
   * Resolve an exact vault Item name to its id for `grant add/remove --item`.
   * Injected so tests need no vault; main wires the real `bw` resolver.
   */
  resolveItemId?: (itemName: string) => Promise<string>;
  now?: () => number;
};

type Flags = Record<string, string | true>;

function parseFlags(args: string[]): Flags {
  const flags: Flags = {};
  for (let index = 0; index < args.length; index++) {
    const arg = args[index];
    if (!arg.startsWith("--")) throw new Error(`unexpected argument: ${arg}`);
    const name = arg.slice(2);
    if (!name) throw new Error("empty flag");
    const next = args[index + 1];
    if (next !== undefined && !next.startsWith("--")) {
      flags[name] = next;
      index++;
    } else {
      flags[name] = true;
    }
  }
  return flags;
}

function stringFlag(flags: Flags, name: string): string | undefined {
  const value = flags[name];
  if (value === undefined) return undefined;
  if (value === true) throw new Error(`--${name} needs a value`);
  return value;
}

function requireFlag(flags: Flags, name: string): string {
  const value = stringFlag(flags, name);
  if (value === undefined || value.length === 0) throw new Error(`--${name} is required`);
  return value;
}

function assertField(value: string): SecretField {
  if (value !== "username" && value !== "password") throw new Error("--field must be username or password");
  return value;
}

function expiresLabel(grant: SecretGrant): string {
  return grant.permanent ? "permanent" : grant.expires_at;
}

function printGrant(grant: SecretGrant, stdout: (message: string) => void): void {
  stdout(`grant_key:  ${grant.grant_key}`);
  stdout(`approval_id: ${grant.approval_id}`);
  stdout(`repo:       ${grant.repo}`);
  stdout(`item_id:    ${grant.item_id}`);
  stdout(`field:      ${grant.field}`);
  stdout(`client:     ${ALL_CLIENTS}`);
  stdout(`ttl:        ${grant.ttl}`);
  stdout(`expires_at: ${expiresLabel(grant)}`);
}

async function itemIdFor(flags: Flags, deps: AdminDeps): Promise<string> {
  const explicit = stringFlag(flags, "item-id");
  if (explicit !== undefined) return explicit;
  const name = stringFlag(flags, "item");
  if (name === undefined) throw new Error("one of --item or --item-id is required");
  if (!deps.resolveItemId) {
    throw new Error("--item needs vault access; this command was not given a resolver (use --item-id)");
  }
  return deps.resolveItemId(name);
}

async function runGrant(
  args: string[],
  db: Database,
  stdout: (message: string) => void,
  stderr: (message: string) => void,
  deps: AdminDeps,
): Promise<number> {
  const [action, ...rest] = args;
  if (action === "list") {
    const flags = parseFlags(rest);
    const store = new GrantStore(db, deps.now);
    const rows = flags["long-term"] === true ? store.listLongTermGrants() : store.listAliveGrants();
    if (rows.length === 0) {
      stdout("no grants");
      return 0;
    }
    stdout("grant_key\trepo\titem_id\tfield\tclient\tttl\texpires_at\tcreated_at\tapproval_id");
    for (const grant of rows) {
      stdout([
        grant.grant_key,
        grant.repo,
        grant.item_id,
        grant.field,
        grant.client_id,
        grant.ttl,
        expiresLabel(grant),
        grant.created_at,
        grant.approval_id,
      ].join("\t"));
    }
    return 0;
  }
  if (action !== "add" && action !== "remove") {
    stderr(USAGE);
    return 2;
  }
  const flags = parseFlags(rest);
  const store = new GrantStore(db, deps.now);

  // `remove --key` is the escape hatch for a row whose Item no longer exists
  // (or whose name is unknown), so it must not require a scope or an Item.
  if (action === "remove") {
    const key = stringFlag(flags, "key");
    if (key !== undefined) {
      const removed = store.revokeLongTerm(key);
      stdout(`removed: ${removed}`);
      return removed > 0 ? 0 : 1;
    }
  }

  if (flags["all-clients"] !== true) throw new Error("only --all-clients is supported");

  if (action === "add") {
    const repo = assertSecretRepo(requireFlag(flags, "repo"));
    const field = assertField(requireFlag(flags, "field"));
    const ttl = stringFlag(flags, "ttl") ?? "permanent";
    if (!isSecretGrantTtl(ttl)) throw new Error("--ttl must be 1h, 8h, 7d, 30d, or permanent");
    const itemId = await itemIdFor(flags, deps);
    const approvalId = store.newLongTermApprovalId();
    const [grant] = store.saveLongTerm(
      repo,
      [{ item_id: itemId, field }],
      ttl,
      approvalId,
      "owner",
      new Date((deps.now ?? Date.now)()).toISOString(),
    );
    printGrant(grant, stdout);
    return 0;
  }

  // remove by repo/item/field/all-clients
  const repo = assertSecretRepo(requireFlag(flags, "repo"));
  const field = assertField(requireFlag(flags, "field"));
  const itemId = await itemIdFor(flags, deps);
  const removed = store.revokeLongTerm(secretGrantKey(
    { caller_id: "owner", client_id: ALL_CLIENTS, repo },
    { item_id: itemId, field },
  ));
  stdout(`removed: ${removed}`);
  return removed > 0 ? 0 : 1;
}

export async function runAdmin(
  args: string[],
  db: Database,
  stdout: (message: string) => void,
  stderr: (message: string) => void,
  deps: AdminDeps = {},
): Promise<number> {
  const [scope, action, name] = args;
  if (scope === "grant") {
    try {
      return await runGrant(args.slice(1), db, stdout, stderr, deps);
    } catch (error) {
      stderr(error instanceof Error ? error.message : String(error));
      return 2;
    }
  }
  if (scope !== "client") {
    stderr(USAGE);
    return 2;
  }
  const registry = new ClientRegistry(db);
  try {
    if (action === "add" && name) {
      const created = registry.add(name);
      stdout(`client_id: ${created.client_id}`);
      stdout(`token:     ${created.token}`);
      stdout("The token is shown only this once; store it with `secretary auth import` (macOS Keychain or the Linux user config file).");
      return 0;
    }
    if (action === "list" && !name) {
      const rows = registry.list();
      if (rows.length === 0) {
        stdout("no clients registered");
        return 0;
      }
      for (const row of rows) {
        stdout(`${row.name}\t${row.client_id}\tcreated=${row.created_at}${row.revoked_at ? `\trevoked=${row.revoked_at}` : ""}`);
      }
      return 0;
    }
    if (action === "revoke" && name) {
      if (!registry.revoke(name)) {
        stderr(`no active client named: ${name}`);
        return 1;
      }
      stdout(`revoked: ${name}`);
      return 0;
    }
  } catch (error) {
    stderr(error instanceof Error ? error.message : String(error));
    return 1;
  }
  stderr(USAGE);
  return 2;
}

/**
 * Resolve an Item name with a throwaway `bw` session. A separate appdata dir
 * keeps the resident broker's session untouched — no logout/login races.
 */
async function createVaultResolver(): Promise<(itemName: string) => Promise<string>> {
  return async (itemName: string) => {
    // A fresh appdata dir per resolution: even a failed start leaves nothing
    // behind, and the resident broker's session is never touched.
    const appDataDir = mkdtempSync(join(tmpdir(), "secretary-admin-bw-"));
    const env = process.env;
    const vault = new BwVault({
      vault_url: parseVaultUrl(env.VAULT_URL ?? ""),
      bw_clientid: readSecretEnv(env, "BW_CLIENTID"),
      bw_clientsecret: readSecretEnv(env, "BW_CLIENTSECRET"),
      bw_email: (env.BW_EMAIL ?? "").trim(),
      bw_password: readSecretEnv(env, "BW_PASSWORD"),
      sync_max_age_s: 0,
    }, { appDataDir, log: () => {} });
    try {
      await vault.start();
      const [resolved] = await vault.resolveByName([itemName]);
      return resolved.item_id;
    } finally {
      vault.stop();
      rmSync(appDataDir, { recursive: true, force: true });
    }
  };
}

if (import.meta.main) {
  const dbPath = (process.env.DB_PATH ?? "").trim() || "/data/secretary.sqlite";
  const db = new Database(dbPath, { create: true });
  db.run("PRAGMA journal_mode = WAL");
  const args = process.argv.slice(2);
  // Only pay for a vault session when a grant command names an Item instead
  // of an id.
  const needsVault = args[0] === "grant" &&
    (args[1] === "add" || args[1] === "remove") &&
    args.includes("--item") && !args.includes("--item-id");
  const deps: AdminDeps = needsVault ? { resolveItemId: await createVaultResolver() } : {};
  process.exit(await runAdmin(
    args,
    db,
    (message) => console.log(message),
    (message) => console.error(message),
    deps,
  ));
}
