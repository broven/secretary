#!/usr/bin/env bun
// Broker entrypoint: load config, open SQLite, establish the resident bw
// session (fail fast on login/unlock errors), pick the Approver, serve HTTP.

import { Database } from "bun:sqlite";
import type { Approver } from "./approver.ts";
import { createAutoApprover } from "./approver_auto.ts";
import { TelegramApprover } from "./approver_telegram.ts";
import { ClientRegistry } from "./clients.ts";
import { loadConfig } from "./config.ts";
import { createGrantPage, GRANT_PAGE_PATH } from "./grant_page.ts";
import { GrantStore, listGrantEntries } from "./grants.ts";
import { startHttpServer } from "./http.ts";
import { RequestBroker } from "./requests.ts";
import { SpecBroker } from "./spec_approvals.ts";
import { SpecGrantStore } from "./spec_grants.ts";
import { WriteBroker } from "./writes.ts";
import { BwVault } from "./vault.ts";

// Process-level guard: a per-request failure (e.g. a stream controller racing
// a client disconnect) must NEVER take the broker down — one bad request would
// drop every in-flight approval. Log loudly and keep serving; genuinely
// unrecoverable states (vault startup, config) still fail fast because they
// throw before the server starts.
process.on("unhandledRejection", (reason) => {
  console.error(`[secretary] UNHANDLED REJECTION (continuing): ${reason instanceof Error ? (reason.stack ?? reason.message) : String(reason)}`);
});
process.on("uncaughtException", (error) => {
  console.error(`[secretary] UNCAUGHT EXCEPTION (continuing): ${error instanceof Error ? (error.stack ?? error.message) : String(error)}`);
});

async function main(): Promise<void> {
  const config = loadConfig(process.env);
  const log = (message: string) => console.log(`[secretary] ${message}`);

  const db = new Database(config.db_path, { create: true });
  db.run("PRAGMA journal_mode = WAL");
  const grants = new GrantStore(db);
  const specs = new SpecGrantStore(db);
  const clients = new ClientRegistry(db);

  const vault = new BwVault({
    vault_url: config.vault_url,
    bw_clientid: config.bw_clientid,
    bw_clientsecret: config.bw_clientsecret,
    bw_email: config.bw_email,
    bw_password: config.bw_password,
    sync_max_age_s: config.sync_max_age_s,
  }, { log });
  // Fail fast: a broker that cannot unlock the vault must not serve requests.
  await vault.start();

  let approver: Approver;
  if (config.dev_auto_approve) {
    approver = createAutoApprover({ env: process.env, log });
    log("WARNING: SECRETARY_DEV_AUTO_APPROVE=1 — every request will be auto-approved without human review");
  } else {
    approver = new TelegramApprover(
      {
        botToken: config.telegram_bot_token,
        chatId: config.telegram_chat_id,
        allowedUserIds: config.telegram_allowed_user_ids,
        approvalCards: config.approval_cards,
        grantPageUrl: config.public_base_url ? `${config.public_base_url}${GRANT_PAGE_PATH}` : undefined,
      },
      {
        onRevoke: (sightingId) => grants.revokeByHandle(sightingId),
        onRevokeInline: (sightingId) => grants.revokeInlineByHandle(sightingId),
        listGrants: () => listGrantEntries(grants, () => vault.itemNames(), log),
        revokeApproval: (approvalId, scope) =>
          scope === "inline" ? grants.revokeApprovalInline(approvalId) : grants.revokeApproval(approvalId),
      },
      { log },
    );
  }
  approver.start();

  const broker = new RequestBroker({
    vault,
    grants,
    specs,
    approver,
    approvalTimeoutMs: config.approval_timeout_s * 1000,
    log,
  });

  const specBroker = new SpecBroker({
    vault,
    specs,
    grants,
    approver,
    approvalTimeoutMs: config.approval_timeout_s * 1000,
    log,
  });

  const writes = new WriteBroker({
    vault,
    grants,
    specs,
    approver,
    placement: config.vault_placement,
    approvalTimeoutMs: config.approval_timeout_s * 1000,
    entryTtlMs: config.entry_ttl_s * 1000,
    log,
  });
  // Whether new Items are owned by an Organization is invisible in the vault UI
  // until the Owner looks for one and cannot find it, so say it out loud.
  log(
    config.vault_placement
      ? `write: new items go to organization ${config.vault_placement.organization_id} ` +
          `collection ${config.vault_placement.collection_id}`
      : "write: VAULT_ORG_ID/VAULT_COLLECTION_ID unset — new items land in the vault " +
          "account's PERSONAL space, invisible to every other account",
  );

  const grantPage = createGrantPage({
    store: grants,
    vault,
    token: config.grant_page_token,
    // An admin grant change touches no vault data, but it is still a change
    // the Owner must hear about: reuse the existing silent write-note channel.
    notify: (note) => approver.notifyWrite(note),
    log,
  });
  log(
    grantPage.enabled
      ? `repo grants page: enabled at ${GRANT_PAGE_PATH}`
      : `repo grants page: disabled (GRANT_PAGE_TOKEN unset) — ${GRANT_PAGE_PATH} returns 404`,
  );
  if (config.public_base_url) log(`public base URL: ${config.public_base_url}`);

  startHttpServer({
    clients,
    broker,
    writes,
    specs: specBroker,
    vault,
    hostname: config.listen_addr.hostname,
    port: config.listen_addr.port,
    approvalTimeoutMs: config.approval_timeout_s * 1000,
    grantPage,
    log,
  });

  // Periodic hygiene: expired grants, stale sightings, and Entry drafts whose
  // link was never used (the sweep is what fires their expiry notification).
  setInterval(() => {
    try {
      grants.sweep();
    } catch (error) {
      log(`grant sweep failed: ${error instanceof Error ? error.message : String(error)}`);
    }
    try {
      specs.sweep();
    } catch (error) {
      log(`spec grant sweep failed: ${error instanceof Error ? error.message : String(error)}`);
    }
    try {
      writes.entries.sweep();
    } catch (error) {
      log(`entry sweep failed: ${error instanceof Error ? error.message : String(error)}`);
    }
  }, 60 * 1000);
}

main().catch((error) => {
  console.error(`[secretary] fatal: ${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
});
