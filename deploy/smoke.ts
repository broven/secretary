#!/usr/bin/env bun
// End-to-end smoke test, run on the host:
//   bun run deploy/smoke.ts
//
// docker compose --profile vaultwarden up (broker + vaultwarden) → bootstrap a
// vaultwarden automation account + test item → `client add` a token → run the
// real compiled CLI twice (approval path via the dev auto-approver, then the
// fast path) → assert the child process received the exact secret value →
// report wall-clock timings. Cleans up the compose project at the end.

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createHash, randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createLoginItemWithBw,
  fetchWithCa,
  obtainUserApiKey,
  registerVaultwardenAccount,
} from "../server/test/helpers/vaultwarden.ts";
import { normalizeRepoIdentity } from "../cli/src/secretary.ts";
import { GRANT_PAGE_PATH } from "../server/src/grant_page.ts";

const REPO_ROOT = new URL("..", import.meta.url).pathname.replace(/\/$/, "");
const DEPLOY = join(REPO_ROOT, "deploy");
const WORKTREE_ID = createHash("sha256").update(REPO_ROOT).digest("hex").slice(0, 10);
const COMPOSE_PROJECT = `secretary-smoke-${WORKTREE_ID}`;
const COMPOSE = [
  "docker", "compose",
  "--profile", "vaultwarden",
  "-p", COMPOSE_PROJECT,
  "-f", join(DEPLOY, "docker-compose.yml"),
  "-f", join(DEPLOY, "docker-compose.smoke.yml"),
];

const TLS_DIR = join(DEPLOY, "smoke-tls");
const CA_FILE = join(TLS_DIR, "cert.pem");
const EMAIL = "secretary-smoke@example.com";
const MASTER_PASSWORD = "smoke-master-password-1";
const ITEM_NAME = "Smoke Test Item";
const SECRET_VALUE = "smoke-secret-value-8d3f";
/** A second Item the spec does NOT list, for the whole-item scenario. */
const OTHER_ITEM_NAME = "Smoke Other Item";
const OTHER_SECRET_VALUE = "other-smoke-value-9f2c";
const BW_PATH = "/usr/local/bin/bw";

function log(message: string) {
  console.log(`[smoke] ${message}`);
}

type PortReservation = { port: number; release: () => void };

function reserveLoopbackPort(): PortReservation {
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch: () => new Response("reserved"),
  });
  // Bun types `port` as optional because a unix-socket server has none; this
  // one listens on TCP, so a missing port is a genuine failure.
  const port = server.port;
  if (port === undefined) throw new Error("loopback reservation has no port");
  let active = true;
  return {
    port,
    release: () => {
      if (!active) return;
      active = false;
      server.stop(true);
    },
  };
}

async function run(
  argv: string[],
  opts: { env?: Record<string, string>; input?: string; cwd?: string } = {},
) {
  const child = Bun.spawn(argv, {
    cwd: opts.cwd ?? REPO_ROOT,
    env: { ...process.env, ...opts.env },
    stdin: opts.input === undefined ? "ignore" : new TextEncoder().encode(opts.input),
    stdout: "pipe",
    stderr: "pipe",
  });
  const [stdout, stderr, exitCode] = await Promise.all([
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
    child.exited,
  ]);
  return { stdout, stderr, exitCode };
}

async function runOrDie(argv: string[], opts: { env?: Record<string, string> } = {}) {
  const result = await run(argv, opts);
  if (result.exitCode !== 0) {
    throw new Error(`command failed (${result.exitCode}): ${argv.join(" ")}\n${result.stdout}\n${result.stderr}`);
  }
  return result;
}

async function waitForHttp(url: string, timeoutMs: number, fetchImpl: typeof fetch = fetch) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const response = await fetchImpl(url, { signal: AbortSignal.timeout(2_000) });
      if (response.ok) return;
    } catch {
      // keep waiting
    }
    await Bun.sleep(500);
  }
  throw new Error(`timed out waiting for ${url}`);
}

/** Throwaway self-signed cert whose SAN covers the compose-internal name. */
async function generateSmokeTls() {
  mkdirSync(TLS_DIR, { recursive: true });
  const child = Bun.spawn([
    "/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
    "-keyout", join(TLS_DIR, "key.pem"), "-out", CA_FILE, "-days", "2",
    "-subj", "/CN=vaultwarden",
    "-addext", "subjectAltName=DNS:vaultwarden,DNS:localhost,IP:127.0.0.1",
  ], { stdin: "ignore", stdout: "ignore", stderr: "pipe" });
  const [stderr, exitCode] = await Promise.all([new Response(child.stderr).text(), child.exited]);
  if (exitCode !== 0) throw new Error(`openssl failed: ${stderr}`);
  // Key stays 0600 (the vaultwarden container reads it as root); only the
  // cert is world-readable.
  await run(["chmod", "600", join(TLS_DIR, "key.pem")]);
  await run(["chmod", "644", CA_FILE]);
}

async function main() {
  const started = Date.now();
  const scratch = mkdtempSync(join(tmpdir(), "secretary-smoke-"));
  const vaultwardenPort = reserveLoopbackPort();
  const brokerPort = reserveLoopbackPort();
  const vaultwardenUrl = `https://localhost:${vaultwardenPort.port}`;
  const brokerUrl = `http://127.0.0.1:${brokerPort.port}`;
  // Throwaway fixed page token (>=32 chars; production uses `openssl rand -hex 32`).
  const grantPageToken = randomBytes(32).toString("base64url");
  const composeEnv = {
    BW_EMAIL: EMAIL,
    TELEGRAM_CHAT_ID: "0",
    TELEGRAM_ALLOWED_USER_IDS: "1",
    SECRETARY_BROKER_PORT: String(brokerPort.port),
    SECRETARY_VAULTWARDEN_PORT: String(vaultwardenPort.port),
    GRANT_PAGE_TOKEN: grantPageToken,
    PUBLIC_BASE_URL: brokerUrl,
  };
  let composeUp = false;
  try {
    // Secret files the compose file mounts; the telegram token is a dummy —
    // the auto-approver path never talks to Telegram.
    log("writing compose secret files");
    writeFileSync(join(DEPLOY, "secrets", "bw_password"), MASTER_PASSWORD, { mode: 0o600 });
    writeFileSync(join(DEPLOY, "secrets", "telegram_bot_token"), "dummy-not-used", { mode: 0o600 });
    // Placeholders so compose can mount them before the account exists.
    writeFileSync(join(DEPLOY, "secrets", "bw_clientid"), "pending", { mode: 0o600 });
    writeFileSync(join(DEPLOY, "secrets", "bw_clientsecret"), "pending", { mode: 0o600 });

    log(`using compose project ${COMPOSE_PROJECT}`);
    log(`using loopback ports broker=${brokerPort.port}, vaultwarden=${vaultwardenPort.port}`);
    log("generating throwaway TLS cert (bw refuses plain-http vaults)");
    await generateSmokeTls();
    const vwFetch = fetchWithCa(CA_FILE);

    log("starting vaultwarden");
    vaultwardenPort.release();
    composeUp = true;
    await runOrDie([...COMPOSE, "up", "-d", "vaultwarden"], { env: composeEnv });
    await waitForHttp(`${vaultwardenUrl}/alive`, 60_000, vwFetch);

    log("bootstrapping vaultwarden account + item");
    await registerVaultwardenAccount(vaultwardenUrl, EMAIL, MASTER_PASSWORD, { fetchImpl: vwFetch });
    const apiKey = await obtainUserApiKey(vaultwardenUrl, EMAIL, MASTER_PASSWORD, { fetchImpl: vwFetch });
    await createLoginItemWithBw({
      bwPath: BW_PATH,
      baseUrl: vaultwardenUrl,
      email: EMAIL,
      password: MASTER_PASSWORD,
      itemName: ITEM_NAME,
      username: "smoke-user",
      itemPassword: SECRET_VALUE,
      appDataDir: mkdtempSync(join(scratch, "bw-")),
      tlsCaFile: CA_FILE,
    });
    await createLoginItemWithBw({
      bwPath: BW_PATH,
      baseUrl: vaultwardenUrl,
      email: EMAIL,
      password: MASTER_PASSWORD,
      itemName: OTHER_ITEM_NAME,
      username: "other-user",
      itemPassword: OTHER_SECRET_VALUE,
      appDataDir: mkdtempSync(join(scratch, "bw-other-")),
      tlsCaFile: CA_FILE,
    });
    writeFileSync(join(DEPLOY, "secrets", "bw_clientid"), apiKey.client_id, { mode: 0o600 });
    writeFileSync(join(DEPLOY, "secrets", "bw_clientsecret"), apiKey.client_secret, { mode: 0o600 });

    log("building + starting broker");
    brokerPort.release();
    await runOrDie([...COMPOSE, "up", "-d", "--build", "broker"], { env: composeEnv });
    try {
      await waitForHttp(`${brokerUrl}/healthz`, 120_000);
    } catch (error) {
      const logs = await run([...COMPOSE, "logs", "--no-color", "broker"], { env: composeEnv });
      throw new Error(`${error instanceof Error ? error.message : String(error)}\nbroker logs:\n${logs.stdout}\n${logs.stderr}`);
    }

    log("checking the Repo Grants page fixed-token auth over HTTP");
    const deniedPage = await fetch(`${brokerUrl}${GRANT_PAGE_PATH}`);
    if (deniedPage.status !== 401) throw new Error(`repo grants page without token: HTTP ${deniedPage.status}`);
    const login = await fetch(`${brokerUrl}${GRANT_PAGE_PATH}?token=${encodeURIComponent(grantPageToken)}`, {
      redirect: "manual",
    });
    if (login.status !== 303) throw new Error(`repo grants page login: HTTP ${login.status}`);
    const setCookie = login.headers.get("set-cookie") ?? "";
    if (!setCookie.includes("HttpOnly")) throw new Error("repo grants page did not set an HttpOnly cookie");
    const pageResponse = await fetch(`${brokerUrl}${GRANT_PAGE_PATH}`, {
      headers: { Cookie: setCookie.split(";")[0]! },
    });
    if (pageResponse.status !== 200) throw new Error(`repo grants page with cookie: HTTP ${pageResponse.status}`);
    if (!(await pageResponse.text()).includes("仓库授权")) throw new Error("repo grants page content missing");
    log(`SMOKE PASSED: 0. repo grants page requires the fixed token and serves its list with the cookie`);

    log("issuing a client token");
    const added = await runOrDie([
      ...COMPOSE, "exec", "-T", "broker",
      "bun", "run", "server/src/cli_admin.ts", "client", "add", "smoke-agent",
    ], { env: composeEnv });
    const clientId = added.stdout.match(/client_id:\s+(\S+)/)?.[1];
    const token = added.stdout.match(/token:\s+(\S+)/)?.[1];
    if (!clientId || !token) throw new Error("could not parse client identity from client add output");

    log("issuing a second client token (the \"another client\" in the long-term grant scenario)");
    const secondClient = await runOrDie([
      ...COMPOSE, "exec", "-T", "broker",
      "bun", "run", "server/src/cli_admin.ts", "client", "add", "smoke-agent-2",
    ], { env: composeEnv });
    const secondClientId = secondClient.stdout.match(/client_id:\s+(\S+)/)?.[1];
    const secondToken = secondClient.stdout.match(/token:\s+(\S+)/)?.[1];
    if (!secondClientId || !secondToken) throw new Error("could not parse the second client identity");

    log("building the CLI binary");
    await runOrDie(["bash", join(REPO_ROOT, "cli", "build.sh")]);

    // A non-inline-shell probe command: `sh script.sh` (not `sh -c`).
    const probe = join(scratch, "probe.sh");
    writeFileSync(probe, "#!/bin/sh\nprintf '%s' \"$SMOKE_TOKEN\"\n", { mode: 0o755 });

    const cliEnv = {
      SECRETARY_URL: brokerUrl,
      SECRETARY_TOKEN: token,
      SECRETARY_CLIENT_ID: clientId,
    };
    const cliArgv = [
      join(REPO_ROOT, "cli", "scripts", "secretary"),
      "exec", "--reason", "end-to-end smoke test of the secretary broker",
      "--item", ITEM_NAME, "password=SMOKE_TOKEN",
      "--", "sh", probe,
    ];

    log("exec #1 (approval path via dev auto-approver)");
    const firstStart = Date.now();
    const first = await run(cliArgv, { env: cliEnv });
    const firstMs = Date.now() - firstStart;
    if (first.exitCode !== 0) throw new Error(`first exec failed: ${first.stderr}`);
    if (first.stdout !== SECRET_VALUE) {
      throw new Error(`first exec child env mismatch: got ${JSON.stringify(first.stdout)}`);
    }

    log("exec #2 (fast path)");
    const secondStart = Date.now();
    const second = await run(cliArgv, { env: cliEnv });
    const secondMs = Date.now() - secondStart;
    if (second.exitCode !== 0) throw new Error(`second exec failed: ${second.stderr}`);
    if (second.stdout !== SECRET_VALUE) {
      throw new Error(`second exec child env mismatch: got ${JSON.stringify(second.stdout)}`);
    }
    if (!second.stderr.includes("命中已有授权")) {
      throw new Error(`second exec did not report grant reuse; stderr: ${second.stderr}`);
    }

    // --- Long-term, all-clients Grant (issue #21) ---------------------------
    const remote = await run(["git", "-C", REPO_ROOT, "remote", "get-url", "origin"]);
    const repoIdentity = normalizeRepoIdentity(remote.stdout.trim() || undefined, REPO_ROOT);
    const otherRepo = mkdtempSync(join(scratch, "other-repo-"));
    const secondEnv = {
      SECRETARY_URL: brokerUrl,
      SECRETARY_TOKEN: secondToken,
      SECRETARY_CLIENT_ID: secondClientId,
    };
    const adminGrant = (...args: string[]) => [
      ...COMPOSE, "exec", "-T", "broker",
      "bun", "run", "server/src/cli_admin.ts", "grant", ...args,
    ];

    log(`adding a permanent, all-clients grant for ${repoIdentity} / ${ITEM_NAME}.password`);
    const adminAdded = await runOrDie(adminGrant(
      "add", "--repo", repoIdentity, "--item", ITEM_NAME,
      "--field", "password", "--ttl", "permanent", "--all-clients",
    ), { env: composeEnv });
    const adminApprovalId = adminAdded.stdout.match(/approval_id:\s+(\S+)/)?.[1];
    if (!adminApprovalId) throw new Error(`grant add did not report an approval_id:\n${adminAdded.stdout}`);

    log("scenario 1: another client in the granted repo must skip approval");
    const grantedRun = await run(cliArgv, { env: secondEnv });
    if (grantedRun.exitCode !== 0) throw new Error(`granted exec failed: ${grantedRun.stderr}`);
    if (grantedRun.stdout !== SECRET_VALUE) {
      throw new Error(`granted exec child env mismatch: got ${JSON.stringify(grantedRun.stdout)}`);
    }
    if (!grantedRun.stderr.includes("命中已有授权")) {
      throw new Error(`granted exec did not report grant reuse; stderr: ${grantedRun.stderr}`);
    }
    if (!grantedRun.stderr.includes("永久")) {
      throw new Error(`granted exec did not report the permanent validity; stderr: ${grantedRun.stderr}`);
    }
    log(`  CLI stderr: ${grantedRun.stderr.trim()}`);
    log(`SMOKE PASSED: 1. another client in ${repoIdentity} hit the permanent all-clients grant without approval`);

    log("scenario 1b: re-adding the same row with 1h must keep it permanent (never-shorten)");
    const readded = await runOrDie(adminGrant(
      "add", "--repo", repoIdentity, "--item", ITEM_NAME,
      "--field", "password", "--ttl", "1h", "--all-clients",
    ), { env: composeEnv });
    if (!/ttl:\s+1h/.test(readded.stdout) || !/expires_at:\s+permanent/.test(readded.stdout)) {
      throw new Error(`finite re-add changed the permanent row:\n${readded.stdout}`);
    }
    const stillPermanent = await run(cliArgv, { env: secondEnv });
    if (stillPermanent.exitCode !== 0) throw new Error(`post-readd exec failed: ${stillPermanent.stderr}`);
    if (stillPermanent.stdout !== SECRET_VALUE) {
      throw new Error(`post-readd exec child env mismatch: got ${JSON.stringify(stillPermanent.stdout)}`);
    }
    if (!stillPermanent.stderr.includes("命中已有授权") || !stillPermanent.stderr.includes("永久")) {
      throw new Error(`post-readd exec did not report permanent reuse; stderr: ${stillPermanent.stderr}`);
    }
    log(`  CLI stderr: ${stillPermanent.stderr.trim()}`);
    log("SMOKE PASSED: 1b. a 1h re-add kept {reuse:true, ttl:permanent} and the CLI accepted it");

    log("scenario 2: the same client and item in a different repo must still be approved");
    // The CLI's wrapper script injects its own --cwd from the process cwd, so
    // the mismatch scenario runs the same argv from a different directory.
    const mismatchedRun = await run(cliArgv, { env: secondEnv, cwd: otherRepo });
    if (mismatchedRun.exitCode !== 0) throw new Error(`repo-mismatch exec failed: ${mismatchedRun.stderr}`);
    if (mismatchedRun.stdout !== SECRET_VALUE) {
      throw new Error(`repo-mismatch exec child env mismatch: got ${JSON.stringify(mismatchedRun.stdout)}`);
    }
    if (mismatchedRun.stderr.includes("命中已有授权")) {
      throw new Error(`repo-mismatch exec must not reuse a grant; stderr: ${mismatchedRun.stderr}`);
    }
    log("SMOKE PASSED: 2. a request from another repo went through approval (repo is part of the Grant key)");

    log("scenario 3: after removing the grant, the same call must be approved again");
    const removed = await runOrDie(adminGrant(
      "remove", "--repo", repoIdentity, "--item", ITEM_NAME,
      "--field", "password", "--all-clients",
    ), { env: composeEnv });
    if (!removed.stdout.includes("removed: 1")) {
      throw new Error(`grant remove did not delete exactly one row:\n${removed.stdout}`);
    }
    const afterRemoval = await run(cliArgv, { env: secondEnv });
    if (afterRemoval.exitCode !== 0) throw new Error(`post-removal exec failed: ${afterRemoval.stderr}`);
    if (afterRemoval.stdout !== SECRET_VALUE) {
      throw new Error(`post-removal exec child env mismatch: got ${JSON.stringify(afterRemoval.stdout)}`);
    }
    if (afterRemoval.stderr.includes("命中已有授权")) {
      throw new Error(`post-removal exec must not reuse the deleted grant; stderr: ${afterRemoval.stderr}`);
    }
    log(`  CLI stderr: ${afterRemoval.stderr.trim()}`);
    // The server must have written a NEW grant with a new approval_id, not
    // resurrected the admin row. `grant list` reads the same SQLite the broker
    // writes, through the admin CLI.
    const listed = await runOrDie(adminGrant("list"), { env: composeEnv });
    const regrant = listed.stdout.trim().split("\n").slice(1)
      .map((line) => line.split("\t"))
      .find((cols) => cols[1] === repoIdentity && cols[3] === "password" && cols[4] === secondClientId);
    if (!regrant) throw new Error(`no post-approval grant for the second client:\n${listed.stdout}`);
    if (regrant[8] === adminApprovalId) {
      throw new Error(`the post-approval grant still carries the admin approval_id: ${adminApprovalId}`);
    }
    log(`SMOKE PASSED: 3. after removal the same call re-entered approval and wrote a new approval_id (${regrant[8]})`);

    // --- Spec grants (issue #25, ADR-0012) -------------------------------
    const specReference = "broven/secretary#25";
    const specRepo = mkdtempSync(join(scratch, "spec-repo-"));
    const noSpecRepo = mkdtempSync(join(scratch, "no-spec-repo-"));
    const specEnv = { ...secondEnv, SECRETARY_SPEC: specReference };
    const specExecArgv = (field: string, envName: string) => [
      join(REPO_ROOT, "cli", "scripts", "secretary"),
      "exec", "--reason", "spec-authorized unattended development smoke run",
      "--item", ITEM_NAME, `${field}=${envName}`,
      "--", "sh", probe,
    ];
    const specStatus = async () => {
      const statusRun = await run([
        join(REPO_ROOT, "cli", "scripts", "secretary"),
        "spec", "status", specReference, "--json",
      ], { env: cliEnv });
      if (statusRun.exitCode !== 0) throw new Error(`spec status failed: ${statusRun.stderr}`);
      return JSON.parse(statusRun.stdout) as {
        approved: Array<{ item: string; field: string; remaining_seconds: number }>;
      };
    };

    log("scenario S1: client A approves the spec for 7 days (auto-approver stands in for the Owner)");
    const specApproved = await run([
      join(REPO_ROOT, "cli", "scripts", "secretary"),
      "spec", "approve", specReference,
      "--item", ITEM_NAME, "password",
      "--reason", "smoke: unattended development needs this credential for a week",
    ], { env: cliEnv });
    if (specApproved.exitCode !== 0) {
      throw new Error(`spec approve failed (${specApproved.exitCode}): ${specApproved.stderr}`);
    }
    const statusAfterApprove = await specStatus();
    const approvedUnit = statusAfterApprove.approved.find(
      (entry) => entry.item === ITEM_NAME && entry.field === "password",
    );
    if (!approvedUnit) {
      throw new Error(`spec status has no approved ${ITEM_NAME}.password: ${JSON.stringify(statusAfterApprove)}`);
    }
    if (approvedUnit.remaining_seconds <= 6.9 * 24 * 3600) {
      throw new Error(`spec grant is not ~7 days: ${JSON.stringify(approvedUnit)}`);
    }
    log(`  CLI: ${specApproved.stdout.trim()}`);
    log(`SMOKE PASSED: S1. spec status reports ${ITEM_NAME}.password with ~7 days left (${approvedUnit.remaining_seconds}s)`);

    log("scenario S2: another client, another repo, SECRETARY_SPEC set → no approval (ordinary and inline)");
    const specOrdinary = await run(specExecArgv("password", "SMOKE_TOKEN"), { env: specEnv, cwd: specRepo });
    if (specOrdinary.exitCode !== 0) throw new Error(`spec ordinary exec failed: ${specOrdinary.stderr}`);
    if (specOrdinary.stdout !== SECRET_VALUE) {
      throw new Error(`spec ordinary exec child env mismatch: got ${JSON.stringify(specOrdinary.stdout)}`);
    }
    if (!specOrdinary.stderr.includes("本次命中已有授权")) {
      throw new Error(`spec ordinary exec did not reuse the grant; stderr: ${specOrdinary.stderr}`);
    }
    const specInline = await run([
      join(REPO_ROOT, "cli", "scripts", "secretary"),
      "exec", "--reason", "spec-authorized inline smoke run",
      "--item", ITEM_NAME, "password=SMOKE_TOKEN",
      "--", "sh", "-c", 'printf %s "$SMOKE_TOKEN"',
    ], { env: specEnv, cwd: specRepo });
    if (specInline.exitCode !== 0) throw new Error(`spec inline exec failed: ${specInline.stderr}`);
    if (specInline.stdout !== SECRET_VALUE) {
      throw new Error(`spec inline exec child env mismatch: got ${JSON.stringify(specInline.stdout)}`);
    }
    if (!specInline.stderr.includes("本次命中已有授权")) {
      throw new Error(`spec inline exec did not reuse the grant; stderr: ${specInline.stderr}`);
    }
    log(`SMOKE PASSED: S2. client B in another repo used ${ITEM_NAME}.password without approval, inline code included`);

    log("scenario S3: the same client without SECRETARY_SPEC must still ask");
    const withoutSpec = await run(specExecArgv("password", "SMOKE_TOKEN"), { env: secondEnv, cwd: noSpecRepo });
    if (withoutSpec.exitCode !== 0) throw new Error(`no-spec exec failed: ${withoutSpec.stderr}`);
    if (withoutSpec.stdout !== SECRET_VALUE) {
      throw new Error(`no-spec exec child env mismatch: got ${JSON.stringify(withoutSpec.stdout)}`);
    }
    if (withoutSpec.stderr.includes("本次命中已有授权")) {
      throw new Error(`no-spec exec must not reuse a spec grant; stderr: ${withoutSpec.stderr}`);
    }
    log("SMOKE PASSED: S3. without SECRETARY_SPEC the same field went through approval, not the fast path");

    log("scenario S4: a field the spec never listed must still ask");
    const unlisted = await run([
      join(REPO_ROOT, "cli", "scripts", "secretary"),
      "exec", "--reason", "spec must not cover a field it never listed",
      "--item", ITEM_NAME, "username=SMOKE_USER",
      "--", "sh", "-c", 'printf %s "$SMOKE_USER"',
    ], { env: specEnv, cwd: specRepo });
    if (unlisted.exitCode !== 0) throw new Error(`unlisted-field exec failed: ${unlisted.stderr}`);
    if (unlisted.stdout !== "smoke-user") {
      throw new Error(`unlisted-field exec child env mismatch: got ${JSON.stringify(unlisted.stdout)}`);
    }
    if (unlisted.stderr.includes("本次命中已有授权")) {
      throw new Error(`unlisted field must not reuse the spec grant; stderr: ${unlisted.stderr}`);
    }
    log("  （卡片文字「来自 spec」由 server/test/integration.test.ts 的 containment 测试覆盖；auto-approver 不渲染卡片）");
    log("SMOKE PASSED: S4. an unlisted field (username) went through approval despite SECRETARY_SPEC");

    log("scenario S4b: a whole item the spec never listed still asks, and the approval card carries the spec");
    const otherItem = await run([
      join(REPO_ROOT, "cli", "scripts", "secretary"),
      "exec", "--reason", "spec must not cover an item it never listed",
      "--item", OTHER_ITEM_NAME, "password=SMOKE_OTHER",
      "--", "sh", "-c", 'printf %s "$SMOKE_OTHER"',
    ], { env: specEnv, cwd: specRepo });
    if (otherItem.exitCode !== 0) throw new Error(`unlisted-item exec failed: ${otherItem.stderr}`);
    if (otherItem.stdout !== OTHER_SECRET_VALUE) {
      throw new Error(`unlisted-item exec child env mismatch: got ${JSON.stringify(otherItem.stdout)}`);
    }
    if (otherItem.stderr.includes("本次命中已有授权")) {
      throw new Error(`an unlisted item must not reuse the spec grant; stderr: ${otherItem.stderr}`);
    }
    // The auto-approver does not render Telegram, so observe the card object it
    // received: the dev log line names the item and the spec the card carried.
    const brokerLogs = await run([...COMPOSE, "logs", "--no-color", "broker"], { env: composeEnv });
    const brokerLogOutput = `${brokerLogs.stdout}\n${brokerLogs.stderr}`;
    const cardEvidence = brokerLogOutput.split("\n").find((line) =>
      line.includes("dev auto-approver") &&
      line.includes(`items=${OTHER_ITEM_NAME}`) &&
      line.includes(`spec=${specReference}`)
    );
    if (!cardEvidence) {
      throw new Error(`no auto-approver log proving the card carried the spec:\n${brokerLogOutput}`);
    }
    log(`  ${cardEvidence.trim()}`);
    log("SMOKE PASSED: S4b. an unlisted whole item went through approval and its card carried the spec");

    log("scenario S5: push the spec grant's expiry into the past; the S2 call must ask again");
    const expiryScript = [
      'const { Database } = require("bun:sqlite");',
      'const db = new Database("/data/secretary.sqlite");',
      `db.run("UPDATE secret_spec_grants SET expires_at = ? WHERE spec = ?", [Date.now() - 1000, ${JSON.stringify(specReference)}]);`,
      `const rows = db.query("SELECT expires_at FROM secret_spec_grants WHERE spec = ?").all(${JSON.stringify(specReference)});`,
      'if (rows.length === 0 || rows.some((row) => row.expires_at > Date.now())) { console.error("expiry not moved"); process.exit(1); }',
      'console.log("expired " + rows.length);',
    ].join("\n");
    const expiring = await runOrDie([
      ...COMPOSE, "exec", "-T", "broker", "bun", "-e", expiryScript,
    ], { env: composeEnv });
    const expiredRun = await run(specExecArgv("password", "SMOKE_TOKEN"), { env: specEnv, cwd: specRepo });
    if (expiredRun.exitCode !== 0) throw new Error(`post-expiry exec failed: ${expiredRun.stderr}`);
    if (expiredRun.stdout !== SECRET_VALUE) {
      throw new Error(`post-expiry exec child env mismatch: got ${JSON.stringify(expiredRun.stdout)}`);
    }
    if (expiredRun.stderr.includes("本次命中已有授权")) {
      throw new Error(`expired spec grant must not cover the request; stderr: ${expiredRun.stderr}`);
    }
    const statusAfterExpiry = await specStatus();
    if (statusAfterExpiry.approved.some((entry) => entry.item === ITEM_NAME && entry.field === "password")) {
      throw new Error(`spec status still lists the expired grant: ${JSON.stringify(statusAfterExpiry)}`);
    }
    log(`  ${expiring.stdout.trim()}`);
    log("SMOKE PASSED: S5. after expiry the same call went through approval and status dropped the unit");

    log("");
    log("SMOKE PASSED");
    log(`  exec #1 (auto-approval path): ${firstMs} ms`);
    log(`  exec #2 (fast path):          ${secondMs} ms`);
    log(`  long-term grant repo:         ${repoIdentity}`);
    log(`  total wall clock:             ${Date.now() - started} ms`);
  } finally {
    vaultwardenPort.release();
    brokerPort.release();
    if (process.env.SMOKE_KEEP === "1") {
      // No `return` here: returning from a finally block would swallow a
      // pending test failure. Just skip the cleanup.
      log("SMOKE_KEEP=1 — leaving the compose stack and secret files in place for debugging");
    } else {
      await cleanup(composeUp, scratch, composeEnv);
    }
  }
}

async function cleanup(composeUp: boolean, scratch: string, composeEnv: Record<string, string>): Promise<void> {
  if (composeUp) {
    log("tearing down compose project");
    await run([...COMPOSE, "down", "-v"], { env: composeEnv });
  }
  for (const name of ["bw_clientid", "bw_clientsecret", "bw_password", "telegram_bot_token"]) {
    rmSync(join(DEPLOY, "secrets", name), { force: true });
  }
  rmSync(TLS_DIR, { recursive: true, force: true });
  rmSync(scratch, { recursive: true, force: true });
}

await main();
