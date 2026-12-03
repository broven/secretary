// Pin the exit codes of the REAL installed entrypoint (the shell wrapper that
// execs the compiled binary), driven against a fake broker on loopback. This is
// the contract kickoff depends on: 0 approved / 1 denied / 75 not answered
// within the CLI's long-poll window.

import { afterEach, expect, test } from "bun:test";
import { mkdir } from "node:fs/promises";
import { dirname, join } from "node:path";

const REPO_ROOT = new URL("../..", import.meta.url).pathname.replace(/\/$/, "");
const WRAPPER = join(REPO_ROOT, "cli", "scripts", "secretary");
const CORE = join(REPO_ROOT, "cli", "bin", "secretary-core");
const SPEC = "acme/site#42";

type BrokerRequest = {
  spec?: string;
  items?: Array<{ name: string; fields: string[] }>;
};

let server: ReturnType<typeof Bun.serve> | undefined;
afterEach(() => {
  server?.stop(true);
  server = undefined;
});

let coreBuild: Promise<void> | undefined;

/** Compile the real binary the real wrapper execs (once per test process). */
function ensureCore(): Promise<void> {
  return coreBuild ??= buildCore();
}

async function buildCore(): Promise<void> {
  await mkdir(dirname(CORE), { recursive: true });
  const child = Bun.spawn([
    "bun", "build", "--compile",
    "--define", 'SECRETARY_BUILD_VERSION="test"',
    join(REPO_ROOT, "cli", "src", "secretary.ts"),
    "--outfile", CORE,
  ], { stdout: "pipe", stderr: "pipe" });
  const [stderr, exitCode] = await Promise.all([
    new Response(child.stderr).text(),
    child.exited,
  ]);
  if (exitCode !== 0) throw new Error(`building the CLI failed (${exitCode}): ${stderr}`);
}

async function startFakeBroker(
  respond: (body: BrokerRequest) => Response | Promise<Response>,
): Promise<{ url: string; requests: BrokerRequest[] }> {
  const requests: BrokerRequest[] = [];
  server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch: async (request) => {
      const url = new URL(request.url);
      if (request.method === "POST" && url.pathname === "/v1/spec-approvals") {
        const body = JSON.parse(await request.text()) as BrokerRequest;
        requests.push(body);
        return respond(body);
      }
      return new Response("not found", { status: 404 });
    },
  });
  return { url: `http://127.0.0.1:${server.port}`, requests };
}

async function runCli(
  url: string,
  options: { waitMs: number; hardTimeoutMs?: number } = { waitMs: 500 },
): Promise<{ exitCode: number | null; stdout: string; stderr: string }> {
  await ensureCore();
  const child = Bun.spawn([
    WRAPPER, "spec", "approve", SPEC,
    "--item", "Example API", "password",
  ], {
    cwd: REPO_ROOT,
    env: {
      HOME: process.env.HOME ?? "/",
      SECRETARY_URL: url,
      SECRETARY_TOKEN: "test-token",
      SECRETARY_CLIENT_ID: "test-client",
      SECRETARY_APPROVAL_WAIT_MS: String(options.waitMs),
    },
    stdout: "pipe",
    stderr: "pipe",
  });
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timedOut = new Promise<null>((resolve) => {
    timer = setTimeout(() => {
      child.kill();
      resolve(null);
    }, options.hardTimeoutMs ?? 5_000);
  });
  const [stdout, stderr, exitCode] = await Promise.all([
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
    Promise.race([child.exited, timedOut]),
  ]);
  clearTimeout(timer);
  return { exitCode, stdout, stderr };
}

test("the real wrapper exits 0 when the broker approves", async () => {
  const broker = await startFakeBroker(() => Response.json({
    approved: true,
    expires_at: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString(),
  }));
  const result = await runCli(broker.url, { waitMs: 1_000 });
  expect(result.exitCode).toBe(0);
  expect(result.stdout).toContain("已批准");
  expect(broker.requests).toHaveLength(1);
  expect(broker.requests[0]).toMatchObject({
    spec: SPEC,
    items: [{ name: "Example API", fields: ["password"] }],
  });
}, 10_000);

test("a wait above the default is rejected before any request is sent", async () => {
  const broker = await startFakeBroker(() => Response.json({
    approved: true,
    expires_at: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString(),
  }));
  const result = await runCli(broker.url, { waitMs: 75_001 });
  expect(result.exitCode).toBe(1);
  expect(result.stderr).toContain("75000");
  // Invalid configuration fails closed: the Broker never sees an ask.
  expect(broker.requests).toHaveLength(0);
}, 10_000);

test("the real wrapper exits 1 when the Owner denies", async () => {
  const broker = await startFakeBroker(() => Response.json({ approved: false, reason: "denied" }));
  const result = await runCli(broker.url, { waitMs: 1_000 });
  expect(result.exitCode).toBe(1);
  expect(result.stderr).toContain("拒绝");
}, 10_000);

test("the real wrapper exits 75 when nobody answers inside the long-poll window", async () => {
  const broker = await startFakeBroker(() => new Response(new ReadableStream<Uint8Array>({
    start(controller) {
      // Flush headers/first byte, then stay silent: the CLI's own body wait
      // is what ends this test.
      controller.enqueue(new TextEncoder().encode("\n"));
    },
  }), { headers: { "Content-Type": "application/json" } }));
  const result = await runCli(broker.url, { waitMs: 200, hardTimeoutMs: 3_000 });
  expect(result.exitCode).toBe(75);
  expect(result.stderr).toContain("卡片已推送");
  expect(result.stderr).toContain("仍然有效");
}, 10_000);
