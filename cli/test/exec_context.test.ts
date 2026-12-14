import { afterEach, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { chmod, mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  buildGitContext,
  collectCallerContext,
  extractScriptCandidate,
  inspectScriptFile,
  isStdinCodeInvocation,
  main,
  type ClientDeps,
  type ExecContext,
  type GitInfo,
  type Keychain,
} from "../src/secretary.ts";

const ENVELOPE_INFO = new TextEncoder().encode("secretary:credential-envelope:v1");
const tempDirs: string[] = [];

afterEach(async () => {
  while (tempDirs.length) {
    const dir = tempDirs.pop()!;
    await rm(dir, { recursive: true, force: true });
  }
});

async function makeTempDir(prefix = "secretary-exec-ctx-"): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function sha256(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

function uuid(index: number): string {
  return `00000000-0000-4000-8000-${String(index).padStart(12, "0")}`;
}

async function encryptForClient(publicKeyJwk: JsonWebKey, credentials: Record<string, string>, requestId: string) {
  const clientPublicKey = await crypto.subtle.importKey(
    "jwk", publicKeyJwk, { name: "ECDH", namedCurve: "P-256" }, false, [],
  );
  const serverKeys = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"],
  );
  const sharedSecret = await crypto.subtle.deriveBits(
    { name: "ECDH", public: clientPublicKey }, serverKeys.privateKey, 256,
  );
  const hkdfKey = await crypto.subtle.importKey("raw", sharedSecret, "HKDF", false, ["deriveKey"]);
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const key = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: ENVELOPE_INFO },
    hkdfKey,
    { name: "AES-GCM", length: 256 }, false, ["encrypt"],
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: new TextEncoder().encode(`secretary:credential-envelope:v1\nrequest_id=${requestId}`),
      tagLength: 128,
    },
    key,
    new TextEncoder().encode(JSON.stringify(credentials)),
  );
  return {
    version: 1 as const,
    algorithm: "P256-HKDF-SHA256+A256GCM" as const,
    server_public_key: await crypto.subtle.exportKey("jwk", serverKeys.publicKey),
    salt: Buffer.from(salt).toString("base64url"),
    iv: Buffer.from(iv).toString("base64url"),
    ciphertext: Buffer.from(ciphertext).toString("base64url"),
  };
}

function makeTestDeps(overrides: Partial<ClientDeps> = {}) {
  const requests: Array<{ body: Record<string, unknown> }> = [];
  const spawns: Array<{ argv: string[]; cwd: string; env: Record<string, string>; stdinData?: Uint8Array }> = [];
  const stderr: string[] = [];
  const keychain: Keychain = {
    read: async () => null,
    write: async () => {},
    promptWrite: async () => {},
    delete: async () => {},
  };
  let nextId = 1;
  const deps: ClientDeps = {
    env: {
      HOME: "/Users/test",
      PATH: "/usr/bin:/bin",
      SENV_TARGET_PATH: "/usr/bin:/bin",
      SECRETARY_URL: "https://broker.example.com",
      SECRETARY_TOKEN: "test-token",
    },
    fetch: (async (_input: string | URL | Request, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
      requests.push({ body });
      const items = body.items as Array<{ bindings: Array<{ env: string }> }>;
      const credentials: Record<string, string> = {};
      for (const item of items) {
        for (const binding of item.bindings) credentials[binding.env] = `val-${binding.env}`;
      }
      return Response.json({
        approved: true,
        ttl: "once",
        expires_at: "2030-01-01T00:05:00.000Z",
        lease_id: "lease-1",
        credential_envelope: await encryptForClient(
          body.client_public_key_jwk as JsonWebKey,
          credentials,
          body.request_id as string,
        ),
      });
    }) as ClientDeps["fetch"],
    keychain,
    realpath: async (p) => p,
    stat: (async () => ({ isDirectory: () => true, isFile: () => false, size: 0 })) as never,
    now: () => Date.parse("2030-01-01T00:00:00.000Z"),
    randomUUID: () => uuid(nextId++),
    hostname: () => "devbox",
    username: () => "dev",
    gitRemote: () => "git@github.com:org/repo.git",
    stdinIsTTY: () => true,
    spawn: async (argv, cwd, env, stdinData) => {
      spawns.push({ argv, cwd, env, stdinData });
      return 0;
    },
    stdout: () => {},
    stderr: (m) => stderr.push(m),
    readStdin: async () => "",
    ...overrides,
  };
  return { deps, requests, spawns, stderr };
}

describe("exec_context: script inspection", () => {
  test("extracts script candidates across interpreters and env wrappers", () => {
    expect(extractScriptCandidate(["python3", "scripts/deploy.py", "--dry-run"])).toBe("scripts/deploy.py");
    expect(extractScriptCandidate(["env", "A=1", "bash", "/tmp/q.sh"])).toBe("/tmp/q.sh");
    expect(extractScriptCandidate(["./scripts/foo.py"])).toBe("./scripts/foo.py");
    expect(extractScriptCandidate(["/tmp/run.sh", "arg"])).toBe("/tmp/run.sh");
    expect(extractScriptCandidate(["bun", "run", "scripts/task.ts"])).toBe("scripts/task.ts");
    expect(extractScriptCandidate(["node", "--no-warnings", "run.mjs"])).toBe("run.mjs");
    expect(extractScriptCandidate(["php", "-f", "job.php"])).toBe("job.php");
    expect(extractScriptCandidate(["python3", "-"])).toBeUndefined();
    expect(extractScriptCandidate(["python3", "-c", "print(1)"])).toBeUndefined();
    expect(extractScriptCandidate(["bash", "-s"])).toBeUndefined();
    expect(extractScriptCandidate(["git", "push"])).toBeUndefined();
  });

  test("inspects real script file: preview, sha256, truncation, and git_status", async () => {
    const repoDir = await makeTempDir();
    const outsideDir = await makeTempDir();
    await mkdir(join(repoDir, "scripts"), { recursive: true });

    const cleanScript = join(repoDir, "scripts", "clean.py");
    const dirtyScript = join(repoDir, "scripts", "dirty.py");
    const untrackedScript = join(repoDir, "scripts", "untracked.py");
    const outsideScript = join(outsideDir, "q.sh");
    const longScript = join(repoDir, "scripts", "long.sh");
    const binFile = join(repoDir, "scripts", "bin.dat");
    const envFile = join(repoDir, ".env.local");

    await writeFile(cleanScript, "print('hello clean')\n");
    await writeFile(dirtyScript, "print('hello dirty')\n");
    await writeFile(untrackedScript, "print('hello untracked')\n");
    await writeFile(outsideScript, "#!/bin/sh\necho hi\n");
    await chmod(outsideScript, 0o755);
    await writeFile(longScript, "a".repeat(5000));
    await writeFile(binFile, new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 0x00, 0x01]));
    await writeFile(envFile, "SECRET=should-never-be-read\n");

    const { realpath, stat } = await import("node:fs/promises");
    const realRepo = await realpath(repoDir);
    const gitInfo: GitInfo = {
      toplevel: realRepo,
      branch: "main",
      commit: "abcdef1234567890",
      dirty: true,
      fileStatus: (rel) => {
        if (rel === "scripts/clean.py") return "tracked_clean";
        if (rel === "scripts/dirty.py") return "tracked_dirty";
        if (rel === "scripts/untracked.py") return "untracked";
        return "tracked_clean";
      },
    };

    const clean = await inspectScriptFile(["python3", "scripts/clean.py"], realRepo, gitInfo, { realpath, stat });
    expect(clean).toEqual({
      path: "scripts/clean.py",
      resolved_path: await realpath(cleanScript),
      sha256: sha256("print('hello clean')\n"),
      bytes: 21,
      preview: "print('hello clean')\n",
      truncated: false,
      git_status: "tracked_clean",
    });

    const dirty = await inspectScriptFile(["python3", "scripts/dirty.py"], realRepo, gitInfo, { realpath, stat });
    expect(dirty?.git_status).toBe("tracked_dirty");

    const untracked = await inspectScriptFile(["python3", "scripts/untracked.py"], realRepo, gitInfo, { realpath, stat });
    expect(untracked?.git_status).toBe("untracked");

    const outside = await inspectScriptFile([outsideScript], realRepo, gitInfo, { realpath, stat });
    expect(outside?.git_status).toBe("outside_repo");
    expect(outside?.preview).toContain("echo hi");

    const truncated = await inspectScriptFile(["sh", "scripts/long.sh"], realRepo, gitInfo, { realpath, stat });
    expect(truncated?.truncated).toBe(true);
    expect(truncated?.preview.length).toBe(4096);
    expect(truncated?.bytes).toBe(5000);
    expect(truncated?.sha256).toBe(sha256("a".repeat(5000)));

    // Binary, secret filenames, and non-existent files are skipped safely.
    expect(await inspectScriptFile(["./scripts/bin.dat"], realRepo, gitInfo, { realpath, stat })).toBeUndefined();
    expect(await inspectScriptFile(["sh", ".env.local"], realRepo, gitInfo, { realpath, stat })).toBeUndefined();
    expect(await inspectScriptFile(["python3", "does-not-exist.py"], realRepo, gitInfo, { realpath, stat })).toBeUndefined();
  });

  test("real git repo classifies tracked_clean, tracked_dirty, untracked, and outside_repo", async () => {
    const repoDir = await makeTempDir("secretary-git-");
    const outsideDir = await makeTempDir("secretary-out-");
    const git = (args: string[]) => {
      const r = Bun.spawnSync(["/usr/bin/git", "-C", repoDir, ...args], { stdout: "pipe", stderr: "pipe" });
      if (r.exitCode !== 0) throw new Error(`git ${args.join(" ")} failed: ${r.stderr.toString()}`);
      return r.stdout.toString().trim();
    };
    git(["init", "-b", "main"]);
    git(["config", "user.email", "test@example.com"]);
    git(["config", "user.name", "Test"]);
    await mkdir(join(repoDir, "scripts"), { recursive: true });
    await writeFile(join(repoDir, "scripts", "clean.py"), "print(1)\n");
    await writeFile(join(repoDir, "scripts", "dirty.py"), "print(2)\n");
    git(["add", "scripts/clean.py", "scripts/dirty.py"]);
    git(["commit", "-m", "init"]);
    // Modify dirty.py and create untracked.py + outside.sh
    await writeFile(join(repoDir, "scripts", "dirty.py"), "print(222)\n");
    await writeFile(join(repoDir, "scripts", "untracked.py"), "print(3)\n");
    const outsideScript = join(outsideDir, "outside.sh");
    await writeFile(outsideScript, "echo out\n");

    const { defaultDeps } = await import("../src/secretary.ts");
    const { realpath, stat } = await import("node:fs/promises");
    const realRepo = await realpath(repoDir);
    const gitInfo = defaultDeps.gitInfo!(join(realRepo, "scripts"));
    expect(gitInfo).toBeDefined();
    expect(gitInfo!.branch).toBe("main");
    expect(gitInfo!.dirty).toBe(true);

    const gitCtx = buildGitContext(gitInfo, join(realRepo, "scripts"));
    expect(gitCtx).toEqual({
      branch: "main",
      commit: gitInfo!.commit,
      dirty: true,
      repo_rel_cwd: "scripts",
    });

    const clean = await inspectScriptFile(["python3", "scripts/clean.py"], realRepo, gitInfo, { realpath, stat });
    const dirty = await inspectScriptFile(["python3", "scripts/dirty.py"], realRepo, gitInfo, { realpath, stat });
    const untracked = await inspectScriptFile(["python3", "scripts/untracked.py"], realRepo, gitInfo, { realpath, stat });
    const outside = await inspectScriptFile(["sh", outsideScript], realRepo, gitInfo, { realpath, stat });

    expect(clean?.git_status).toBe("tracked_clean");
    expect(dirty?.git_status).toBe("tracked_dirty");
    expect(untracked?.git_status).toBe("untracked");
    expect(outside?.git_status).toBe("outside_repo");
  });
});

describe("exec_context: stdin_code TOCTOU-free buffering", () => {
  test("buffers stdin before POST /v1/requests and forwards exact bytes to child", async () => {
    const payload = new TextEncoder().encode("import os\nprint(os.environ['API_KEY'])\n");
    let readOrder = 0;
    let stdinReadAt = 0;
    let fetchAt = 0;

    const { deps, requests, spawns } = makeTestDeps({
      stdinIsTTY: () => false,
      readStdinBytes: async () => {
        stdinReadAt = ++readOrder;
        return payload;
      },
    });
    const baseFetch = deps.fetch;
    deps.fetch = (async (input, init) => {
      fetchAt = ++readOrder;
      return await baseFetch(input, init);
    }) as ClientDeps["fetch"];

    const exit = await main([
      "--cwd", "/repo", "exec", "--reason", "run python snippet from piped stdin",
      "--item", "Example API", "password=API_KEY", "--", "python3", "-",
    ], deps);

    expect(exit).toBe(0);
    // Stdin MUST be buffered before POST /v1/requests is sent.
    expect(stdinReadAt).toBe(1);
    expect(fetchAt).toBe(2);

    const execCtx = requests[0].body.exec_context as ExecContext;
    expect(execCtx.stdin_code).toEqual({
      sha256: sha256(payload),
      bytes: payload.byteLength,
      preview: "import os\nprint(os.environ['API_KEY'])\n",
      truncated: false,
    });
    // Exact buffered bytes are forwarded to spawn.
    expect(spawns).toHaveLength(1);
    expect(spawns[0].stdinData).toEqual(payload);
  });

  test("truncates preview at 4096 chars while keeping full sha256 and exact child bytes", async () => {
    const longCode = "x = 1\n".repeat(1000); // 6000 bytes
    const payload = new TextEncoder().encode(longCode);
    const { deps, requests, spawns } = makeTestDeps({
      stdinIsTTY: () => false,
      readStdinBytes: async () => payload,
    });

    const exit = await main([
      "--cwd", "/repo", "exec", "--reason", "run large python script via stdin",
      "--item", "Example API", "password=API_KEY", "--", "bash", "-s",
    ], deps);

    expect(exit).toBe(0);
    const execCtx = requests[0].body.exec_context as ExecContext;
    expect(execCtx.stdin_code?.truncated).toBe(true);
    expect(execCtx.stdin_code?.preview.length).toBe(4096);
    expect(execCtx.stdin_code?.bytes).toBe(payload.byteLength);
    expect(execCtx.stdin_code?.sha256).toBe(sha256(payload));
    expect(spawns[0].stdinData).toEqual(payload);
  });

  test("fails closed when piped stdin code exceeds 64 KiB cap", async () => {
    const huge = new Uint8Array(64 * 1024 + 1).fill(0x61);
    const { deps, requests, spawns, stderr } = makeTestDeps({
      stdinIsTTY: () => false,
      readStdinBytes: async () => huge,
    });

    const exit = await main([
      "--cwd", "/repo", "exec", "--reason", "try oversized stdin code payload",
      "--item", "Example API", "password=API_KEY", "--", "python3", "-",
    ], deps);

    expect(exit).toBe(1);
    expect(requests).toHaveLength(0);
    expect(spawns).toHaveLength(0);
    expect(stderr.join("\n")).toContain("超过上限");
  });

  test("does not buffer stdin when command is not a stdin-code invocation or stdin is TTY", async () => {
    let readCalled = false;
    const { deps, requests, spawns } = makeTestDeps({
      stdinIsTTY: () => false,
      readStdinBytes: async () => {
        readCalled = true;
        return new Uint8Array();
      },
    });
    expect(isStdinCodeInvocation(["python3", "foo.py", "--out", "-"])).toBe(false);
    const exit = await main([
      "--cwd", "/repo", "exec", "--reason", "run normal script taking dash flag",
      "--item", "Example API", "password=API_KEY", "--", "python3", "foo.py", "--out", "-",
    ], deps);
    expect(exit).toBe(0);
    expect(readCalled).toBe(false);
    expect((requests[0].body.exec_context as ExecContext).stdin_code).toBeUndefined();
    expect(spawns[0].stdinData).toBeUndefined();
  });
});

describe("exec_context: caller identity inference", () => {
  test("infers hermes profile from HERMES_PROFILE or HERMES_HOME", () => {
    expect(collectCallerContext({ HERMES_PROFILE: "ops" }, "/work", () => "bash")).toEqual({
      caller: { hermes_profile: "ops", parent_process: "bash" },
      agent: "hermes:ops",
    });
    expect(collectCallerContext({ HERMES_HOME: "/home/dev/.hermes/profiles/secretary" }, "/work")).toEqual({
      caller: { hermes_profile: "secretary" },
      agent: "hermes:secretary",
    });
  });

  test("infers cotree, orca_bot, and parent_process agent fallback", () => {
    expect(collectCallerContext({ COTREE_TREE: "/trees/triage.ts", COTREE_RUN_ID: "run-123" }, "/work")).toEqual({
      caller: { cotree_tree: "/trees/triage.ts", cotree_run_id: "run-123" },
      agent: "cotree:triage.ts",
    });
    expect(collectCallerContext({ ORCA_BOT: "release-bot" }, "/work")).toEqual({
      caller: { orca_bot: "release-bot" },
      agent: "orca:release-bot",
    });
    expect(collectCallerContext({}, "/srv/orca-bots/deploy-bot/workspace")).toEqual({
      caller: { orca_bot: "deploy-bot" },
      agent: "orca:deploy-bot",
    });
    expect(collectCallerContext({}, "/work", () => "claude")).toEqual({
      caller: { parent_process: "claude" },
      agent: "claude",
    });
    expect(collectCallerContext({}, "/work", () => "codex")).toEqual({
      caller: { parent_process: "codex" },
      agent: "codex",
    });
    expect(collectCallerContext({}, "/work", () => "bash")).toEqual({
      caller: { parent_process: "bash" },
      agent: "code-agent",
    });
    expect(collectCallerContext({}, "/work")).toEqual({
      caller: undefined,
      agent: "code-agent",
    });
  });

  test("sends caller, git, cwd, and derived agent in POST /v1/requests", async () => {
    const { deps, requests } = makeTestDeps({
      env: {
        HOME: "/Users/test",
        PATH: "/usr/bin:/bin",
        SENV_TARGET_PATH: "/usr/bin:/bin",
        SECRETARY_URL: "https://broker.example.com",
        SECRETARY_TOKEN: "test-token",
        HERMES_PROFILE: "prod-ops",
        COTREE_RUN_ID: "run-99",
      },
      parentProcess: () => "hermes",
      gitInfo: () => ({
        toplevel: "/repo",
        branch: "feat/exec-context",
        commit: "deadbeef1234",
        dirty: false,
        fileStatus: () => "tracked_clean",
      }),
    });

    const exit = await main([
      "--cwd", "/repo/sub", "exec", "--reason", "check caller and git context wiring",
      "--item", "Example API", "password=API_KEY", "--", "gh", "api", "user",
    ], deps);

    expect(exit).toBe(0);
    expect(requests[0].body.agent).toBe("hermes:prod-ops");
    expect(requests[0].body.exec_context).toEqual({
      cwd: "/repo/sub",
      caller: {
        hermes_profile: "prod-ops",
        cotree_run_id: "run-99",
        parent_process: "hermes",
      },
      git: {
        branch: "feat/exec-context",
        commit: "deadbeef1234",
        dirty: false,
        repo_rel_cwd: "sub",
      },
    });
  });
});
