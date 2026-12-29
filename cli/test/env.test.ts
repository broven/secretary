import { describe, expect, test } from "bun:test";
import { main, parseInvocation, type ClientDeps } from "../src/secretary.ts";

function makeTestDeps(fetchImpl: typeof fetch): {
  deps: ClientDeps;
  stdout: string[];
  stderr: string[];
} {
  const stdout: string[] = [];
  const stderr: string[] = [];
  const deps: ClientDeps = {
    env: {
      SECRETARY_URL: "https://secretary.example.test",
      SECRETARY_TOKEN: "tok-test",
    },
    fetch: fetchImpl,
    keychain: {
      read: async () => null,
      write: async () => {},
      promptWrite: async () => {},
      delete: async () => {},
    },
    platform: "linux",
    realpath: async (p) => p,
    stat: (async () => ({ isDirectory: () => true })) as unknown as ClientDeps["stat"],
    now: Date.now,
    randomUUID: () => "11111111-1111-4111-8111-111111111111",
    hostname: () => "sandbox-1",
    username: () => "sandbox",
    gitRemote: () => "https://github.com/example/infra.git",
    spawn: async () => 0,
    stdout: (s) => stdout.push(s),
    stderr: (s) => stderr.push(s),
    readStdin: async () => "",
    promptSecret: async () => "",
  };
  return { deps, stdout, stderr };
}

describe("secretary env CLI", () => {
  test("parses env open, grant, exec, status, close, caps, list", () => {
    const openInv = parseInvocation([
      "--cwd", "/work", "env", "open",
      "--caps", "k8s:readonly,ssh:infra", "--ttl", "30m", "--reason", "Deploy PR #445",
    ]);
    expect(openInv).toEqual({
      action: "env",
      cwd: "/work",
      envAction: "open",
      capabilities: ["k8s:readonly", "ssh:infra"],
      ttl: "30m",
      reason: "Deploy PR #445",
      json: false,
    });

    const execInv = parseInvocation([
      "--cwd", "/work", "env", "exec", "env_1234567890ab",
      "--cwd", "/work/repo", "--timeout", "90", "--", "kubectl", "get", "pods",
    ]);
    expect(execInv).toEqual({
      action: "env",
      cwd: "/work",
      envAction: "exec",
      envId: "env_1234567890ab",
      remoteCwd: "/work/repo",
      timeoutS: 90,
      command: ["kubectl", "get", "pods"],
    });
  });

  test("env open and env exec propagate output and remote exit code", async () => {
    const calls: Array<{ method: string; url: string; body?: unknown }> = [];
    const { deps, stdout, stderr } = makeTestDeps((async (url: string | URL | Request, init?: RequestInit) => {
      const u = String(url);
      calls.push({
        method: init?.method ?? "GET",
        url: u,
        body: init?.body ? JSON.parse(String(init.body)) : undefined,
      });
      if (u.endsWith("/v1/envs") && init?.method === "POST") {
        return new Response(
          JSON.stringify({
            status: "ready",
            env: {
              env_id: "env_abcdef012345",
              status: "running",
              pod_name: "bastion-abcdef012345",
              capabilities: [{ name: "k8s:readonly", status: "active", expires_at: "2026-12-29T13:00:00Z" }],
            },
          }),
          { status: 200, headers: { "X-Secretary-Env-Id": "env_abcdef012345" } },
        );
      }
      if (u.endsWith("/v1/envs/env_abcdef012345/exec")) {
        return new Response(
          JSON.stringify({ exit_code: 3, stdout: "out-line\n", stderr: "err-line\n", duration_ms: 5 }),
          { status: 200 },
        );
      }
      return new Response("{}", { status: 404 });
    }) as typeof fetch);

    const openExit = await main(
      ["--cwd", "/work", "env", "open", "--caps", "k8s:readonly", "--reason", "Check nodes"],
      deps,
    );
    expect(openExit).toBe(0);
    expect(stdout.join("")).toContain("env_id: env_abcdef012345");

    const execExit = await main(
      ["--cwd", "/work", "env", "exec", "env_abcdef012345", "--", "kubectl", "get", "nodes"],
      deps,
    );
    expect(execExit).toBe(3);
    expect(stdout.join("")).toContain("out-line");
    expect(stderr.join("\n")).toContain("err-line");
    expect(calls[1].body).toEqual({ command: ["kubectl", "get", "nodes"], timeout_s: 120 });
  });
});
