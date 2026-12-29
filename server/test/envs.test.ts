import { Database } from "bun:sqlite";
import { afterEach, describe, expect, test } from "bun:test";
import type { Approver, EnvApprovalCard, EnvApprovalDecision, EnvStatusNote } from "../src/approver.ts";
import { ClientRegistry } from "../src/clients.ts";
import { EnvBroker } from "../src/envs/broker.ts";
import { parseEnvConfigText } from "../src/envs/config.ts";
import { DefaultCapabilityIssuer } from "../src/envs/issuers.ts";
import { buildBastionPodManifest, type DaemonHealth, type K8sRuntime } from "../src/envs/k8s.ts";
import { EnvStore } from "../src/envs/store.ts";
import type { DaemonCapPayload, DaemonExecRequest, DaemonExecResponse } from "../src/envs/types.ts";
import { ENV_ID_HEADER, startHttpServer } from "../src/http.ts";
import { GrantStore } from "../src/grants.ts";
import { RequestBroker } from "../src/requests.ts";
import { valueKey, type Vault } from "../src/vault.ts";
import { WriteBroker } from "../src/writes.ts";

const SAMPLE_YAML = `
k8s:
  api_server: https://10.0.0.1:6443
  token_file: /run/secrets/k8s_token
  namespace: ops-bastion
  image: registry.local/secretary-bastion:latest
  tailscale_image: tailscale/tailscale:stable
  tailscale_mode: tun
  node_selector:
    topology.kubernetes.io/zone: home-lan
ssh_ca:
  key_file: /run/secrets/ssh_ca
tailscale:
  tailnet: "-"
  api_key_file: /run/secrets/ts_api_key
defaults:
  ttl_s: 1800
  max_ttl_s: 7200
  idle_timeout_s: 600
  exec_timeout_s: 60
  ready_timeout_s: 15
allow_dynamic_secrets: true
capabilities:
  k8s:readonly:
    kind: k8s
    description: Cluster read-only view
    service_account: jit-k8s-readonly
    namespace: ops-bastion
  ssh:infra:
    kind: ssh
    description: SSH to infra
    host: infra
    hostname: 198.51.100.10
    user: ops
    max_ttl_s: 600
  secret:windmill:
    kind: secret
    description: Windmill API token
    item: Windmill API
    fields:
      password: WINDMILL_TOKEN
  net:tailscale:
    kind: tailscale
    description: Ephemeral Tailnet node
    tags:
      - tag:ops-bastion
`;

class FakeK8sRuntime implements K8sRuntime {
  createdPods: Array<Record<string, unknown>> = [];
  deletedPods: string[] = [];
  putCaps: Array<{ pod: string; payload: DaemonCapPayload }> = [];
  deletedCaps: Array<{ pod: string; capName: string }> = [];
  execCalls: Array<{ pod: string; req: DaemonExecRequest }> = [];
  tokenRequests: Array<{ namespace: string; serviceAccount: string; expirationSeconds: number }> = [];

  async createPod(manifest: Record<string, unknown>): Promise<void> {
    this.createdPods.push(manifest);
  }
  async getPodPhase(): Promise<string | null> {
    return "Running";
  }
  async deletePod(podName: string): Promise<void> {
    this.deletedPods.push(podName);
  }
  async createTokenRequest(input: {
    namespace: string;
    serviceAccount: string;
    expirationSeconds: number;
  }): Promise<{ token: string; expirationTimestamp: string }> {
    this.tokenRequests.push(input);
    return {
      token: `fake-k8s-token-${input.serviceAccount}`,
      expirationTimestamp: new Date(Date.now() + input.expirationSeconds * 1000).toISOString(),
    };
  }
  async daemonHealth(): Promise<DaemonHealth> {
    return { ok: true, ssh_public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKey bastion" };
  }
  async daemonPutCap(podName: string, _token: string, payload: DaemonCapPayload): Promise<void> {
    this.putCaps.push({ pod: podName, payload });
  }
  async daemonDeleteCap(podName: string, _token: string, capName: string): Promise<void> {
    this.deletedCaps.push({ pod: podName, capName });
  }
  async daemonExec(podName: string, _token: string, req: DaemonExecRequest): Promise<DaemonExecResponse> {
    this.execCalls.push({ pod: podName, req });
    return {
      exit_code: 0,
      stdout: `ran:${req.command.join(" ")}\n`,
      stderr: "",
      duration_ms: 12,
    };
  }
}

function makeFakeVault(): Vault {
  return {
    catalog: async () => [],
    resolveByName: async (names) =>
      names.map((name) => ({
        item_id: `id-${name}`,
        name,
        description: "",
        fields: ["password"],
        how_to_get: "",
        created_at: new Date().toISOString(),
        revision: "rev-1",
      })),
    readValues: async (units) => {
      const map = new Map<string, string>();
      for (const u of units) {
        map.set(valueKey(u.item_id, u.field), `val-${u.item_id}-${u.field}`);
      }
      return map;
    },
    findItemsByName: async () => [],
    createItem: async () => {},
    replaceItem: async () => {},
    trashItem: async () => {},
  };
}

describe("ephemeral capability environments", () => {
  const servers: Array<{ stop(close?: boolean): void }> = [];

  afterEach(() => {
    while (servers.length > 0) servers.pop()?.stop(true);
  });

  test("parseEnvConfigText parses all 4 capability kinds and rejects invalid input", () => {
    const cfg = parseEnvConfigText(SAMPLE_YAML);
    expect(Object.keys(cfg.capabilities)).toEqual([
      "k8s:readonly",
      "ssh:infra",
      "secret:windmill",
      "net:tailscale",
    ]);
    expect(cfg.allow_dynamic_secrets).toBe(true);
    expect(() => parseEnvConfigText("k8s: {}")).toThrow();
    expect(() =>
      parseEnvConfigText(SAMPLE_YAML.replace("tag:ops-bastion", "not-a-tag")),
    ).toThrow(/invalid tag/);
  });

  test("buildBastionPodManifest enforces least-privilege security invariants", () => {
    const cfg = parseEnvConfigText(SAMPLE_YAML);
    const pod = buildBastionPodManifest({
      config: cfg.k8s,
      envId: "env_abcdef012345",
      podName: "bastion-abcdef012345",
      daemonToken: "tok",
      ttlSeconds: 1800,
      clientName: "omnigent",
    }) as { spec: Record<string, unknown> };
    expect(pod.spec.automountServiceAccountToken).toBe(false);
    expect(pod.spec.activeDeadlineSeconds).toBe(1860);
    expect(pod.spec.restartPolicy).toBe("Never");
    const containers = pod.spec.containers as Array<{ name: string; securityContext: Record<string, unknown> }>;
    expect(containers.map((c) => c.name)).toEqual(["bastion", "tailscaled"]);
    expect(containers[0].securityContext.runAsNonRoot).toBe(true);
    expect(containers[0].securityContext.allowPrivilegeEscalation).toBe(false);
  });

  test("full lifecycle over HTTP: open -> exec -> hot-grant -> cap expire -> close", async () => {
    let clock = Date.parse("2026-12-29T12:00:00Z");
    const db = new Database(":memory:");
    const clients = new ClientRegistry(db);
    const grants = new GrantStore(db);
    const envStore = new EnvStore(db, () => clock);
    const c1 = clients.add("omnigent-sandbox");
    const c2 = clients.add("other-agent");

    const k8s = new FakeK8sRuntime();
    const cfg = parseEnvConfigText(SAMPLE_YAML);
    const vault = makeFakeVault();
    const tsRequests: Array<{ url: string; body: string }> = [];

    const issuer = new DefaultCapabilityIssuer({
      config: cfg,
      k8s,
      vault,
      readFile: (p) => `file-content:${p}`,
      signSshCert: async (input) => `ssh-ed25519-cert-v01@openssh.com FAKECERT ${input.principals.join(",")}`,
      fetch: (async (url: string | URL | Request, init?: RequestInit) => {
        tsRequests.push({ url: String(url), body: String(init?.body ?? "") });
        return new Response(JSON.stringify({ key: "tskey-auth-ephemeral-fake" }), { status: 200 });
      }) as typeof fetch,
    });

    const seenCards: EnvApprovalCard[] = [];
    const seenNotes: EnvStatusNote[] = [];
    let nextDecision: EnvApprovalDecision = {
      approved: true,
      ttl: "30m",
      decided_by: "owner-1",
      decided_at: new Date(clock).toISOString(),
    };
    const approver: Approver = {
      requestApproval: async () => ({ approved: false, reason: "denied" }),
      notifySighting: async () => {},
      requestWriteApproval: async () => ({ approved: false, reason: "denied" }),
      notifyWrite: async () => {},
      requestEnvApproval: async (card) => {
        seenCards.push(card);
        return nextDecision;
      },
      notifyEnv: async (note) => {
        seenNotes.push(note);
      },
      start() {},
      stop() {},
    };

    const envBroker = new EnvBroker({
      config: cfg,
      store: envStore,
      k8s,
      issuer,
      approver,
      approvalTimeoutMs: 60_000,
      now: () => clock,
      sleep: async () => {},
      log: () => {},
    });

    const server = startHttpServer({
      clients,
      broker: new RequestBroker({ vault, grants, approver, approvalTimeoutMs: 60_000, log: () => {} }),
      writes: new WriteBroker({ vault, grants, approver, approvalTimeoutMs: 60_000, entryTtlMs: 60_000, log: () => {} }),
      vault,
      envs: envBroker,
      hostname: "127.0.0.1",
      port: 0,
      approvalTimeoutMs: 60_000,
      log: () => {},
    });
    servers.push(server);
    const base = `http://127.0.0.1:${server.port}`;

    // 1. Capabilities catalog
    const capsRes = await fetch(`${base}/v1/envs/capabilities`, {
      headers: { Authorization: `Bearer ${c1.token}` },
    });
    expect(capsRes.status).toBe(200);
    const capsJson = (await capsRes.json()) as { capabilities: Array<{ name: string }> };
    expect(capsJson.capabilities.map((c) => c.name)).toContain("k8s:readonly");

    // 2. Open env with k8s:readonly
    const openRes = await fetch(`${base}/v1/envs`, {
      method: "POST",
      headers: { Authorization: `Bearer ${c1.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        capabilities: ["k8s:readonly"],
        ttl: "30m",
        reason: "Verify cluster state before deploy",
        repo: "github.com/example/infra",
      }),
    });
    expect(openRes.status).toBe(200);
    const advertisedEnvId = openRes.headers.get(ENV_ID_HEADER);
    expect(advertisedEnvId).toMatch(/^env_[a-f0-9]{12}$/);
    const openJson = JSON.parse((await openRes.text()).trim()) as { status: string; env: { env_id: string; status: string } };
    expect(openJson.status).toBe("ready");
    expect(openJson.env.env_id).toBe(advertisedEnvId!);
    expect(k8s.createdPods).toHaveLength(1);
    expect(k8s.putCaps).toHaveLength(1);
    expect(k8s.putCaps[0].payload.kind).toBe("k8s");

    // 3. Exec on env & verify cross-client isolation
    const foreignRes = await fetch(`${base}/v1/envs/${advertisedEnvId}/exec`, {
      method: "POST",
      headers: { Authorization: `Bearer ${c2.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ command: ["kubectl", "get", "nodes"] }),
    });
    expect(foreignRes.status).toBe(404);

    const execRes = await fetch(`${base}/v1/envs/${advertisedEnvId}/exec`, {
      method: "POST",
      headers: { Authorization: `Bearer ${c1.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ command: ["kubectl", "get", "nodes"] }),
    });
    expect(execRes.status).toBe(200);
    const execJson = (await execRes.json()) as DaemonExecResponse;
    expect(execJson.exit_code).toBe(0);
    expect(execJson.stdout).toBe("ran:kubectl get nodes\n");
    expect(envStore.listAudit(advertisedEnvId!)).toHaveLength(1);

    // 4. Hot-grant ssh:infra + secret:windmill + net:tailscale on the SAME Pod
    const grantRes = await fetch(`${base}/v1/envs/${advertisedEnvId}/grant`, {
      method: "POST",
      headers: { Authorization: `Bearer ${c1.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        capabilities: ["ssh:infra", "secret:windmill", "net:tailscale"],
        ttl: "30m",
        reason: "Need SSH to infra and Tailscale access",
      }),
    });
    expect(grantRes.status).toBe(200);
    const grantJson = JSON.parse((await grantRes.text()).trim()) as { status: string; env: { capabilities: unknown[] } };
    expect(grantJson.status).toBe("granted");
    expect(k8s.createdPods).toHaveLength(1); // NEVER recreated!
    expect(k8s.putCaps).toHaveLength(4);
    expect(tsRequests).toHaveLength(1);
    expect(tsRequests[0].body).toContain("tag:ops-bastion");
    expect(seenCards[1].mode).toBe("grant");
    expect(seenCards[1].existing_capabilities).toEqual(["k8s:readonly"]);

    // 5. Individual cap TTL sweep: ssh:infra has max_ttl_s=600 (10m), while env has 30m
    clock += 601 * 1000;
    // Keep env active so idle timeout doesn't trigger yet
    envStore.touchActivity(advertisedEnvId!);
    const swept = await envBroker.sweep();
    expect(swept.expiredCaps).toBe(1);
    expect(swept.closedEnvs).toBe(0);
    expect(k8s.deletedCaps.some((d) => d.capName === "ssh:infra")).toBe(true);

    // 6. Close env -> logs out tailscale & deletes Pod
    const closeRes = await fetch(`${base}/v1/envs/${advertisedEnvId}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${c1.token}` },
    });
    expect(closeRes.status).toBe(200);
    expect(k8s.deletedCaps.some((d) => d.capName === "net:tailscale")).toBe(true);
    expect(k8s.deletedPods).toHaveLength(1);
    expect(seenNotes.length).toBeGreaterThanOrEqual(3);

    // 7. Denied open never creates a Pod
    nextDecision = { approved: false, reason: "denied" };
    const denyRes = await fetch(`${base}/v1/envs`, {
      method: "POST",
      headers: { Authorization: `Bearer ${c1.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        capabilities: ["k8s:readonly"],
        reason: "Should be denied",
      }),
    });
    const denyJson = JSON.parse((await denyRes.text()).trim()) as { status: string };
    expect(denyJson.status).toBe("denied");
    expect(k8s.createdPods).toHaveLength(1);
  });
});
