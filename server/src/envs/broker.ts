// EnvBroker: orchestrates approval-gated ephemeral capability-mounted
// environments (open -> hot-grant -> exec -> close / TTL & idle sweep).

import { randomBytes } from "node:crypto";
import type { Approver, EnvCardCap, EnvListEntry } from "../approver.ts";
export type EnvClient = { client_id: string; name: string };
import { resolveCapabilitySpec, type CapabilityIssuer } from "./issuers.ts";
import { buildBastionPodManifest, type K8sRuntime } from "./k8s.ts";
import type { EnvStore } from "./store.ts";
import {
  envTtlSeconds,
  isEnvTtl,
  type CapabilitySpec,
  type DaemonExecResponse,
  type EnvCapabilitySummary,
  type EnvConfig,
  type EnvTtl,
  type EnvView,
} from "./types.ts";

const MIN_REASON_LEN = 4;
const MAX_REASON_LEN = 2000;
const MAX_CAPS_PER_REQUEST = 16;
const MAX_CMD_ARGV = 200;
const MAX_ARG_LEN = 8192;
const ENV_ID_RE = /^env_[a-f0-9]{12}$/;

export class EnvError extends Error {
  readonly status: number;
  constructor(message: string, status = 400) {
    super(message);
    this.name = "EnvError";
    this.status = status;
  }
}

export type EnvBrokerDeps = {
  config: EnvConfig;
  store: EnvStore;
  k8s: K8sRuntime;
  issuer: CapabilityIssuer;
  approver: Approver;
  approvalTimeoutMs: number;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  log?: (msg: string) => void;
};

type ParsedOpenInput = {
  capabilities: Array<{ name: string; spec: CapabilitySpec }>;
  requested_ttl: EnvTtl;
  reason: string;
  repo: string;
  host: string;
  user: string;
  agent?: string;
};

type ParsedGrantInput = {
  capabilities: Array<{ name: string; spec: CapabilitySpec }>;
  requested_ttl: EnvTtl;
  reason: string;
};

function asObj(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new EnvError("请求体必须是 JSON 对象", 400);
  }
  return value as Record<string, unknown>;
}

function parseReason(raw: unknown): string {
  if (typeof raw !== "string") throw new EnvError("缺少 reason（申请理由）", 400);
  const trimmed = raw.trim();
  if (trimmed.length < MIN_REASON_LEN || trimmed.length > MAX_REASON_LEN) {
    throw new EnvError(`reason 长度需在 ${MIN_REASON_LEN}~${MAX_REASON_LEN} 字符之间`, 400);
  }
  return trimmed;
}

function parseRequestedTtl(raw: unknown, defaultTtlS: number): EnvTtl {
  if (raw === undefined || raw === null || raw === "") {
    if (defaultTtlS <= 900) return "15m";
    if (defaultTtlS <= 1800) return "30m";
    if (defaultTtlS <= 3600) return "1h";
    return "2h";
  }
  if (!isEnvTtl(raw)) {
    throw new EnvError(`不支持的 ttl "${String(raw)}"，可选值：15m / 30m / 1h / 2h`, 400);
  }
  return raw;
}

function parseCapabilities(
  config: EnvConfig,
  raw: unknown,
): Array<{ name: string; spec: CapabilitySpec }> {
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new EnvError("capabilities 必须是非空数组", 400);
  }
  if (raw.length > MAX_CAPS_PER_REQUEST) {
    throw new EnvError(`单次最多申请 ${MAX_CAPS_PER_REQUEST} 项能力`, 400);
  }
  const seen = new Set<string>();
  const out: Array<{ name: string; spec: CapabilitySpec }> = [];
  for (const item of raw) {
    if (typeof item !== "string" || !item.trim()) {
      throw new EnvError("capability 名称必须是非空字符串", 400);
    }
    const name = item.trim();
    if (seen.has(name)) continue;
    seen.add(name);
    const spec = resolveCapabilitySpec(config, name);
    if (!spec) {
      throw new EnvError(`未知能力 "${name}"（可用 secretary env caps 查看已配置能力）`, 400);
    }
    if (spec.kind === "tailscale" && !config.k8s.tailscale_image) {
      throw new EnvError(`能力 "${name}" 需要服务端配置 k8s.tailscale_image`, 400);
    }
    out.push({ name, spec });
  }
  return out;
}

function shortStr(raw: unknown, fallback: string): string {
  if (typeof raw !== "string") return fallback;
  const trimmed = raw.trim().slice(0, 200);
  return trimmed || fallback;
}

function capCards(caps: Array<{ name: string; spec: CapabilitySpec }>): EnvCardCap[] {
  return caps.map(({ name, spec }) => ({
    name,
    kind: spec.kind,
    description: spec.description,
  }));
}

export class EnvBroker {
  private readonly deps: EnvBrokerDeps;
  private readonly now: () => number;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly log: (msg: string) => void;

  constructor(deps: EnvBrokerDeps) {
    this.deps = deps;
    this.now = deps.now ?? Date.now;
    this.sleep = deps.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
    this.log = deps.log ?? ((msg) => console.log(`[secretary:env] ${msg}`));
  }

  listCapabilities(): EnvCapabilitySummary[] {
    return Object.entries(this.deps.config.capabilities)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([name, spec]) => ({
        name,
        kind: spec.kind,
        ...(spec.description ? { description: spec.description } : {}),
        ...(spec.max_ttl_s ? { max_ttl_s: spec.max_ttl_s } : {}),
      }));
  }

  /** Validate open request synchronously and return env_id immediately so HTTP
   * long-poll can advertise X-Secretary-Env-Id on byte 0 (ADR-0006). */
  open(
    rawBody: unknown,
    client: EnvClient,
  ): { env_id: string; pending: Promise<{ status: string; env: EnvView; error?: string }> } {
    const obj = asObj(rawBody);
    const parsed: ParsedOpenInput = {
      capabilities: parseCapabilities(this.deps.config, obj.capabilities),
      requested_ttl: parseRequestedTtl(obj.ttl, this.deps.config.defaults.ttl_s),
      reason: parseReason(obj.reason),
      repo: shortStr(obj.repo, "unknown"),
      host: shortStr(obj.host, "unknown"),
      user: shortStr(obj.user, "unknown"),
      agent: typeof obj.agent === "string" && obj.agent.trim() ? obj.agent.trim().slice(0, 100) : undefined,
    };

    if (!this.deps.approver.requestEnvApproval) {
      throw new EnvError("当前 Approver 未实现环境审批接口", 501);
    }

    const shortHex = randomBytes(6).toString("hex");
    const envId = `env_${shortHex}`;
    const podName = `bastion-${shortHex}`;

    this.deps.store.createPending({
      env_id: envId,
      client_id: client.client_id,
      client_name: client.name,
      repo: parsed.repo,
      host: parsed.host,
      user: parsed.user,
      agent: parsed.agent,
      pod_name: podName,
      reason: parsed.reason,
    });

    const pending = this.runOpenLifecycle(envId, podName, parsed, client);
    return { env_id: envId, pending };
  }

  private async runOpenLifecycle(
    envId: string,
    podName: string,
    input: ParsedOpenInput,
    client: EnvClient,
  ): Promise<{ status: string; env: EnvView; error?: string }> {
    const cardId = `open_${envId}`;
    const deadlineIso = new Date(this.now() + this.deps.approvalTimeoutMs).toISOString();
    const decision = await this.deps.approver.requestEnvApproval!(
      {
        id: cardId,
        env_id: envId,
        mode: "open",
        requested_ttl: input.requested_ttl,
        capabilities: capCards(input.capabilities),
        reason: input.reason,
        repo: input.repo,
        host: input.host,
        user: input.user,
        agent: input.agent,
        client_name: client.name,
        expires_at: deadlineIso,
      },
      this.deps.approvalTimeoutMs,
    );

    if (!decision.approved) {
      const closeReason = decision.reason === "timeout" ? "approval_timeout" : "denied";
      this.deps.store.markTerminal(envId, "denied", closeReason);
      return {
        status: decision.reason === "timeout" ? "timeout" : "denied",
        env: this.deps.store.toView(this.deps.store.get(envId)!),
      };
    }

    const effectiveTtlS = Math.min(envTtlSeconds(decision.ttl), this.deps.config.defaults.max_ttl_s);
    const expiresAtMs = this.now() + effectiveTtlS * 1000;
    const daemonToken = randomBytes(32).toString("hex");
    this.deps.store.markProvisioning(envId, daemonToken, expiresAtMs, decision.decided_by);

    try {
      const manifest = buildBastionPodManifest({
        config: this.deps.config.k8s,
        envId,
        podName,
        daemonToken,
        ttlSeconds: effectiveTtlS,
        clientName: client.name,
      });
      await this.deps.k8s.createPod(manifest);
      const sshPubKey = await this.waitForDaemonReady(podName, daemonToken);
      this.deps.store.markRunning(envId, sshPubKey);

      for (const { name, spec } of input.capabilities) {
        const capTtlS = Math.min(effectiveTtlS, spec.max_ttl_s ?? effectiveTtlS);
        const payload = await this.deps.issuer.issue({
          envId,
          capName: name,
          spec,
          ttlSeconds: capTtlS,
          sshPublicKey: sshPubKey,
        });
        await this.deps.k8s.daemonPutCap(podName, daemonToken, payload);
        this.deps.store.upsertCapGrant({
          env_id: envId,
          cap_name: name,
          cap_kind: spec.kind,
          expires_at_ms: this.now() + capTtlS * 1000,
          decided_by: decision.decided_by,
        });
      }

      const view = this.deps.store.toView(this.deps.store.get(envId)!);
      await this.safeNotify({
        env_id: envId,
        headline: "临时高权限环境已就绪",
        capabilities: input.capabilities.map((c) => c.name),
        expires_at: view.expires_at,
        client_name: client.name,
        repo: input.repo,
        killable: true,
      });
      this.log(`env ${envId} running on pod ${podName} (${input.capabilities.map((c) => c.name).join(",")})`);
      return { status: "ready", env: view };
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      this.log(`env ${envId} provisioning failed: ${message}`);
      await this.deps.k8s.deletePod(podName).catch(() => undefined);
      this.deps.store.markTerminal(envId, "failed", message.slice(0, 300));
      return {
        status: "failed",
        error: message,
        env: this.deps.store.toView(this.deps.store.get(envId)!),
      };
    }
  }

  private async waitForDaemonReady(podName: string, daemonToken: string): Promise<string> {
    const deadline = this.now() + this.deps.config.defaults.ready_timeout_s * 1000;
    let lastError = "pod did not become ready";
    while (this.now() < deadline) {
      try {
        const health = await this.deps.k8s.daemonHealth(podName, daemonToken);
        if (health.ok && health.ssh_public_key) {
          return health.ssh_public_key;
        }
      } catch (error) {
        lastError = error instanceof Error ? error.message : String(error);
      }
      const phase = await this.deps.k8s.getPodPhase(podName).catch(() => null);
      if (phase === "Failed" || phase === "Succeeded") {
        throw new Error(`bastion pod ${podName} exited early with phase ${phase}`);
      }
      await this.sleep(1000);
    }
    throw new Error(`bastion pod ${podName} ready timeout: ${lastError}`);
  }

  /** Hot-attach additional capabilities to an already-running ephemeral env. */
  grant(
    envId: string,
    rawBody: unknown,
    client: EnvClient,
  ): Promise<{ status: string; env: EnvView; error?: string }> {
    const env = this.requireOwnedEnv(envId, client);
    if (env.status !== "running" || !env.daemon_token || !env.ssh_public_key) {
      throw new EnvError(`环境 ${envId} 当前状态为 ${env.status}，无法追加权限`, 409);
    }
    const obj = asObj(rawBody);
    const parsed: ParsedGrantInput = {
      capabilities: parseCapabilities(this.deps.config, obj.capabilities),
      requested_ttl: parseRequestedTtl(obj.ttl, this.deps.config.defaults.ttl_s),
      reason: parseReason(obj.reason),
    };
    if (!this.deps.approver.requestEnvApproval) {
      throw new EnvError("当前 Approver 未实现环境审批接口", 501);
    }
    return this.runGrantLifecycle(env.env_id, parsed, client);
  }

  private async runGrantLifecycle(
    envId: string,
    input: ParsedGrantInput,
    client: EnvClient,
  ): Promise<{ status: string; env: EnvView; error?: string }> {
    const env = this.deps.store.get(envId);
    if (!env || env.status !== "running") {
      throw new EnvError(`环境 ${envId} 已结束`, 409);
    }
    const existing = this.deps.store.listCaps(envId, true).map((c) => c.cap_name);
    const cardId = `gr_${envId}_${randomBytes(3).toString("hex")}`;
    const decision = await this.deps.approver.requestEnvApproval!(
      {
        id: cardId,
        env_id: envId,
        mode: "grant",
        requested_ttl: input.requested_ttl,
        capabilities: capCards(input.capabilities),
        existing_capabilities: existing,
        reason: input.reason,
        repo: env.repo,
        host: env.host,
        user: env.user,
        agent: env.agent,
        client_name: client.name,
        expires_at: new Date(this.now() + this.deps.approvalTimeoutMs).toISOString(),
      },
      this.deps.approvalTimeoutMs,
    );

    if (!decision.approved) {
      return {
        status: decision.reason === "timeout" ? "timeout" : "denied",
        env: this.deps.store.toView(this.deps.store.get(envId)!),
      };
    }

    // Re-read env after approval wait in case it was closed/expired meanwhile.
    const live = this.deps.store.get(envId);
    if (!live || live.status !== "running" || !live.daemon_token || !live.ssh_public_key) {
      return {
        status: "closed",
        error: "环境在审批期间已关闭或过期",
        env: this.deps.store.toView(live ?? env),
      };
    }

    const remainingEnvS = live.expires_at
      ? Math.max(60, Math.floor((Date.parse(live.expires_at) - this.now()) / 1000))
      : this.deps.config.defaults.ttl_s;
    const approvedS = Math.min(envTtlSeconds(decision.ttl), this.deps.config.defaults.max_ttl_s);
    // Individual capability TTL never outlives the Pod's hard activeDeadlineSeconds.
    const capBaseS = Math.min(approvedS, remainingEnvS);

    try {
      for (const { name, spec } of input.capabilities) {
        const capTtlS = Math.min(capBaseS, spec.max_ttl_s ?? capBaseS);
        const payload = await this.deps.issuer.issue({
          envId,
          capName: name,
          spec,
          ttlSeconds: capTtlS,
          sshPublicKey: live.ssh_public_key,
        });
        await this.deps.k8s.daemonPutCap(live.pod_name, live.daemon_token, payload);
        this.deps.store.upsertCapGrant({
          env_id: envId,
          cap_name: name,
          cap_kind: spec.kind,
          expires_at_ms: this.now() + capTtlS * 1000,
          decided_by: decision.decided_by,
        });
      }
      this.deps.store.touchActivity(envId);
      const view = this.deps.store.toView(this.deps.store.get(envId)!);
      await this.safeNotify({
        env_id: envId,
        headline: `已热追加能力（+${input.capabilities.map((c) => c.name).join(", ")}）`,
        capabilities: this.deps.store.listCaps(envId, true).map((c) => c.cap_name),
        expires_at: view.expires_at,
        client_name: client.name,
        repo: live.repo,
        killable: true,
      });
      this.log(`env ${envId} hot-granted ${input.capabilities.map((c) => c.name).join(",")}`);
      return { status: "granted", env: view };
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      this.log(`env ${envId} hot-grant failed: ${message}`);
      return {
        status: "failed",
        error: message,
        env: this.deps.store.toView(this.deps.store.get(envId)!),
      };
    }
  }

  async exec(
    envId: string,
    rawBody: unknown,
    client: EnvClient,
  ): Promise<DaemonExecResponse> {
    const env = this.requireOwnedEnv(envId, client);
    if (env.status !== "running" || !env.daemon_token) {
      throw new EnvError(`环境 ${envId} 当前状态为 ${env.status}，无法执行命令`, 409);
    }
    const obj = asObj(rawBody);
    const cmdRaw = obj.command;
    if (!Array.isArray(cmdRaw) || cmdRaw.length === 0 || cmdRaw.length > MAX_CMD_ARGV) {
      throw new EnvError(`command 必须是 1~${MAX_CMD_ARGV} 项的字符串数组`, 400);
    }
    const command = cmdRaw.map((entry) => {
      if (typeof entry !== "string" || entry.length > MAX_ARG_LEN) {
        throw new EnvError("command 参数不合法或超长", 400);
      }
      return entry;
    });
    const cwd = typeof obj.cwd === "string" && obj.cwd.trim() ? obj.cwd.trim().slice(0, 500) : undefined;
    const reqTimeout = typeof obj.timeout_s === "number" && Number.isInteger(obj.timeout_s)
      ? Math.max(1, Math.min(obj.timeout_s, 600))
      : this.deps.config.defaults.exec_timeout_s;

    this.deps.store.touchActivity(envId);
    const result = await this.deps.k8s.daemonExec(
      env.pod_name,
      env.daemon_token,
      { command, cwd, timeout_s: reqTimeout },
      (reqTimeout + 15) * 1000,
    );
    this.deps.store.touchActivity(envId);
    this.deps.store.recordAudit({
      env_id: envId,
      client_id: client.client_id,
      command,
      cwd,
      exit_code: result.exit_code,
      duration_ms: result.duration_ms,
    });
    return result;
  }

  getStatus(envId: string, client: EnvClient): EnvView {
    const env = this.requireOwnedEnv(envId, client);
    return this.deps.store.toView(env);
  }

  listForClient(client: EnvClient): EnvView[] {
    return this.deps.store.listForClient(client.client_id, 20).map((e) => this.deps.store.toView(e));
  }

  listLiveForOwner(): EnvListEntry[] {
    return this.deps.store.listLive().map((e) => ({
      env_id: e.env_id,
      status: e.status,
      client_name: e.client_name,
      repo: e.repo,
      reason: e.reason,
      expires_at: e.expires_at,
      capabilities: this.deps.store
        .listCaps(e.env_id, true)
        .map((c) => ({ name: c.cap_name, expires_at: c.expires_at })),
    }));
  }

  async close(envId: string, reason: string, client?: EnvClient): Promise<EnvView> {
    if (!ENV_ID_RE.test(envId)) throw new EnvError("无效的 env_id", 400);
    const env = client ? this.requireOwnedEnv(envId, client) : this.deps.store.get(envId);
    if (!env) throw new EnvError(`环境 ${envId} 不存在`, 404);
    if (env.status === "closed" || env.status === "denied" || env.status === "failed") {
      return this.deps.store.toView(env);
    }

    // Best-effort tailscale logout before Pod deletion so ephemeral node
    // vanishes from Tailnet immediately instead of waiting for control timeout.
    if (env.status === "running" && env.daemon_token) {
      const tsCaps = this.deps.store
        .listCaps(envId, true)
        .filter((c) => c.cap_kind === "tailscale");
      for (const cap of tsCaps) {
        await this.deps.k8s
          .daemonDeleteCap(env.pod_name, env.daemon_token, cap.cap_name)
          .catch(() => undefined);
      }
    }

    await this.deps.k8s.deletePod(env.pod_name).catch((error) => {
      this.log(`deletePod ${env.pod_name} failed: ${error instanceof Error ? error.message : String(error)}`);
    });
    this.deps.store.markTerminal(envId, "closed", reason);
    this.log(`env ${envId} closed (${reason})`);
    await this.safeNotify({
      env_id: envId,
      headline: `临时高权限环境已销毁（${reason}）`,
      capabilities: [],
      client_name: env.client_name,
      repo: env.repo,
      killable: false,
    });
    return this.deps.store.toView(this.deps.store.get(envId)!);
  }

  async revokeCapability(envId: string, capName: string): Promise<boolean> {
    const env = this.deps.store.get(envId);
    if (!env || env.status !== "running" || !env.daemon_token) return false;
    await this.deps.k8s.daemonDeleteCap(env.pod_name, env.daemon_token, capName).catch((error) => {
      this.log(`daemonDeleteCap ${envId}/${capName} failed: ${error instanceof Error ? error.message : String(error)}`);
    });
    return this.deps.store.markCapEnded(envId, capName, "revoked") > 0;
  }

  async sweep(): Promise<{ expiredCaps: number; closedEnvs: number }> {
    const nowMs = this.now();
    let expiredCaps = 0;
    let closedEnvs = 0;

    // 1. Revoke individually expired capabilities from still-running Pods.
    for (const cap of this.deps.store.findExpiredActiveCaps(nowMs)) {
      const env = this.deps.store.get(cap.env_id);
      if (env?.status === "running" && env.daemon_token) {
        await this.deps.k8s
          .daemonDeleteCap(env.pod_name, env.daemon_token, cap.cap_name)
          .catch(() => undefined);
      }
      this.deps.store.markCapEnded(cap.env_id, cap.cap_name, "expired");
      expiredCaps++;
    }

    // 2. Close Pods that hit total TTL or idle timeout.
    const idleMs = this.deps.config.defaults.idle_timeout_s * 1000;
    for (const env of this.deps.store.listLive()) {
      const expMs = env.expires_at ? Date.parse(env.expires_at) : Infinity;
      const lastMs = Date.parse(env.last_activity_at);
      if (nowMs >= expMs) {
        await this.close(env.env_id, "ttl_expired");
        closedEnvs++;
      } else if (env.status === "running" && nowMs - lastMs >= idleMs) {
        await this.close(env.env_id, "idle_timeout");
        closedEnvs++;
      }
    }

    return { expiredCaps, closedEnvs };
  }

  private requireOwnedEnv(envId: string, client: EnvClient) {
    if (!ENV_ID_RE.test(envId)) throw new EnvError("无效的 env_id", 400);
    const env = this.deps.store.get(envId);
    if (!env || env.client_id !== client.client_id) {
      throw new EnvError(`环境 ${envId} 不存在`, 404);
    }
    return env;
  }

  private async safeNotify(note: Parameters<NonNullable<Approver["notifyEnv"]>>[0]): Promise<void> {
    if (!this.deps.approver.notifyEnv) return;
    try {
      await this.deps.approver.notifyEnv(note);
    } catch (error) {
      this.log(`notifyEnv failed: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
}
