// Minimal zero-dependency Kubernetes REST client for ephemeral bastion Pods,
// TokenRequest short-lived SA tokens, and K8s API Pod HTTP proxy calls.

import { readTrimmedFile } from "./config.ts";
import type {
  DaemonCapPayload,
  DaemonExecRequest,
  DaemonExecResponse,
  EnvK8sConfig,
} from "./types.ts";

export const ENV_DAEMON_TOKEN_HEADER = "X-Secretary-Env-Token";

export type DaemonHealth = {
  ok: boolean;
  ssh_public_key: string;
};

export interface K8sRuntime {
  createPod(manifest: Record<string, unknown>): Promise<void>;
  getPodPhase(podName: string): Promise<string | null>;
  deletePod(podName: string): Promise<void>;
  createTokenRequest(input: {
    namespace: string;
    serviceAccount: string;
    expirationSeconds: number;
    audience?: string;
  }): Promise<{ token: string; expirationTimestamp: string }>;
  daemonHealth(podName: string, daemonToken: string): Promise<DaemonHealth>;
  daemonPutCap(podName: string, daemonToken: string, payload: DaemonCapPayload): Promise<void>;
  daemonDeleteCap(podName: string, daemonToken: string, capName: string): Promise<void>;
  daemonExec(
    podName: string,
    daemonToken: string,
    req: DaemonExecRequest,
    timeoutMs: number,
  ): Promise<DaemonExecResponse>;
}

export function buildBastionPodManifest(input: {
  config: EnvK8sConfig;
  envId: string;
  podName: string;
  daemonToken: string;
  ttlSeconds: number;
  clientName: string;
}): Record<string, unknown> {
  const { config, envId, podName, daemonToken, ttlSeconds, clientName } = input;
  const hasTailscale = Boolean(config.tailscale_image);
  const useTun = hasTailscale && config.tailscale_mode === "tun";

  const volumes: Array<Record<string, unknown>> = [
    { name: "caps", emptyDir: { medium: "Memory", sizeLimit: "64Mi" } },
    { name: "work", emptyDir: { sizeLimit: "2Gi" } },
  ];
  const bastionMounts: Array<Record<string, unknown>> = [
    { name: "caps", mountPath: "/run/caps" },
    { name: "work", mountPath: "/work" },
  ];
  if (hasTailscale) {
    volumes.push({ name: "ts-run", emptyDir: { medium: "Memory", sizeLimit: "16Mi" } });
    bastionMounts.push({ name: "ts-run", mountPath: "/run/tailscale" });
  }
  if (useTun) {
    volumes.push({
      name: "dev-net-tun",
      hostPath: { path: "/dev/net/tun", type: "CharDevice" },
    });
  }

  const bastionContainer: Record<string, unknown> = {
    name: "bastion",
    image: config.image,
    imagePullPolicy: config.image_pull_policy,
    ports: [{ containerPort: config.daemon_port, name: "daemon", protocol: "TCP" }],
    env: [
      { name: "BASTION_DAEMON_PORT", value: String(config.daemon_port) },
      { name: "BASTION_DAEMON_TOKEN", value: daemonToken },
      { name: "BASTION_CAPS_DIR", value: "/run/caps" },
      { name: "BASTION_WORK_DIR", value: "/work" },
      ...(hasTailscale
        ? [
            { name: "BASTION_TAILSCALE_SOCKET", value: "/run/tailscale/tailscaled.sock" },
            { name: "BASTION_TAILSCALE_MODE", value: config.tailscale_mode },
          ]
        : []),
    ],
    volumeMounts: bastionMounts,
    securityContext: {
      runAsNonRoot: true,
      runAsUser: 1000,
      runAsGroup: 1000,
      allowPrivilegeEscalation: false,
      capabilities: { drop: ["ALL"] },
    },
    resources: {
      requests: { cpu: "50m", memory: "128Mi" },
      limits: { cpu: "1", memory: "1Gi" },
    },
  };

  const containers: Array<Record<string, unknown>> = [bastionContainer];

  if (hasTailscale) {
    const tsArgs = useTun
      ? "--state=mem: --no-logs-no-support --socket=/run/tailscale/tailscaled.sock"
      : "--state=mem: --no-logs-no-support --socket=/run/tailscale/tailscaled.sock --tun=userspace-networking --socks5-server=127.0.0.1:1055 --outbound-http-proxy-listen=127.0.0.1:1056";
    // Start tailscaled in disconnected state; only joins Tailnet when
    // bastion-daemon drops a control trigger in the Pod-private memory dir.
    // Running `tailscale up/logout` inside this sidecar guarantees matching
    // client/server versions and avoids granting root/operator to the bastion
    // container, while keeping the one-time authkey out of argv via `file:`.
    const tsCmd = [
      `chmod 0777 /run/tailscale 2>/dev/null || true;`,
      `tailscaled ${tsArgs} & pid=$!;`,
      `for i in $(seq 1 100); do [ -S /run/tailscale/tailscaled.sock ] && break; sleep 0.1; done;`,
      `while kill -0 "$pid" 2>/dev/null; do`,
      `  if [ -f /run/tailscale/cmd.up ]; then`,
      `    . /run/tailscale/cmd.up;`,
      `    rm -f /run/tailscale/cmd.up;`,
      `    out=$(tailscale --socket=/run/tailscale/tailscaled.sock up --auth-key=file:/run/tailscale/authkey --hostname="$TS_HOST" --accept-dns="$TS_DNS" --timeout=25s 2>&1); rc=$?;`,
      `    rm -f /run/tailscale/authkey;`,
      `    printf "%s\n%s\n" "$rc" "$out" > /run/tailscale/cmd.done.tmp && mv /run/tailscale/cmd.done.tmp /run/tailscale/cmd.done;`,
      `  elif [ -f /run/tailscale/cmd.logout ]; then`,
      `    rm -f /run/tailscale/cmd.logout /run/tailscale/authkey;`,
      `    out=$(tailscale --socket=/run/tailscale/tailscaled.sock logout 2>&1); rc=$?;`,
      `    printf "%s\n%s\n" "$rc" "$out" > /run/tailscale/cmd.done.tmp && mv /run/tailscale/cmd.done.tmp /run/tailscale/cmd.done;`,
      `  fi;`,
      `  sleep 0.2;`,
      `done;`,
      `wait "$pid"`,
    ].join(" ");
    const tsMounts: Array<Record<string, unknown>> = [
      { name: "ts-run", mountPath: "/run/tailscale" },
    ];
    if (useTun) {
      tsMounts.push({ name: "dev-net-tun", mountPath: "/dev/net/tun" });
    }
    containers.push({
      name: "tailscaled",
      image: config.tailscale_image,
      imagePullPolicy: "IfNotPresent",
      command: ["/bin/sh", "-c", tsCmd],
      volumeMounts: tsMounts,
      securityContext: useTun
        ? {
            runAsUser: 0,
            runAsGroup: 1000,
            allowPrivilegeEscalation: false,
            capabilities: { drop: ["ALL"], add: ["NET_ADMIN"] },
          }
        : {
            runAsNonRoot: true,
            runAsUser: 1000,
            runAsGroup: 1000,
            allowPrivilegeEscalation: false,
            capabilities: { drop: ["ALL"] },
          },
      resources: {
        requests: { cpu: "20m", memory: "64Mi" },
        limits: { cpu: "500m", memory: "256Mi" },
      },
    });
  }

  return {
    apiVersion: "v1",
    kind: "Pod",
    metadata: {
      name: podName,
      namespace: config.namespace,
      labels: {
        "app.kubernetes.io/name": "secretary-bastion",
        "app.kubernetes.io/managed-by": "secretary",
        "secretary.broven.io/env-id": envId,
      },
      annotations: {
        "secretary.broven.io/client": clientName,
      },
    },
    spec: {
      restartPolicy: "Never",
      automountServiceAccountToken: false,
      activeDeadlineSeconds: Math.max(120, ttlSeconds + 60),
      terminationGracePeriodSeconds: 5,
      ...(config.service_account ? { serviceAccountName: config.service_account } : {}),
      ...(config.node_selector ? { nodeSelector: config.node_selector } : {}),
      ...(config.tolerations ? { tolerations: config.tolerations } : {}),
      containers,
      volumes,
    },
  };
}

type BunFetchInit = RequestInit & {
  tls?: { ca?: string; rejectUnauthorized?: boolean };
};

export class HttpK8sRuntime implements K8sRuntime {
  private readonly config: EnvK8sConfig;
  private readonly readFile: (path: string) => string;
  private readonly fetchImpl: (url: string, init: BunFetchInit) => Promise<Response>;

  constructor(
    config: EnvK8sConfig,
    opts?: {
      readFile?: (path: string) => string;
      fetch?: (url: string, init: BunFetchInit) => Promise<Response>;
    },
  ) {
    this.config = config;
    this.readFile = opts?.readFile ?? ((p) => readTrimmedFile(p));
    this.fetchImpl = opts?.fetch ?? ((url, init) => fetch(url, init));
  }

  private tlsOptions(): { ca?: string; rejectUnauthorized?: boolean } | undefined {
    if (this.config.insecure_skip_tls_verify) return { rejectUnauthorized: false };
    if (this.config.ca_file) return { ca: this.readFile(this.config.ca_file) };
    return undefined;
  }

  private token(): string {
    return this.readFile(this.config.token_file);
  }

  private async apiRequest(
    method: string,
    path: string,
    opts?: {
      body?: unknown;
      extraHeaders?: Record<string, string>;
      timeoutMs?: number;
      allow404?: boolean;
    },
  ): Promise<{ status: number; text: string }> {
    const url = `${this.config.api_server}${path}`;
    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.token()}`,
      Accept: "application/json",
      ...opts?.extraHeaders,
    };
    let payload: string | undefined;
    if (opts?.body !== undefined) {
      headers["Content-Type"] = "application/json";
      payload = JSON.stringify(opts.body);
    }
    const tls = this.tlsOptions();
    const response = await this.fetchImpl(url, {
      method,
      headers,
      body: payload,
      signal: AbortSignal.timeout(opts?.timeoutMs ?? 20_000),
      ...(tls ? { tls } : {}),
    });
    const text = await response.text();
    if (opts?.allow404 && response.status === 404) {
      return { status: 404, text };
    }
    if (!response.ok) {
      throw new Error(`k8s ${method} ${path} failed (${response.status}): ${text.slice(0, 300)}`);
    }
    return { status: response.status, text };
  }

  async createPod(manifest: Record<string, unknown>): Promise<void> {
    const ns = encodeURIComponent(this.config.namespace);
    await this.apiRequest("POST", `/api/v1/namespaces/${ns}/pods`, { body: manifest });
  }

  async getPodPhase(podName: string): Promise<string | null> {
    const ns = encodeURIComponent(this.config.namespace);
    const res = await this.apiRequest(
      "GET",
      `/api/v1/namespaces/${ns}/pods/${encodeURIComponent(podName)}`,
      { allow404: true },
    );
    if (res.status === 404) return null;
    const parsed = JSON.parse(res.text) as { status?: { phase?: string } };
    return parsed.status?.phase ?? "Unknown";
  }

  async deletePod(podName: string): Promise<void> {
    const ns = encodeURIComponent(this.config.namespace);
    await this.apiRequest(
      "DELETE",
      `/api/v1/namespaces/${ns}/pods/${encodeURIComponent(podName)}?gracePeriodSeconds=2`,
      { allow404: true },
    );
  }

  async createTokenRequest(input: {
    namespace: string;
    serviceAccount: string;
    expirationSeconds: number;
    audience?: string;
  }): Promise<{ token: string; expirationTimestamp: string }> {
    const ns = encodeURIComponent(input.namespace);
    const sa = encodeURIComponent(input.serviceAccount);
    // K8s enforces minimum 600s on TokenRequest expirationSeconds.
    const expirationSeconds = Math.max(600, Math.round(input.expirationSeconds));
    const body = {
      apiVersion: "authentication.k8s.io/v1",
      kind: "TokenRequest",
      spec: {
        expirationSeconds,
        ...(input.audience ? { audiences: [input.audience] } : {}),
      },
    };
    const res = await this.apiRequest(
      "POST",
      `/api/v1/namespaces/${ns}/serviceaccounts/${sa}/token`,
      { body },
    );
    const parsed = JSON.parse(res.text) as {
      status?: { token?: string; expirationTimestamp?: string };
    };
    if (!parsed.status?.token) {
      throw new Error(`k8s TokenRequest returned empty token for ${input.namespace}/${input.serviceAccount}`);
    }
    return {
      token: parsed.status.token,
      expirationTimestamp: parsed.status.expirationTimestamp ?? new Date(Date.now() + expirationSeconds * 1000).toISOString(),
    };
  }

  private podProxyPath(podName: string, daemonPath: string): string {
    const ns = encodeURIComponent(this.config.namespace);
    const target = encodeURIComponent(`http:${podName}:${this.config.daemon_port}`);
    return `/api/v1/namespaces/${ns}/pods/${target}/proxy${daemonPath}`;
  }

  async daemonHealth(podName: string, daemonToken: string): Promise<DaemonHealth> {
    const res = await this.apiRequest("GET", this.podProxyPath(podName, "/healthz"), {
      extraHeaders: { [ENV_DAEMON_TOKEN_HEADER]: daemonToken },
      timeoutMs: 5_000,
    });
    const parsed = JSON.parse(res.text) as DaemonHealth;
    if (!parsed.ok || !parsed.ssh_public_key) {
      throw new Error("bastion daemon healthz incomplete");
    }
    return parsed;
  }

  async daemonPutCap(podName: string, daemonToken: string, payload: DaemonCapPayload): Promise<void> {
    const path = `/caps/${encodeURIComponent(payload.cap_name)}`;
    await this.apiRequest("PUT", this.podProxyPath(podName, path), {
      body: payload,
      extraHeaders: { [ENV_DAEMON_TOKEN_HEADER]: daemonToken },
      timeoutMs: 30_000,
    });
  }

  async daemonDeleteCap(podName: string, daemonToken: string, capName: string): Promise<void> {
    const path = `/caps/${encodeURIComponent(capName)}`;
    await this.apiRequest("DELETE", this.podProxyPath(podName, path), {
      extraHeaders: { [ENV_DAEMON_TOKEN_HEADER]: daemonToken },
      timeoutMs: 15_000,
      allow404: true,
    });
  }

  async daemonExec(
    podName: string,
    daemonToken: string,
    req: DaemonExecRequest,
    timeoutMs: number,
  ): Promise<DaemonExecResponse> {
    const res = await this.apiRequest("POST", this.podProxyPath(podName, "/exec"), {
      body: req,
      extraHeaders: { [ENV_DAEMON_TOKEN_HEADER]: daemonToken },
      timeoutMs,
    });
    return JSON.parse(res.text) as DaemonExecResponse;
  }
}
