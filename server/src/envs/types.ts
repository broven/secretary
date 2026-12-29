// Domain types for ephemeral capability-mounted environments ("envs").
//
// An Env is a short-lived Kubernetes bastion Pod with zero initial privileges.
// Approved Capabilities are dynamically issued (short-lived K8s TokenRequest,
// short-lived OpenSSH CA cert, Bitwarden vault env bindings, or ephemeral
// Tailscale auth key) and hot-mounted into /run/caps/ inside the running Pod
// without rebuilding it.

export type EnvTtl = "15m" | "30m" | "1h" | "2h";

const ENV_TTL_SECONDS: Record<EnvTtl, number> = {
  "15m": 15 * 60,
  "30m": 30 * 60,
  "1h": 60 * 60,
  "2h": 2 * 60 * 60,
};

export function isEnvTtl(value: unknown): value is EnvTtl {
  return typeof value === "string" && Object.prototype.hasOwnProperty.call(ENV_TTL_SECONDS, value);
}

export function envTtlSeconds(ttl: EnvTtl): number {
  return ENV_TTL_SECONDS[ttl];
}

// ---------------------------------------------------------------------------
// Configuration (parsed from ENV_CONFIG_FILE)
// ---------------------------------------------------------------------------

export type K8sCapabilitySpec = {
  kind: "k8s";
  description?: string;
  service_account: string;
  namespace: string;
  /** Defaults to k8s.api_server from top-level config. */
  api_server?: string;
  /** Optional custom CA file; defaults to k8s.ca_file. */
  ca_file?: string;
  /** Optional TokenRequest audience. */
  audience?: string;
  max_ttl_s?: number;
};

export type SshCapabilitySpec = {
  kind: "ssh";
  description?: string;
  /** SSH Host alias written into /run/caps/ssh/<alias>.conf. */
  host: string;
  /** IP or DNS hostname. */
  hostname: string;
  port?: number;
  user: string;
  /** Certificate principals; defaults to [user]. */
  principals?: string[];
  /** Override top-level ssh_ca.key_file. */
  ca_key_file?: string;
  max_ttl_s?: number;
};

export type SecretCapabilitySpec = {
  kind: "secret";
  description?: string;
  /** Vault item name or UUID. */
  item: string;
  /** Map of vault field name -> environment variable name inside the bastion. */
  fields: Record<string, string>;
  max_ttl_s?: number;
};

export type TailscaleCapabilitySpec = {
  kind: "tailscale";
  description?: string;
  /** Tailscale ACL tags applied to the ephemeral auth key (e.g. ["tag:ops-bastion"]). */
  tags: string[];
  tailnet?: string;
  api_key_file?: string;
  oauth_client_id_file?: string;
  oauth_client_secret_file?: string;
  accept_dns?: boolean;
  max_ttl_s?: number;
};

export type CapabilitySpec =
  | K8sCapabilitySpec
  | SshCapabilitySpec
  | SecretCapabilitySpec
  | TailscaleCapabilitySpec;

export type K8sToleration = {
  key?: string;
  operator?: "Exists" | "Equal";
  value?: string;
  effect?: "NoSchedule" | "PreferNoSchedule" | "NoExecute";
};

export type EnvK8sConfig = {
  api_server: string;
  token_file: string;
  ca_file?: string;
  insecure_skip_tls_verify: boolean;
  namespace: string;
  image: string;
  image_pull_policy: "Always" | "IfNotPresent" | "Never";
  daemon_port: number;
  service_account?: string;
  node_selector?: Record<string, string>;
  tolerations?: K8sToleration[];
  tailscale_image?: string;
  tailscale_mode: "tun" | "userspace";
};

export type EnvSshCaConfig = {
  key_file: string;
};

export type EnvTailscaleConfig = {
  tailnet: string;
  api_key_file?: string;
  oauth_client_id_file?: string;
  oauth_client_secret_file?: string;
};

export type EnvDefaultsConfig = {
  ttl_s: number;
  max_ttl_s: number;
  idle_timeout_s: number;
  exec_timeout_s: number;
  ready_timeout_s: number;
};

export type EnvConfig = {
  k8s: EnvK8sConfig;
  ssh_ca?: EnvSshCaConfig;
  tailscale?: EnvTailscaleConfig;
  defaults: EnvDefaultsConfig;
  allow_dynamic_secrets: boolean;
  capabilities: Record<string, CapabilitySpec>;
};

// ---------------------------------------------------------------------------
// Persisted state & API views
// ---------------------------------------------------------------------------

export type EnvStatus =
  | "pending"
  | "provisioning"
  | "running"
  | "closing"
  | "closed"
  | "failed"
  | "denied";

export type EnvCapStatus = "active" | "revoked" | "expired";

export type EnvRecord = {
  env_id: string;
  client_id: string;
  client_name: string;
  repo: string;
  host: string;
  user: string;
  agent?: string;
  pod_name: string;
  daemon_token?: string;
  ssh_public_key?: string;
  status: EnvStatus;
  reason: string;
  decided_by?: string;
  created_at: string;
  approved_at?: string;
  expires_at?: string;
  last_activity_at: string;
  closed_at?: string;
  close_reason?: string;
};

export type EnvCapGrantRecord = {
  id: number;
  env_id: string;
  cap_name: string;
  cap_kind: CapabilitySpec["kind"];
  status: EnvCapStatus;
  granted_at: string;
  expires_at: string;
  revoked_at?: string;
  decided_by?: string;
};

export type EnvAuditRecord = {
  id: number;
  env_id: string;
  client_id: string;
  command: string[];
  cwd?: string;
  exit_code: number;
  duration_ms: number;
  created_at: string;
};

export type EnvCapabilitySummary = {
  name: string;
  kind: CapabilitySpec["kind"];
  description?: string;
  max_ttl_s?: number;
};

export type EnvView = {
  env_id: string;
  status: EnvStatus;
  client_name: string;
  repo: string;
  pod_name: string;
  reason: string;
  created_at: string;
  approved_at?: string;
  expires_at?: string;
  last_activity_at: string;
  closed_at?: string;
  close_reason?: string;
  capabilities: Array<{
    name: string;
    kind: CapabilitySpec["kind"];
    status: EnvCapStatus;
    granted_at: string;
    expires_at: string;
  }>;
};

// ---------------------------------------------------------------------------
// Daemon hot-mount payloads (broker -> bastion-daemon via K8s pod proxy)
// ---------------------------------------------------------------------------

export type DaemonCapPayload = {
  cap_name: string;
  kind: CapabilitySpec["kind"];
  /** Relative paths under /run/caps/ -> file content. */
  files?: Record<string, string>;
  /** For k8s capabilities: relative path of kubeconfig file to activate. */
  kubeconfig_relpath?: string;
  /** For tailscale capabilities: one-time ephemeral auth key (never persisted). */
  tailscale?: {
    auth_key: string;
    hostname: string;
    accept_dns: boolean;
  };
};

export type DaemonExecRequest = {
  command: string[];
  cwd?: string;
  timeout_s: number;
};

export type DaemonExecResponse = {
  exit_code: number;
  stdout: string;
  stderr: string;
  duration_ms: number;
};
