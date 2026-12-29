// Loader and validator for ENV_CONFIG_FILE (YAML or JSON via Bun.YAML.parse).
// Keeps all operator-specific cluster, SSH CA, Tailscale, and capability
// definitions external to the public secretary codebase.

import { readFileSync } from "node:fs";
import type {
  CapabilitySpec,
  EnvConfig,
  EnvDefaultsConfig,
  EnvK8sConfig,
  EnvSshCaConfig,
  EnvTailscaleConfig,
  K8sToleration,
} from "./types.ts";

const CAP_NAME_RE = /^[a-z0-9][a-z0-9:._-]{1,63}$/;
const ENV_VAR_RE = /^[A-Z][A-Z0-9_]*$/;
const K8S_NAME_RE = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/;
const SSH_HOST_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const TS_TAG_RE = /^tag:[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$/;

const DEFAULT_TTL_S = 30 * 60;
const DEFAULT_MAX_TTL_S = 2 * 60 * 60;
const DEFAULT_IDLE_TIMEOUT_S = 10 * 60;
const DEFAULT_EXEC_TIMEOUT_S = 120;
const DEFAULT_READY_TIMEOUT_S = 90;
const DEFAULT_DAEMON_PORT = 9000;

function asRecord(value: unknown, label: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`env config: ${label} must be an object`);
  }
  return value as Record<string, unknown>;
}

function reqString(obj: Record<string, unknown>, key: string, label: string): string {
  const raw = obj[key];
  if (typeof raw !== "string" || !raw.trim()) {
    throw new Error(`env config: ${label}.${key} is required`);
  }
  return raw.trim();
}

function optString(obj: Record<string, unknown>, key: string, label: string): string | undefined {
  const raw = obj[key];
  if (raw === undefined || raw === null || raw === "") return undefined;
  if (typeof raw !== "string") throw new Error(`env config: ${label}.${key} must be a string`);
  return raw.trim();
}

function optPositiveInt(
  obj: Record<string, unknown>,
  key: string,
  label: string,
  min: number,
  max: number,
): number | undefined {
  const raw = obj[key];
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== "number" || !Number.isInteger(raw) || raw < min || raw > max) {
    throw new Error(`env config: ${label}.${key} must be an integer in [${min}, ${max}]`);
  }
  return raw;
}

function optStringMap(
  obj: Record<string, unknown>,
  key: string,
  label: string,
): Record<string, string> | undefined {
  const raw = obj[key];
  if (raw === undefined || raw === null) return undefined;
  const rec = asRecord(raw, `${label}.${key}`);
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(rec)) {
    if (typeof v !== "string") {
      throw new Error(`env config: ${label}.${key}.${k} must be a string`);
    }
    out[k] = v;
  }
  return out;
}

function parseTolerations(raw: unknown, label: string): K8sToleration[] | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (!Array.isArray(raw)) throw new Error(`env config: ${label} must be an array`);
  return raw.map((entry, idx) => {
    const rec = asRecord(entry, `${label}[${idx}]`);
    const op = optString(rec, "operator", `${label}[${idx}]`);
    if (op !== undefined && op !== "Exists" && op !== "Equal") {
      throw new Error(`env config: ${label}[${idx}].operator must be Exists or Equal`);
    }
    const eff = optString(rec, "effect", `${label}[${idx}]`);
    if (eff !== undefined && eff !== "NoSchedule" && eff !== "PreferNoSchedule" && eff !== "NoExecute") {
      throw new Error(`env config: ${label}[${idx}].effect invalid`);
    }
    return {
      ...(optString(rec, "key", `${label}[${idx}]`) ? { key: optString(rec, "key", `${label}[${idx}]`) } : {}),
      ...(op ? { operator: op } : {}),
      ...(optString(rec, "value", `${label}[${idx}]`) !== undefined ? { value: optString(rec, "value", `${label}[${idx}]`) } : {}),
      ...(eff ? { effect: eff } : {}),
    };
  });
}

function parseK8sConfig(raw: unknown): EnvK8sConfig {
  const rec = asRecord(raw, "k8s");
  const apiServer = reqString(rec, "api_server", "k8s").replace(/\/+$/, "");
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(apiServer);
  } catch {
    throw new Error(`env config: k8s.api_server is not a valid URL`);
  }
  if (parsedUrl.protocol !== "https:" && parsedUrl.protocol !== "http:") {
    throw new Error(`env config: k8s.api_server must use https or http`);
  }
  const namespace = reqString(rec, "namespace", "k8s");
  if (!K8S_NAME_RE.test(namespace)) {
    throw new Error(`env config: k8s.namespace invalid: ${namespace}`);
  }
  const pullPolicyRaw = optString(rec, "image_pull_policy", "k8s") ?? "IfNotPresent";
  if (pullPolicyRaw !== "Always" && pullPolicyRaw !== "IfNotPresent" && pullPolicyRaw !== "Never") {
    throw new Error(`env config: k8s.image_pull_policy invalid: ${pullPolicyRaw}`);
  }
  const tsModeRaw = optString(rec, "tailscale_mode", "k8s") ?? "tun";
  if (tsModeRaw !== "tun" && tsModeRaw !== "userspace") {
    throw new Error(`env config: k8s.tailscale_mode must be "tun" or "userspace"`);
  }
  return {
    api_server: apiServer,
    token_file: reqString(rec, "token_file", "k8s"),
    ca_file: optString(rec, "ca_file", "k8s"),
    insecure_skip_tls_verify: rec.insecure_skip_tls_verify === true,
    namespace,
    image: reqString(rec, "image", "k8s"),
    image_pull_policy: pullPolicyRaw,
    daemon_port: optPositiveInt(rec, "daemon_port", "k8s", 1024, 65535) ?? DEFAULT_DAEMON_PORT,
    service_account: optString(rec, "service_account", "k8s"),
    node_selector: optStringMap(rec, "node_selector", "k8s"),
    tolerations: parseTolerations(rec.tolerations, "k8s.tolerations"),
    tailscale_image: optString(rec, "tailscale_image", "k8s"),
    tailscale_mode: tsModeRaw,
  };
}

function parseCapability(name: string, raw: unknown, defaults: {
  sshCa?: EnvSshCaConfig;
  tailscale?: EnvTailscaleConfig;
}): CapabilitySpec {
  if (!CAP_NAME_RE.test(name)) {
    throw new Error(`env config: invalid capability name "${name}"`);
  }
  const rec = asRecord(raw, `capabilities.${name}`);
  const kind = reqString(rec, "kind", `capabilities.${name}`);
  const description = optString(rec, "description", `capabilities.${name}`);
  const max_ttl_s = optPositiveInt(rec, "max_ttl_s", `capabilities.${name}`, 60, 86400);

  if (kind === "k8s") {
    const sa = reqString(rec, "service_account", `capabilities.${name}`);
    const ns = reqString(rec, "namespace", `capabilities.${name}`);
    if (!K8S_NAME_RE.test(sa) || !K8S_NAME_RE.test(ns)) {
      throw new Error(`env config: capabilities.${name} has invalid k8s name`);
    }
    return {
      kind: "k8s",
      description,
      service_account: sa,
      namespace: ns,
      api_server: optString(rec, "api_server", `capabilities.${name}`)?.replace(/\/+$/, ""),
      ca_file: optString(rec, "ca_file", `capabilities.${name}`),
      audience: optString(rec, "audience", `capabilities.${name}`),
      max_ttl_s,
    };
  }

  if (kind === "ssh") {
    const host = reqString(rec, "host", `capabilities.${name}`);
    if (!SSH_HOST_RE.test(host)) {
      throw new Error(`env config: capabilities.${name}.host invalid: ${host}`);
    }
    const hostname = reqString(rec, "hostname", `capabilities.${name}`);
    const user = reqString(rec, "user", `capabilities.${name}`);
    const port = optPositiveInt(rec, "port", `capabilities.${name}`, 1, 65535);
    const caKeyFile = optString(rec, "ca_key_file", `capabilities.${name}`) ?? defaults.sshCa?.key_file;
    if (!caKeyFile) {
      throw new Error(`env config: capabilities.${name} requires ca_key_file or top-level ssh_ca.key_file`);
    }
    let principals: string[] | undefined;
    if (rec.principals !== undefined) {
      if (!Array.isArray(rec.principals) || rec.principals.length === 0 || rec.principals.some((p) => typeof p !== "string" || !p.trim())) {
        throw new Error(`env config: capabilities.${name}.principals must be a non-empty string array`);
      }
      principals = rec.principals.map((p) => (p as string).trim());
    }
    return {
      kind: "ssh",
      description,
      host,
      hostname,
      port,
      user,
      principals,
      ca_key_file: caKeyFile,
      max_ttl_s,
    };
  }

  if (kind === "secret") {
    const item = reqString(rec, "item", `capabilities.${name}`);
    const fields = optStringMap(rec, "fields", `capabilities.${name}`);
    if (!fields || Object.keys(fields).length === 0) {
      throw new Error(`env config: capabilities.${name}.fields must map at least one field to an env var`);
    }
    for (const envName of Object.values(fields)) {
      if (!ENV_VAR_RE.test(envName)) {
        throw new Error(`env config: capabilities.${name} invalid env var name: ${envName}`);
      }
    }
    return { kind: "secret", description, item, fields, max_ttl_s };
  }

  if (kind === "tailscale") {
    const tagsRaw = rec.tags;
    if (!Array.isArray(tagsRaw) || tagsRaw.length === 0) {
      throw new Error(`env config: capabilities.${name}.tags must be a non-empty array of tag:...`);
    }
    const tags = tagsRaw.map((t) => {
      if (typeof t !== "string" || !TS_TAG_RE.test(t.trim())) {
        throw new Error(`env config: capabilities.${name}.tags contains invalid tag: ${String(t)}`);
      }
      return t.trim();
    });
    const apiKeyFile = optString(rec, "api_key_file", `capabilities.${name}`) ?? defaults.tailscale?.api_key_file;
    const oauthIdFile = optString(rec, "oauth_client_id_file", `capabilities.${name}`) ?? defaults.tailscale?.oauth_client_id_file;
    const oauthSecretFile = optString(rec, "oauth_client_secret_file", `capabilities.${name}`) ?? defaults.tailscale?.oauth_client_secret_file;
    if (!apiKeyFile && !(oauthIdFile && oauthSecretFile)) {
      throw new Error(
        `env config: capabilities.${name} requires api_key_file or oauth_client_id_file + oauth_client_secret_file`,
      );
    }
    return {
      kind: "tailscale",
      description,
      tags,
      tailnet: optString(rec, "tailnet", `capabilities.${name}`) ?? defaults.tailscale?.tailnet ?? "-",
      api_key_file: apiKeyFile,
      oauth_client_id_file: oauthIdFile,
      oauth_client_secret_file: oauthSecretFile,
      accept_dns: rec.accept_dns !== false,
      max_ttl_s,
    };
  }

  throw new Error(`env config: capabilities.${name} has unsupported kind "${kind}"`);
}

export function parseEnvConfigText(text: string): EnvConfig {
  let raw: unknown;
  try {
    raw = Bun.YAML.parse(text);
  } catch (error) {
    throw new Error(`env config: parse failed: ${error instanceof Error ? error.message : String(error)}`);
  }
  const root = asRecord(raw, "root");
  const k8s = parseK8sConfig(root.k8s);

  let ssh_ca: EnvSshCaConfig | undefined;
  if (root.ssh_ca !== undefined && root.ssh_ca !== null) {
    const rec = asRecord(root.ssh_ca, "ssh_ca");
    ssh_ca = { key_file: reqString(rec, "key_file", "ssh_ca") };
  }

  let tailscale: EnvTailscaleConfig | undefined;
  if (root.tailscale !== undefined && root.tailscale !== null) {
    const rec = asRecord(root.tailscale, "tailscale");
    tailscale = {
      tailnet: optString(rec, "tailnet", "tailscale") ?? "-",
      api_key_file: optString(rec, "api_key_file", "tailscale"),
      oauth_client_id_file: optString(rec, "oauth_client_id_file", "tailscale"),
      oauth_client_secret_file: optString(rec, "oauth_client_secret_file", "tailscale"),
    };
  }

  const defRaw = root.defaults !== undefined && root.defaults !== null
    ? asRecord(root.defaults, "defaults")
    : {};
  const maxTtl = optPositiveInt(defRaw, "max_ttl_s", "defaults", 300, 86400) ?? DEFAULT_MAX_TTL_S;
  const ttl = optPositiveInt(defRaw, "ttl_s", "defaults", 60, maxTtl) ?? Math.min(DEFAULT_TTL_S, maxTtl);
  const defaults: EnvDefaultsConfig = {
    ttl_s: ttl,
    max_ttl_s: maxTtl,
    idle_timeout_s: optPositiveInt(defRaw, "idle_timeout_s", "defaults", 60, 86400) ?? DEFAULT_IDLE_TIMEOUT_S,
    exec_timeout_s: optPositiveInt(defRaw, "exec_timeout_s", "defaults", 5, 600) ?? DEFAULT_EXEC_TIMEOUT_S,
    ready_timeout_s: optPositiveInt(defRaw, "ready_timeout_s", "defaults", 10, 300) ?? DEFAULT_READY_TIMEOUT_S,
  };

  const capsRaw = asRecord(root.capabilities, "capabilities");
  const capabilities: Record<string, CapabilitySpec> = {};
  for (const [name, spec] of Object.entries(capsRaw)) {
    capabilities[name] = parseCapability(name, spec, { sshCa: ssh_ca, tailscale });
  }
  if (Object.keys(capabilities).length === 0) {
    throw new Error("env config: capabilities must define at least one capability");
  }

  return {
    k8s,
    ssh_ca,
    tailscale,
    defaults,
    allow_dynamic_secrets: root.allow_dynamic_secrets === true,
    capabilities,
  };
}

export function loadEnvConfigFile(
  path: string,
  readFile: (p: string) => string = (p) => readFileSync(p, "utf8"),
): EnvConfig {
  let text: string;
  try {
    text = readFile(path);
  } catch (error) {
    throw new Error(`Cannot read ENV_CONFIG_FILE (${path}): ${error instanceof Error ? error.message : String(error)}`);
  }
  return parseEnvConfigText(text);
}

/** Read a single secret file (trimming exactly one trailing newline). */
export function readTrimmedFile(
  path: string,
  readFile: (p: string) => string = (p) => readFileSync(p, "utf8"),
): string {
  return readFile(path).replace(/\r?\n$/, "");
}
