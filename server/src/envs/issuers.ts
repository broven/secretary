// Dynamic capability issuers: mint short-lived credentials on demand when an
// Owner approves an env open/grant, never handing out long-lived master keys.

import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { valueKey, type Vault } from "../vault.ts";
import { readTrimmedFile } from "./config.ts";
import type { K8sRuntime } from "./k8s.ts";
import type {
  CapabilitySpec,
  DaemonCapPayload,
  EnvConfig,
  K8sCapabilitySpec,
  SecretCapabilitySpec,
  SshCapabilitySpec,
  TailscaleCapabilitySpec,
} from "./types.ts";

const DYNAMIC_SECRET_RE = /^secret:([^:=]+):([^=]+)=([A-Z][A-Z0-9_]*)$/;

export function sanitizeCapFilename(capName: string): string {
  return capName.replace(/[^a-zA-Z0-9._-]/g, "_");
}

function shellSingleQuote(value: string): string {
  return `'${value.replaceAll("'", "'\"'\"'")}'`;
}

/** Resolve a requested capability name into its spec, supporting dynamic
 * `secret:<item>:<field>=<ENV>` syntax when enabled in config. */
export function resolveCapabilitySpec(config: EnvConfig, capName: string): CapabilitySpec | null {
  const configured = config.capabilities[capName];
  if (configured) return configured;
  if (!config.allow_dynamic_secrets) return null;
  const match = DYNAMIC_SECRET_RE.exec(capName);
  if (!match) return null;
  const [, item, field, envVar] = match;
  return {
    kind: "secret",
    description: `Dynamic vault binding ${item}.${field} -> ${envVar}`,
    item: item.trim(),
    fields: { [field.trim()]: envVar.trim() },
  };
}

export type IssueContext = {
  envId: string;
  capName: string;
  spec: CapabilitySpec;
  ttlSeconds: number;
  sshPublicKey: string;
};

export interface CapabilityIssuer {
  issue(ctx: IssueContext): Promise<DaemonCapPayload>;
}

export type SignSshCertFn = (input: {
  caKeyFile: string;
  publicKey: string;
  keyId: string;
  principals: string[];
  ttlSeconds: number;
}) => Promise<string>;

export async function defaultSignSshCert(input: {
  caKeyFile: string;
  publicKey: string;
  keyId: string;
  principals: string[];
  ttlSeconds: number;
}): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "secretary-sshca-"));
  const pubPath = join(dir, "user.pub");
  const certPath = join(dir, "user-cert.pub");
  try {
    await writeFile(pubPath, `${input.publicKey.trim()}\n`, { mode: 0o600 });
    // Small 60s backdate tolerates clock skew between broker and target hosts.
    const validity = `-1m:+${Math.max(60, Math.round(input.ttlSeconds))}s`;
    const child = Bun.spawn(
      [
        "ssh-keygen",
        "-s",
        input.caKeyFile,
        "-I",
        input.keyId,
        "-n",
        input.principals.join(","),
        "-V",
        validity,
        pubPath,
      ],
      { stdin: "ignore", stdout: "pipe", stderr: "pipe" },
    );
    const [exitCode, stderr] = await Promise.all([
      child.exited,
      new Response(child.stderr).text(),
    ]);
    if (exitCode !== 0) {
      throw new Error(`ssh-keygen failed (${exitCode}): ${stderr.trim()}`);
    }
    return (await readFile(certPath, "utf8")).trim();
  } finally {
    await rm(dir, { recursive: true, force: true }).catch(() => undefined);
  }
}

export class DefaultCapabilityIssuer implements CapabilityIssuer {
  private readonly config: EnvConfig;
  private readonly k8s: K8sRuntime;
  private readonly vault: Vault;
  private readonly readFile: (path: string) => string;
  private readonly signSshCert: SignSshCertFn;
  private readonly fetchImpl: typeof fetch;

  constructor(deps: {
    config: EnvConfig;
    k8s: K8sRuntime;
    vault: Vault;
    readFile?: (path: string) => string;
    signSshCert?: SignSshCertFn;
    fetch?: typeof fetch;
  }) {
    this.config = deps.config;
    this.k8s = deps.k8s;
    this.vault = deps.vault;
    this.readFile = deps.readFile ?? ((p) => readTrimmedFile(p));
    this.signSshCert = deps.signSshCert ?? defaultSignSshCert;
    this.fetchImpl = deps.fetch ?? fetch;
  }

  async issue(ctx: IssueContext): Promise<DaemonCapPayload> {
    switch (ctx.spec.kind) {
      case "k8s":
        return this.issueK8s(ctx.capName, ctx.spec, ctx.ttlSeconds);
      case "ssh":
        return this.issueSsh(ctx.envId, ctx.capName, ctx.spec, ctx.ttlSeconds, ctx.sshPublicKey);
      case "secret":
        return this.issueSecret(ctx.capName, ctx.spec);
      case "tailscale":
        return this.issueTailscale(ctx.envId, ctx.capName, ctx.spec);
    }
  }

  private async issueK8s(
    capName: string,
    spec: K8sCapabilitySpec,
    ttlSeconds: number,
  ): Promise<DaemonCapPayload> {
    const minted = await this.k8s.createTokenRequest({
      namespace: spec.namespace,
      serviceAccount: spec.service_account,
      expirationSeconds: ttlSeconds,
      audience: spec.audience,
    });
    const server = spec.api_server ?? this.config.k8s.api_server;
    const caFile = spec.ca_file ?? this.config.k8s.ca_file;
    let clusterTlsLine: string;
    if (caFile) {
      const caBase64 = Buffer.from(this.readFile(caFile), "utf8").toString("base64");
      clusterTlsLine = `      certificate-authority-data: ${caBase64}`;
    } else {
      clusterTlsLine = `      insecure-skip-tls-verify: true`;
    }
    const kubeconfig = [
      "apiVersion: v1",
      "kind: Config",
      "clusters:",
      "  - name: cluster",
      "    cluster:",
      `      server: ${server}`,
      clusterTlsLine,
      "contexts:",
      "  - name: default",
      "    context:",
      "      cluster: cluster",
      "      user: jit",
      `      namespace: ${spec.namespace}`,
      "current-context: default",
      "users:",
      "  - name: jit",
      "    user:",
      `      token: ${JSON.stringify(minted.token)}`,
      "",
    ].join("\n");
    const relpath = `k8s/${sanitizeCapFilename(capName)}.kubeconfig`;
    return {
      cap_name: capName,
      kind: "k8s",
      files: { [relpath]: kubeconfig },
      kubeconfig_relpath: relpath,
    };
  }

  private async issueSsh(
    envId: string,
    capName: string,
    spec: SshCapabilitySpec,
    ttlSeconds: number,
    sshPublicKey: string,
  ): Promise<DaemonCapPayload> {
    if (!sshPublicKey.trim()) {
      throw new Error("bastion pod has no SSH public key");
    }
    const caKeyFile = spec.ca_key_file ?? this.config.ssh_ca?.key_file;
    if (!caKeyFile) throw new Error(`ssh capability ${capName} missing CA key file`);
    const principals = spec.principals && spec.principals.length > 0 ? spec.principals : [spec.user];
    const cert = await this.signSshCert({
      caKeyFile,
      publicKey: sshPublicKey,
      keyId: `${envId}:${capName}`,
      principals,
      ttlSeconds,
    });
    const safeHost = sanitizeCapFilename(spec.host);
    const certRel = `ssh/${safeHost}-cert.pub`;
    const confRel = `ssh/${safeHost}.conf`;
    const conf = [
      `Host ${spec.host}`,
      `  HostName ${spec.hostname}`,
      `  User ${spec.user}`,
      ...(spec.port ? [`  Port ${spec.port}`] : []),
      "  IdentityFile /run/caps/ssh/id_ed25519",
      `  CertificateFile /run/caps/${certRel}`,
      "  IdentitiesOnly yes",
      "  StrictHostKeyChecking accept-new",
      "  UserKnownHostsFile /run/caps/ssh/known_hosts",
      "  BatchMode yes",
      "",
    ].join("\n");
    return {
      cap_name: capName,
      kind: "ssh",
      files: {
        [certRel]: `${cert}\n`,
        [confRel]: conf,
      },
    };
  }

  private async issueSecret(
    capName: string,
    spec: SecretCapabilitySpec,
  ): Promise<DaemonCapPayload> {
    const resolvedItems = await this.vault.resolveByName([spec.item]);
    if (resolvedItems.length !== 1) {
      throw new Error(`vault item "${spec.item}" not found or ambiguous`);
    }
    const item = resolvedItems[0];
    const entries = Object.entries(spec.fields);
    const values = await this.vault.readValues(
      entries.map(([field]) => ({ item_id: item.item_id, field })),
    );
    const lines: string[] = [];
    for (const [field, envVar] of entries) {
      const value = values.get(valueKey(item.item_id, field));
      if (value === undefined || value === "") {
        throw new Error(`vault item "${spec.item}" is missing field "${field}"`);
      }
      lines.push(`export ${envVar}=${shellSingleQuote(value)}`);
    }
    const relpath = `env.d/${sanitizeCapFilename(capName)}.env`;
    return {
      cap_name: capName,
      kind: "secret",
      files: { [relpath]: `${lines.join("\n")}\n` },
    };
  }

  private async issueTailscale(
    envId: string,
    capName: string,
    spec: TailscaleCapabilitySpec,
  ): Promise<DaemonCapPayload> {
    let authHeader: string;
    if (spec.oauth_client_id_file && spec.oauth_client_secret_file) {
      const clientId = this.readFile(spec.oauth_client_id_file);
      const clientSecret = this.readFile(spec.oauth_client_secret_file);
      const tokenRes = await this.fetchImpl("https://api.tailscale.com/api/v2/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          client_id: clientId,
          client_secret: clientSecret,
        }).toString(),
        signal: AbortSignal.timeout(15_000),
      });
      if (!tokenRes.ok) {
        throw new Error(`tailscale oauth token exchange failed (${tokenRes.status})`);
      }
      const tokenJson = (await tokenRes.json()) as { access_token?: string };
      if (!tokenJson.access_token) throw new Error("tailscale oauth returned empty access_token");
      authHeader = `Bearer ${tokenJson.access_token}`;
    } else if (spec.api_key_file) {
      const apiKey = this.readFile(spec.api_key_file);
      authHeader = `Basic ${Buffer.from(`${apiKey}:`, "utf8").toString("base64")}`;
    } else {
      throw new Error(`tailscale capability ${capName} has no credentials configured`);
    }

    const tailnet = encodeURIComponent(spec.tailnet ?? "-");
    const keyRes = await this.fetchImpl(`https://api.tailscale.com/api/v2/tailnet/${tailnet}/keys`, {
      method: "POST",
      headers: {
        Authorization: authHeader,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        capabilities: {
          devices: {
            create: {
              reusable: false,
              ephemeral: true,
              preauthorized: true,
              tags: spec.tags,
            },
          },
        },
        expirySeconds: 300,
        description: `secretary ${envId}`,
      }),
      signal: AbortSignal.timeout(15_000),
    });
    if (!keyRes.ok) {
      const body = await keyRes.text().catch(() => "");
      throw new Error(`tailscale key creation failed (${keyRes.status}): ${body.slice(0, 200)}`);
    }
    const keyJson = (await keyRes.json()) as { key?: string };
    if (!keyJson.key) throw new Error("tailscale key API returned empty key");

    return {
      cap_name: capName,
      kind: "tailscale",
      tailscale: {
        auth_key: keyJson.key,
        hostname: `bastion-${envId.slice(4, 12)}`,
        accept_dns: spec.accept_dns !== false,
      },
    };
  }
}
