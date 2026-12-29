import { randomBytes, randomUUID } from "node:crypto";
import type { ApprovalCard, Approver } from "./approver.ts";
import {
  commandFingerprint,
  grantCoverageExpiry,
  GrantRevokedDuringApprovalError,
  PERMANENT_COVERAGE_MS,
  secretGrantKey,
  type GrantRevocationSnapshot,
  type GrantStore,
  type SecretGrantIdentity,
  type SecretGrantUnit,
} from "./grants.ts";
import type { AuthedClient } from "./requests.ts";
import { isSecretGrantTtl } from "./types.ts";
import { HOW_TO_GET_FIELD, isValidFieldName, valueKey, type Vault } from "./vault.ts";

export const PROXY_PATH_PREFIX = "/p/";
const MAX_RESPONSE_BYTES = 256 * 1024;
const MAX_REQUEST_BYTES = 2 * 1024 * 1024;
const HOP_HEADERS = new Set([
  "host", "connection", "content-length", "transfer-encoding", "keep-alive", "proxy-connection", "upgrade",
  "proxy-authenticate", "proxy-authorization", "te", "trailer",
]);
const METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"]);

export type SecretHttpInput = {
  item: string;
  method: string;
  url: string;
  headers?: Record<string, string>;
  query?: Record<string, string>;
  body?: string;
  reason: string;
  repo?: string;
  host?: string;
  user?: string;
  agent?: string;
  timeout_s?: number;
  wait_ms?: number;
};

export type SecretApprovalResult =
  | { status: "pending"; request_id: string; message: string }
  | { status: "denied" | "timeout"; request_id: string; message: string };

export type SecretHttpResult = SecretApprovalResult | {
  status: "ok";
  http_status: number;
  headers: Record<string, string>;
  body: string;
  truncated: boolean;
};

export type SecretProxyLeaseInput = {
  item: string;
  fields: string[];
  target_base_url: string;
  ttl_s?: number;
  reason: string;
  repo?: string;
  host?: string;
  user?: string;
  agent?: string;
  wait_ms?: number;
};

export type SecretProxyLeaseInfo = {
  lease_id: string;
  proxy_path: string;
  proxy_base_url?: string;
  target_base_url: string;
  expires_at: string;
};

export type SecretProxyLeaseResult = SecretApprovalResult | (SecretProxyLeaseInfo & {
  status: "ready";
  placeholders: Record<string, string>;
});

export type ProxyLease = {
  lease_id: string;
  client_id: string;
  item_id: string;
  revocations: GrantRevocationSnapshot;
  targetOrigin: string;
  basePath: string;
  placeholderToField: Map<string, string>;
  expiresAtMs: number;
};

export type SecretProxyDeps = {
  vault: Vault;
  grants: GrantStore;
  approver: Approver;
  approvalTimeoutMs: number;
  now?: () => number;
  fetchImpl?: (url: string | URL, init: RequestInit) => Promise<Response>;
  proxyBaseUrl?: string;
  log?: (message: string) => void;
};

export class SecretProxyError extends Error {
  constructor(message: string, readonly status = 400) {
    super(message);
    this.name = "SecretProxyError";
  }
}

function secretVariants(secretValues: Iterable<string>): string[] {
  const variants = new Set<string>();
  for (const value of secretValues) {
    if (value.length < 4) continue;
    variants.add(value);
    variants.add(encodeURIComponent(value));
    variants.add(Buffer.from(value).toString("base64"));
  }
  return [...variants].sort((a, b) => b.length - a.length);
}

export function scrubSecrets(text: string, secretValues: Iterable<string>): string {
  const variants = secretVariants(secretValues);
  if (variants.length === 0) return text;
  // A single pass prevents a shorter secret from damaging the redaction marker.
  const pattern = variants.map((value) => value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|");
  return text.replace(new RegExp(pattern, "g"), "[REDACTED]");
}

function shortText(value: unknown, label: string, required: boolean): string {
  if (value === undefined && !required) return "";
  if (typeof value !== "string") throw new SecretProxyError(`${label} must be a string`);
  const text = value.trim();
  if ((required && !text) || text.length > 200 || /[\u0000-\u001f\u007f]/.test(text)) {
    throw new SecretProxyError(`${label} invalid`);
  }
  return text;
}

function boundedInt(value: unknown, label: string, min: number, max: number, fallback: number): number {
  if (value === undefined) return fallback;
  if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
    throw new SecretProxyError(`${label} must be ${min}..${max}`);
  }
  return value;
}

function targetUrl(value: unknown): URL {
  if (typeof value !== "string" || value.length > 8192) throw new SecretProxyError("target URL invalid");
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new SecretProxyError("target URL invalid");
  }
  if ((url.protocol !== "http:" && url.protocol !== "https:") || url.username || url.password || url.hash) {
    throw new SecretProxyError("target URL must use HTTP(S), without credentials or fragment");
  }
  return url;
}

function records(value: unknown, label: string): Record<string, string> {
  if (value === undefined) return {};
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new SecretProxyError(`${label} invalid`);
  const entries = Object.entries(value);
  if (entries.length > 100 || entries.some(([key, entry]) => !key || typeof entry !== "string")) {
    throw new SecretProxyError(`${label} must contain string values`);
  }
  return Object.fromEntries(entries);
}

function validateFields(fields: unknown, max: number): string[] {
  if (!Array.isArray(fields) || fields.length === 0 || fields.length > max ||
    fields.some((field) => !isValidFieldName(field) || field === HOW_TO_GET_FIELD)) {
    throw new SecretProxyError(`fields must contain 1..${max} valid vault fields`);
  }
  return [...new Set(fields as string[])];
}

function fieldReferences(texts: string[]): string[] {
  const fields = texts.flatMap((text) => [...text.matchAll(/\{\{([^{}]*)\}\}/g)].map((match) => match[1]));
  return validateFields([...new Set(fields)], 20);
}

function substitute(text: string, values: ReadonlyMap<string, string>): string {
  return text.replace(/\{\{([^{}]*)\}\}/g, (_, field: string) => values.get(field)!);
}

function filteredHeaders(source: Headers): Headers {
  const excluded = new Set(HOP_HEADERS);
  for (const token of (source.get("connection") ?? "").split(",")) excluded.add(token.trim().toLowerCase());
  return new Headers([...source].filter(([key]) => !excluded.has(key.toLowerCase())));
}

function scrubHeaders(source: Headers, values: string[]): Headers {
  const headers = filteredHeaders(source);
  headers.delete("content-encoding");
  for (const [key, value] of headers) {
    if (scrubSecrets(key, values) !== key) headers.delete(key);
    else headers.set(key, scrubSecrets(value, values));
  }
  return headers;
}

async function readCapped(stream: ReadableStream<Uint8Array> | null, limit: number): Promise<{
  bytes: Uint8Array;
  truncated: boolean;
}> {
  if (!stream) return { bytes: new Uint8Array(), truncated: false };
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  let truncated = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const remaining = limit - size;
      chunks.push(value.subarray(0, remaining));
      size += Math.min(value.length, remaining);
      if (value.length > remaining) {
        truncated = true;
        await reader.cancel();
        break;
      }
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.length;
  }
  return { bytes, truncated };
}

function scrubCapped(bytes: Uint8Array, truncated: boolean, values: string[]): string {
  let text = new TextDecoder().decode(bytes);
  if (truncated) {
    // A cap can split a credential: suppress any matching prefix at that edge.
    let cut = text.length;
    for (const variant of secretVariants(values)) {
      const start = Math.max(0, text.length - variant.length + 1);
      for (let index = start; index < cut; index++) {
        if (variant.startsWith(text.slice(index))) {
          cut = index;
          break;
        }
      }
    }
    text = text.slice(0, cut);
  }
  return scrubSecrets(text, values);
}

type Authorization = { units: SecretGrantUnit[]; revocations: GrantRevocationSnapshot };
type CommonInput = Pick<SecretHttpInput, "item" | "reason" | "repo" | "host" | "user" | "agent" | "wait_ms">;

export class SecretProxyBroker {
  private readonly now: () => number;
  private readonly fetchImpl: NonNullable<SecretProxyDeps["fetchImpl"]>;
  private readonly log: (message: string) => void;
  private readonly leases = new Map<string, ProxyLease>();

  constructor(private readonly deps: SecretProxyDeps) {
    this.now = deps.now ?? Date.now;
    this.fetchImpl = deps.fetchImpl ?? fetch;
    this.log = deps.log ?? (() => {});
  }

  private revocationAdvanced(units: SecretGrantUnit[], snapshot: GrantRevocationSnapshot): boolean {
    const current = this.deps.grants.snapshotRevocations(units);
    return [...current].some(([key, generation]) => snapshot.get(key) !== generation);
  }

  private async authorize(
    input: CommonInput,
    fields: string[],
    target: URL,
    kind: "http" | "proxy",
    command: string,
    client: AuthedClient,
  ): Promise<Authorization | SecretApprovalResult> {
    const itemName = shortText(input.item, "item", true);
    if (typeof input.reason !== "string") throw new SecretProxyError("reason must be a string");
    const reason = input.reason.trim().replace(/\s+/g, " ");
    if (reason.length < 4 || reason.length > 2000) throw new SecretProxyError("reason must be 4..2000 characters");
    const repo = shortText(input.repo ?? "mcp", "repo", true);
    const identity: SecretGrantIdentity = {
      caller_id: client.name,
      client_id: client.client_id,
      repo: `mcp-${kind}:${repo}@${target.host.toLowerCase()}`,
    };
    if (identity.repo.length > 200) throw new SecretProxyError("host-bound repo identity too long");
    const waitMs = boundedInt(input.wait_ms, "wait_ms", 0, 120_000, 0);
    const context = {
      repo: identity.repo,
      host: shortText(input.host, "host", false),
      user: shortText(input.user, "user", false),
      agent: shortText(input.agent, "agent", false) || undefined,
      client_name: client.name,
    };
    let item;
    try {
      [item] = await this.deps.vault.resolveByName([itemName]);
    } catch {
      throw new SecretProxyError("vault item could not be resolved");
    }
    if (!item || fields.some((field) => !item.fields.includes(field))) {
      throw new SecretProxyError("vault item does not have all requested fields");
    }
    const units = fields.map((field) => ({ item_id: item.item_id, field }));
    const revocations = this.deps.grants.snapshotRevocations(units);
    const keys = units.map((unit) => secretGrantKey(identity, unit));
    const active = this.deps.grants.findActiveForRequest(identity, units, false);
    const hits = keys.map((key) => active.get(key));
    const id = randomUUID();
    const commandHash = commandFingerprint([command]);
    const card: ApprovalCard = {
      id,
      reason,
      command,
      inline_shell: false,
      items: [{ name: itemName, description: item.description || undefined,
        bindings: fields.map((field, index) => ({ field, env: `SECRET_${index + 1}` })) }],
      ...context,
      expires_at: new Date(this.now() + this.deps.approvalTimeoutMs).toISOString(),
    };
    if (hits.every((grant) => grant && grantCoverageExpiry(grant, false, this.now()) !== null)) {
      const grants = hits.map((grant) => grant!);
      const hitKeys = grants.map((grant) => grant.grant_key);
      const sighting = this.deps.grants.recordSighting(identity, commandHash, hitKeys);
      if (!sighting.seen_before) {
        const expiresAt = Math.min(...grants.map((grant) => grantCoverageExpiry(grant, false, this.now())!));
        try {
          this.deps.grants.saveRevokeHandle(id, hitKeys);
        } catch {
          this.log("secret proxy: saving revoke handle failed");
        }
        void this.deps.approver.notifySighting({
          ...card,
          inline_grant: grants.some((grant) => grantCoverageExpiry(grant, true, this.now()) !== null),
          expires_at: expiresAt === PERMANENT_COVERAGE_MS ? "永久" : new Date(expiresAt).toISOString(),
          grant_keys: hitKeys,
        }).catch(() => this.log("secret proxy: sighting notification failed"));
      }
      return { units, revocations };
    }

    // Only authorization stays parked; an abandoned caller never executes an HTTP mutation.
    const approval = (async (): Promise<Authorization | SecretApprovalResult> => {
      const decision = await this.deps.approver.requestApproval(card, this.deps.approvalTimeoutMs);
      if (!decision.approved) {
        return { status: decision.reason, request_id: id, message: `Secret usage ${decision.reason}` };
      }
      try {
        this.deps.grants.save(identity, units, isSecretGrantTtl(decision.ttl) ? decision.ttl : "1h",
          id, decision.decided_by, decision.decided_at, revocations, { inline: false });
      } catch (error) {
        if (error instanceof GrantRevokedDuringApprovalError) {
          throw new SecretProxyError("vault item or field was revoked during approval", 409);
        }
        throw new SecretProxyError("secret grant could not be saved", 500);
      }
      this.deps.grants.recordSighting(identity, commandHash, keys);
      return { units, revocations };
    })();
    void approval.catch(() => this.log("secret proxy: parked approval failed"));
    if (waitMs === 0) return approval;
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      return await Promise.race([
        approval,
        new Promise<SecretApprovalResult>((resolve) => {
          timer = setTimeout(() => resolve({ status: "pending", request_id: id,
            message: "Approval is pending; retry after the owner approves" }), waitMs);
        }),
      ]);
    } finally {
      clearTimeout(timer);
    }
  }

  private async readValues(auth: Authorization): Promise<Map<string, string>> {
    if (this.revocationAdvanced(auth.units, auth.revocations)) throw new SecretProxyError("vault authorization revoked", 409);
    let values: Map<string, string>;
    try {
      values = await this.deps.vault.readValues(auth.units);
    } catch {
      throw new SecretProxyError("vault credentials could not be read", 502);
    }
    if (this.revocationAdvanced(auth.units, auth.revocations)) throw new SecretProxyError("vault authorization revoked", 409);
    const fields = new Map<string, string>();
    for (const unit of auth.units) {
      const value = values.get(valueKey(unit.item_id, unit.field));
      if (value === undefined || value.length === 0) throw new SecretProxyError("vault credential missing", 502);
      fields.set(unit.field, value);
    }
    return fields;
  }

  async executeHttp(input: SecretHttpInput, client: AuthedClient): Promise<SecretHttpResult> {
    const url = targetUrl(input.url);
    const method = typeof input.method === "string" ? input.method.toUpperCase() : "";
    if (!METHODS.has(method)) throw new SecretProxyError("HTTP method invalid");
    const headers = records(input.headers, "headers");
    const query = records(input.query, "query");
    if (input.body !== undefined && typeof input.body !== "string") throw new SecretProxyError("body must be a string");
    if (input.body !== undefined && (method === "GET" || method === "HEAD")) throw new SecretProxyError("GET/HEAD cannot have a body");
    if (Buffer.byteLength(input.body ?? "") > MAX_REQUEST_BYTES) throw new SecretProxyError("request body too large", 413);
    const timeout = boundedInt(input.timeout_s, "timeout_s", 1, 120, 30);
    const fields = fieldReferences([...Object.values(headers), ...Object.values(query), input.body ?? ""]);
    const auth = await this.authorize(input, fields, url, "http", `mcp:secret_http ${method} ${url.origin}${url.pathname}`, client);
    if ("status" in auth) return auth;
    const values = await this.readValues(auth);
    for (const [key, value] of Object.entries(query)) url.searchParams.set(key, substitute(value, values));
    const body = input.body === undefined ? undefined : substitute(input.body, values);
    if (Buffer.byteLength(body ?? "") > MAX_REQUEST_BYTES) throw new SecretProxyError("request body too large", 413);
    let response: Response;
    const signal = AbortSignal.timeout(timeout * 1000);
    try {
      response = await this.fetchImpl(url.toString(), {
        method,
        headers: Object.fromEntries(Object.entries(headers).map(([key, value]) => [key, substitute(value, values)])),
        body,
        redirect: "manual",
        signal,
      });
      const result = await readCapped(response.body, MAX_RESPONSE_BYTES);
      const scrubbed = Buffer.from(scrubCapped(result.bytes, result.truncated, [...values.values()]));
      return { status: "ok", http_status: response.status,
        headers: Object.fromEntries(scrubHeaders(response.headers, [...values.values()])),
        body: new TextDecoder().decode(scrubbed.subarray(0, MAX_RESPONSE_BYTES), { stream: true }),
        truncated: result.truncated || scrubbed.byteLength > MAX_RESPONSE_BYTES };
    } catch {
      if (signal.aborted) return { status: "timeout", request_id: randomUUID(), message: "Upstream request timed out" };
      throw new SecretProxyError("upstream HTTP request failed", 502);
    }
  }

  private leaseInfo(lease: ProxyLease): SecretProxyLeaseInfo {
    const proxyPath = `${PROXY_PATH_PREFIX}${lease.lease_id}`;
    return {
      lease_id: lease.lease_id,
      proxy_path: proxyPath,
      ...(this.deps.proxyBaseUrl ? { proxy_base_url: `${this.deps.proxyBaseUrl.replace(/\/$/, "")}${proxyPath}` } : {}),
      target_base_url: `${lease.targetOrigin}${lease.basePath}`,
      expires_at: new Date(lease.expiresAtMs).toISOString(),
    };
  }

  async createLease(input: SecretProxyLeaseInput, client: AuthedClient): Promise<SecretProxyLeaseResult> {
    const target = targetUrl(input.target_base_url);
    if (target.search) throw new SecretProxyError("target_base_url cannot contain query parameters");
    const fields = validateFields(input.fields, 10);
    const ttl = boundedInt(input.ttl_s, "ttl_s", 60, 3600, 900);
    const basePath = target.pathname.replace(/\/+$/, "");
    const auth = await this.authorize(input, fields, target, "proxy", `mcp:secret_proxy_lease ${target.origin}${basePath}`, client);
    if ("status" in auth) return auth;
    if (this.revocationAdvanced(auth.units, auth.revocations)) throw new SecretProxyError("vault authorization revoked", 409);
    const lease: ProxyLease = {
      lease_id: `ls_${randomBytes(12).toString("hex")}`,
      client_id: client.client_id,
      item_id: auth.units[0].item_id,
      revocations: auth.revocations,
      targetOrigin: target.origin,
      basePath,
      placeholderToField: new Map(fields.map((field) => [`sec_ph_${randomBytes(12).toString("hex")}`, field])),
      expiresAtMs: this.now() + ttl * 1000,
    };
    this.leases.set(lease.lease_id, lease);
    return { status: "ready", ...this.leaseInfo(lease),
      placeholders: Object.fromEntries([...lease.placeholderToField].map(([placeholder, field]) => [field, placeholder])) };
  }

  private leaseUnits(lease: ProxyLease): SecretGrantUnit[] {
    return [...lease.placeholderToField.values()].map((field) => ({ item_id: lease.item_id, field }));
  }

  private leaseValid(lease: ProxyLease): boolean {
    return lease.expiresAtMs > this.now() && !this.revocationAdvanced(this.leaseUnits(lease), lease.revocations);
  }

  async handleProxyRequest(leaseId: string, request: Request, url: URL): Promise<Response> {
    const missing = () => Response.json({ error: "lease not found or expired" }, { status: 404 });
    const lease = this.leases.get(leaseId);
    if (!lease || !this.leaseValid(lease)) {
      this.leases.delete(leaseId);
      return missing();
    }
    const prefix = `${PROXY_PATH_PREFIX}${leaseId}`;
    if (url.pathname !== prefix && !url.pathname.startsWith(`${prefix}/`)) return missing();
    const suffix = url.pathname.slice(prefix.length);
    let decodedPath: string;
    try {
      decodedPath = decodeURIComponent(suffix);
    } catch {
      return Response.json({ error: "invalid proxy path" }, { status: 400 });
    }
    if (decodedPath.split(/[\\/]/).some((segment) => segment === ".." || segment === ".")) {
      return Response.json({ error: "path traversal forbidden" }, { status: 400 });
    }
    const headers = filteredHeaders(request.headers);
    let body: string | undefined;
    if (request.body) {
      const type = headers.get("content-type") ?? "";
      if (type && !/^(text\/|application\/(json|[\w.+-]+\+json|x-www-form-urlencoded|xml)(;|$))/i.test(type)) {
        return Response.json({ error: "proxy body must be UTF-8 text, JSON or form data" }, { status: 415 });
      }
      const read = await readCapped(request.body, MAX_REQUEST_BYTES);
      if (read.truncated) return Response.json({ error: "request body too large" }, { status: 413 });
      try {
        body = new TextDecoder("utf-8", { fatal: true }).decode(read.bytes);
      } catch {
        return Response.json({ error: "proxy body must be UTF-8" }, { status: 415 });
      }
    }
    let found = false;
    const replace = (text: string, replacements: ReadonlyMap<string, string>): string =>
      text.replace(/sec_ph_[0-9a-f]{24}/g, (placeholder) => {
        const value = replacements.get(placeholder);
        if (value === undefined) return placeholder;
        found = true;
        return value;
      });
    const placeholders = new Map([...lease.placeholderToField.keys()].map((placeholder) => [placeholder, placeholder]));
    const incomingQuery = new URLSearchParams(url.search);
    for (const value of incomingQuery.values()) replace(value, placeholders);
    for (const key of incomingQuery.keys()) replace(key, placeholders);
    for (const [key, value] of headers) {
      replace(value, placeholders);
      if (key === "authorization" && /^Basic\s+/i.test(value)) replace(Buffer.from(value.replace(/^Basic\s+/i, ""), "base64").toString("utf8"), placeholders);
    }
    replace(body ?? "", placeholders);
    if (!found) return Response.json({ error: "missing lease placeholder" }, { status: 401 });
    try {
      const values = await this.readValues({ units: this.leaseUnits(lease), revocations: lease.revocations });
      if (!this.leases.has(leaseId) || !this.leaseValid(lease)) return missing();
      const replacements = new Map([...lease.placeholderToField].map(([placeholder, field]) => [placeholder, values.get(field)!]));
      const secrets = [...values.values()];
      const upstream = new URL(`${lease.targetOrigin}${lease.basePath}${suffix}`);
      if (upstream.origin !== lease.targetOrigin) return Response.json({ error: "invalid proxy target" }, { status: 400 });
      for (const [key, value] of incomingQuery) upstream.searchParams.append(replace(key, replacements), replace(value, replacements));
      for (const [key, value] of headers) {
        if (key === "authorization" && /^Basic\s+/i.test(value)) {
          const decoded = Buffer.from(value.replace(/^Basic\s+/i, ""), "base64").toString("utf8");
          const encoded = Buffer.from(replace(decoded, replacements)).toString("base64");
          headers.set(key, `Basic ${encoded}`);
          secrets.push(encoded);
        } else headers.set(key, replace(value, replacements));
      }
      const replacedBody = body === undefined ? undefined : replace(body, replacements);
      if (Buffer.byteLength(replacedBody ?? "") > MAX_REQUEST_BYTES) {
        return Response.json({ error: "request body too large" }, { status: 413 });
      }
      const response = await this.fetchImpl(upstream.toString(), {
        method: request.method,
        headers,
        body: replacedBody,
        redirect: "manual",
        signal: AbortSignal.timeout(30_000),
      });
      const responseBody = await response.text();
      return new Response(request.method === "HEAD" || [204, 205, 304].includes(response.status) ? null : scrubSecrets(responseBody, secrets), {
        status: response.status,
        headers: scrubHeaders(response.headers, secrets),
      });
    } catch (error) {
      if (error instanceof SecretProxyError && error.status === 409) {
        this.leases.delete(leaseId);
        return missing();
      }
      return Response.json({ error: "upstream proxy request failed" }, { status: 502 });
    }
  }

  revokeLease(leaseId: string, client: AuthedClient): boolean {
    const lease = this.leases.get(leaseId);
    if (!lease || lease.client_id !== client.client_id) return false;
    return this.leases.delete(leaseId);
  }

  listLeases(client: AuthedClient): SecretProxyLeaseInfo[] {
    this.sweep();
    return [...this.leases.values()].filter((lease) => lease.client_id === client.client_id).map((lease) => this.leaseInfo(lease));
  }

  sweep(): number {
    let removed = 0;
    for (const [id, lease] of this.leases) {
      if (this.leaseValid(lease)) continue;
      this.leases.delete(id);
      removed++;
    }
    return removed;
  }
}
