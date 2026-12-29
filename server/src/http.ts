// HTTP surface: POST /v1/requests and POST /v1/writes (long polls — the
// connection stays open until decision or timeout), GET /v1/catalog,
// GET /healthz. Bearer token → client identity via the ClientRegistry.
//
// One exception to the bearer gate: GET/POST /entry/<nonce>, the Entry Form.
// Its nonce IS the capability (CONTEXT.md "Entry Form", ADR-0004) — a browser
// has no token — so it is matched before authentication and answers with HTML.

import {
  ENTRY_HEADERS,
  ENTRY_PATH_PREFIX,
  renderEntryDone,
  renderEntryFailed,
  renderEntryGone,
  renderEntryPage,
} from "./entry.ts";
import type { WebhookApprover } from "./approver_webhook.ts";
import type { ClientRegistry } from "./clients.ts";
import { EnvBroker, EnvError } from "./envs/broker.ts";
import { GRANT_PAGE_PATH, type GrantPageHandler } from "./grant_page.ts";
import { MAX_BODY_BYTES, readBodyLimited, readFormBodyLimited } from "./http_body.ts";
import type { createMcpHandler } from "./mcp.ts";
import { RequestBroker, RequestError } from "./requests.ts";
import { PROXY_PATH_PREFIX, type SecretProxyBroker } from "./secret_proxy.ts";
import type { Vault } from "./vault.ts";
import { WriteBroker, WriteError } from "./writes.ts";

export type McpHandler = ReturnType<typeof createMcpHandler>;

export type HttpDeps = {
  clients: ClientRegistry;
  broker: RequestBroker;
  writes: WriteBroker;
  vault: Vault;
  envs?: EnvBroker;
  secretProxy?: SecretProxyBroker;
  mcp?: McpHandler;
  hostname: string;
  port: number;
  /** Effective approval timeout, advertised to clients so their HTTP deadline
   * can always exceed the server-side parking window. */
  approvalTimeoutMs?: number;
  /** Built in main.ts; when absent the /repo-grants route is a plain 404. */
  grantPage?: GrantPageHandler;
  /** Present when APPROVER_MODE=webhook; mounts /v1/approver/* callback API. */
  webhookApprover?: WebhookApprover;
  log?: (message: string) => void;
};

export const APPROVAL_TIMEOUT_HEADER = "X-Secretary-Approval-Timeout";
export const ENV_ID_HEADER = "X-Secretary-Env-Id";

/** Long-poll heartbeat: harmless leading whitespace before the JSON body keeps
 * intermediaries from killing an idle-looking connection during a 300 s approval. */
const HEARTBEAT_INTERVAL_MS = 20_000;

function json(status: number, value: unknown, closeConnection = false): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: {
      "Content-Type": "application/json",
      // See closeAfterUnreadBody().
      ...(closeConnection ? { Connection: "close" } : {}),
    },
  });
}

/**
 * A response that refuses to read the rest of the request body must close the
 * connection.
 *
 * We answer an oversized upload as soon as the cap is passed, while the client
 * is still sending. Keeping that connection alive leaves unread bytes in the
 * pipe, and whatever the peer sends next is read as the start of a new request
 * — the next response then carries a status belonging to nobody (a stray 431
 * was how this surfaced). Closing is the only correct end to a half-read
 * request.
 */
const closeAfterUnreadBody = true;

function bearerToken(request: Request): string | null {
  const header = request.headers.get("Authorization") ?? "";
  const match = header.match(/^Bearer\s+(\S+)$/);
  return match ? match[1] : null;
}

/**
 * Stream whitespace heartbeats while `pending` is unsettled, then the JSON
 * result. JSON.parse tolerates leading whitespace, so clients just
 * text().trim() — but the connection never looks idle.
 */
function longPollResponse(
  pending: Promise<unknown>,
  log: (message: string) => void,
  extraHeaders: Record<string, string> = {},
): Response {
  const encoder = new TextEncoder();
  let timer: ReturnType<typeof setInterval> | undefined;
  // Once the client disconnects (cancel) or the stream closes, the controller
  // must never be touched again: enqueue() on a closed controller throws, and
  // outside a try it would take the whole process down with it. Every write
  // and close goes through these guards.
  let closed = false;
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      const safeEnqueue = (text: string) => {
        if (closed) return;
        try {
          controller.enqueue(encoder.encode(text));
        } catch {
          // Controller raced into a closed/errored state; stop writing.
          closed = true;
          clearInterval(timer);
        }
      };
      const safeClose = () => {
        clearInterval(timer);
        if (closed) return;
        closed = true;
        try {
          controller.close();
        } catch {
          // Already errored/cancelled.
        }
      };
      // Flush one byte immediately. A client's `fetch` does not resolve its
      // Response until the first body byte arrives, so without this the caller
      // sits for a whole heartbeat before its own wait even starts — and that
      // silent prologue lands squarely on top of an agent harness's command
      // timeout, which is the failure ADR-0006 exists to remove.
      safeEnqueue("\n");
      timer = setInterval(() => safeEnqueue("\n"), HEARTBEAT_INTERVAL_MS);
      // NOTE on disconnects: the parked approval is deliberately NOT cancelled
      // when the client goes away — the Owner may already be reading the card,
      // and their decision still applies to the Grant store exactly as if the
      // client had waited. Only the response delivery is dropped; the client
      // has already failed closed on its side (no envelope ever reached it).
      pending
        .then((result) => {
          safeEnqueue(JSON.stringify(result));
        })
        .catch((error) => {
          // Status is already committed; deliver the error in-band. The client
          // treats a JSON body with `error` as failure (fail closed).
          const message = error instanceof RequestError || error instanceof WriteError
            ? error.message
            : (log(`request failed: ${error instanceof Error ? (error.stack ?? error.message) : String(error)}`),
              "internal error");
          safeEnqueue(JSON.stringify({ error: message }));
        })
        .finally(safeClose);
    },
    cancel() {
      // Client disconnected mid-poll.
      closed = true;
      clearInterval(timer);
      log("long-poll client disconnected before the decision; response dropped (request continues)");
    },
  });
  return new Response(stream, {
    status: 200,
    headers: { "Content-Type": "application/json", ...extraHeaders },
  });
}

type BodyOutcome = { value: unknown } | { error: string; status: number; close?: boolean };

async function readJsonBody(request: Request): Promise<BodyOutcome> {
  const lengthHeader = Number(request.headers.get("content-length") ?? 0);
  if (lengthHeader > MAX_BODY_BYTES) return { error: "body too large", status: 413, close: true };
  let text: string;
  try {
    text = await readBodyLimited(request, MAX_BODY_BYTES);
  } catch {
    return { error: "body too large", status: 413, close: true };
  }
  try {
    return { value: JSON.parse(text) };
  } catch {
    return { error: "invalid JSON body", status: 400 };
  }
}

function html(status: number, body: string, closeConnection = false): Response {
  return new Response(body, {
    status,
    headers: closeConnection ? { ...ENTRY_HEADERS, Connection: "close" } : ENTRY_HEADERS,
  });
}

/**
 * The Entry Form. Unknown, expired, and already-used nonces all get the same
 * page and the same status: telling them apart would confirm to a guesser that
 * a nonce once existed. The nonce itself is never logged.
 */
async function handleEntry(
  url: URL,
  request: Request,
  writes: WriteBroker,
  log: (message: string) => void,
): Promise<Response> {
  const nonce = decodeURIComponent(url.pathname.slice(ENTRY_PATH_PREFIX.length));
  if (request.method === "GET") {
    const draft = writes.entries.find(nonce);
    return draft ? html(200, renderEntryPage(draft)) : html(404, renderEntryGone());
  }
  if (request.method !== "POST") return html(405, renderEntryGone());

  const found = writes.entries.find(nonce);
  // Answered without reading the body at all — same reasoning as above.
  if (!found) return html(404, renderEntryGone(), closeAfterUnreadBody);

  let form: FormData;
  try {
    form = await readFormBodyLimited(request);
  } catch {
    // The body was refused mid-upload, so the connection must not be reused.
    return html(400, renderEntryPage(found, "表单读取失败，请重试。"), closeAfterUnreadBody);
  }
  const values = new Map<string, string>();
  for (const field of found.owner_fields) {
    const raw = form.get(`f_${field}`);
    if (typeof raw !== "string" || raw.length === 0) {
      // Keep the draft alive: an empty box is a slip, not a spent capability.
      return html(400, renderEntryPage(found, `请填写 ${field}。`));
    }
    values.set(field, raw);
  }

  // Single use: consume before applying, so a double submit cannot write twice.
  const draft = writes.entries.take(nonce);
  if (!draft) return html(404, renderEntryGone());
  try {
    await writes.submitEntry(draft, values);
  } catch (error) {
    const message = error instanceof WriteError ? error.message : "写入失败，请检查服务端日志。";
    if (!(error instanceof WriteError)) {
      log(`entry submit failed: ${error instanceof Error ? (error.stack ?? error.message) : String(error)}`);
    }
    return html(409, renderEntryFailed(message));
  }
  return html(200, renderEntryDone(draft.item));
}

async function handleWebhookApprover(
  url: URL,
  request: Request,
  approver: WebhookApprover,
  log: (message: string) => void,
): Promise<Response> {
  const token = bearerToken(request);
  if (!approver.authenticateCallback(token)) {
    return json(401, { error: "unauthorized" });
  }

  if (url.pathname === "/v1/approver/pending" && request.method === "GET") {
    return json(200, { pending: approver.listPending() });
  }

  if (url.pathname === "/v1/approver/grants" && request.method === "GET") {
    try {
      const grants = await approver.listGrants();
      return json(200, { grants });
    } catch (error) {
      log(`approver grants list failed: ${error instanceof Error ? error.message : String(error)}`);
      return json(500, { error: "grants unavailable" });
    }
  }

  if (url.pathname === "/v1/approver/grants/revoke" && request.method === "POST") {
    const body = await readJsonBody(request);
    if ("error" in body) return json(body.status, { error: body.error }, body.close === true);
    if (!body.value || typeof body.value !== "object" || Array.isArray(body.value)) {
      return json(400, { error: "invalid JSON object" });
    }
    const payload = body.value as Record<string, unknown>;
    const scopeRaw = payload.scope ?? "all";
    if (scopeRaw !== "all" && scopeRaw !== "inline") {
      return json(400, { error: "scope must be \"all\" or \"inline\"" });
    }
    const approvalId = typeof payload.approval_id === "string" ? payload.approval_id.trim() : "";
    const sightingId = typeof payload.sighting_id === "string" ? payload.sighting_id.trim() : "";
    if ((!approvalId && !sightingId) || (approvalId && sightingId)) {
      return json(400, { error: "provide exactly one of approval_id or sighting_id" });
    }
    try {
      if (approvalId) {
        const removed = await approver.revokeByApproval(approvalId, scopeRaw);
        return json(200, { ok: true, removed });
      }
      const removed = await approver.revokeBySighting(sightingId, scopeRaw);
      if (removed === null) {
        return json(404, { error: "sighting handle not found" });
      }
      return json(200, { ok: true, removed });
    } catch (error) {
      log(`approver grant revoke failed: ${error instanceof Error ? error.message : String(error)}`);
      return json(500, { error: "revoke failed" });
    }
  }

  const requestDecide = url.pathname.match(/^\/v1\/approver\/requests\/([^/]+)\/decide$/);
  if (requestDecide && request.method === "POST") {
    const body = await readJsonBody(request);
    if ("error" in body) return json(body.status, { error: body.error }, body.close === true);
    if (!body.value || typeof body.value !== "object" || Array.isArray(body.value)) {
      return json(400, { error: "invalid JSON object" });
    }
    const payload = body.value as Record<string, unknown>;
    const id = decodeURIComponent(requestDecide[1]);
    const outcome = approver.decideApproval(id, {
      approved: payload.approved as boolean,
      ttl: payload.ttl as never,
      decided_by: payload.decided_by as string | undefined,
    });
    if (!outcome.ok) {
      return json(outcome.code === "not_found" ? 404 : 400, { error: outcome.message });
    }
    return json(200, { ok: true });
  }

  const writeDecide = url.pathname.match(/^\/v1\/approver\/writes\/([^/]+)\/decide$/);
  if (writeDecide && request.method === "POST") {
    const body = await readJsonBody(request);
    if ("error" in body) return json(body.status, { error: body.error }, body.close === true);
    if (!body.value || typeof body.value !== "object" || Array.isArray(body.value)) {
      return json(400, { error: "invalid JSON object" });
    }
    const payload = body.value as Record<string, unknown>;
    const id = decodeURIComponent(writeDecide[1]);
    const outcome = approver.decideWrite(id, {
      approved: payload.approved as boolean,
      decided_by: payload.decided_by as string | undefined,
    });
    if (!outcome.ok) {
      return json(outcome.code === "not_found" ? 404 : 400, { error: outcome.message });
    }
    return json(200, { ok: true });
  }

  if (url.pathname === "/v1/approver/envs" && request.method === "GET") {
    try {
      const envs = await approver.listEnvs();
      return json(200, { envs });
    } catch (error) {
      log(`approver envs list failed: ${error instanceof Error ? error.message : String(error)}`);
      return json(500, { error: "envs unavailable" });
    }
  }

  const envDecide = url.pathname.match(/^\/v1\/approver\/envs\/([^/]+)\/decide$/);
  if (envDecide && request.method === "POST") {
    const body = await readJsonBody(request);
    if ("error" in body) return json(body.status, { error: body.error }, body.close === true);
    if (!body.value || typeof body.value !== "object" || Array.isArray(body.value)) {
      return json(400, { error: "invalid JSON object" });
    }
    const payload = body.value as Record<string, unknown>;
    const id = decodeURIComponent(envDecide[1]);
    const outcome = approver.decideEnv(id, {
      approved: payload.approved as boolean,
      ttl: payload.ttl as never,
      decided_by: payload.decided_by as string | undefined,
    });
    if (!outcome.ok) {
      return json(outcome.code === "not_found" ? 404 : 400, { error: outcome.message });
    }
    return json(200, { ok: true });
  }

  const envClose = url.pathname.match(/^\/v1\/approver\/envs\/([^/]+)\/close$/);
  if (envClose && request.method === "POST") {
    const envId = decodeURIComponent(envClose[1]);
    try {
      const closed = await approver.closeEnv(envId);
      return json(closed ? 200 : 404, closed ? { ok: true } : { error: "env not found or already closed" });
    } catch (error) {
      log(`approver env close failed: ${error instanceof Error ? error.message : String(error)}`);
      return json(500, { error: "env close failed" });
    }
  }

  return json(404, { error: "not found" });
}

export function startHttpServer(deps: HttpDeps) {
  const log = deps.log ?? ((message: string) => console.log(message));
  const server = Bun.serve({
    hostname: deps.hostname,
    port: deps.port,
    idleTimeout: 120,
    fetch: async (request, srv) => {
      const url = new URL(request.url);

      if (url.pathname === "/healthz" && request.method === "GET") {
        return json(200, { ok: true });
      }

      if (url.pathname.startsWith(ENTRY_PATH_PREFIX)) {
        return handleEntry(url, request, deps.writes, log);
      }

      // Origin-locked placeholder reverse proxy (/p/<lease_id>/...): authorized
      // by the unguessable lease_id + placeholder capability rather than a
      // client bearer token so unmodified local tools (curl/SDKs) can use it.
      if (url.pathname.startsWith(PROXY_PATH_PREFIX)) {
        if (!deps.secretProxy) return json(404, { error: "not found" });
        const rest = url.pathname.slice(PROXY_PATH_PREFIX.length);
        const slash = rest.indexOf("/");
        const leaseId = slash < 0 ? rest : rest.slice(0, slash);
        if (!leaseId) return json(404, { error: "lease not found or expired" });
        srv.timeout(request, 0);
        return deps.secretProxy.handleProxyRequest(leaseId, request, url);
      }

      // The Repo Grants page uses its own fixed-token auth (ADR-0011), so it
      // is matched before the bearer gate exactly like the Entry Form.
      if (url.pathname === GRANT_PAGE_PATH || url.pathname === `${GRANT_PAGE_PATH}/`) {
        if (!deps.grantPage) return json(404, { error: "not found" });
        return deps.grantPage.handle(request, url);
      }

      // External approver callback API (APPROVER_MODE=webhook). Authenticated
      // strictly with APPROVER_WEBHOOK_SECRET, never with ordinary client tokens.
      if (url.pathname === "/v1/approver" || url.pathname.startsWith("/v1/approver/")) {
        if (!deps.webhookApprover) return json(404, { error: "not found" });
        return handleWebhookApprover(url, request, deps.webhookApprover, log);
      }

      const token = bearerToken(request);
      const client = token ? deps.clients.authenticate(token) : null;
      if (!client) return json(401, { error: "unauthorized" });

      if (url.pathname === "/mcp") {
        if (!deps.mcp) return json(404, { error: "MCP endpoint is not enabled" });
        srv.timeout(request, 0);
        return deps.mcp.handle(request, client);
      }

      if (url.pathname === "/v1/catalog" && request.method === "GET") {
        try {
          const items = await deps.vault.catalog(url.searchParams.get("query") ?? "");
          return json(200, { items });
        } catch (error) {
          log(`catalog failed: ${error instanceof Error ? error.message : String(error)}`);
          return json(500, { error: "catalog unavailable" });
        }
      }

      if (url.pathname === "/v1/writes" && request.method === "POST") {
        const body = await readJsonBody(request);
        if ("error" in body) return json(body.status, { error: body.error }, body.close === true);
        let pending: Promise<unknown>;
        try {
          pending = deps.writes.handle(body.value, client);
        } catch (error) {
          if (error instanceof WriteError) return json(error.status, { error: error.message });
          log(`write rejected: ${error instanceof Error ? error.message : String(error)}`);
          return json(500, { error: "internal error" });
        }
        srv.timeout(request, 0);
        return longPollResponse(pending, log, deps.approvalTimeoutMs
          ? { [APPROVAL_TIMEOUT_HEADER]: String(Math.ceil(deps.approvalTimeoutMs / 1000)) }
          : {});
      }

      if (url.pathname === "/v1/requests" && request.method === "POST") {
        const lengthHeader = Number(request.headers.get("content-length") ?? 0);
        if (lengthHeader > MAX_BODY_BYTES) return json(413, { error: "body too large" });
        // Enforce the cap WHILE reading: a chunked body must not buffer past
        // the limit before being rejected.
        let text: string;
        try {
          text = await readBodyLimited(request, MAX_BODY_BYTES);
        } catch {
          return json(413, { error: "body too large" });
        }
        let body: unknown;
        try {
          body = JSON.parse(text);
        } catch {
          return json(400, { error: "invalid JSON body" });
        }
        let pending: Promise<unknown>;
        try {
          // Synchronous validation errors (parse, auth mismatch) become proper
          // HTTP statuses; only the parked wait streams.
          pending = deps.broker.handle(body, client);
        } catch (error) {
          if (error instanceof RequestError) return json(error.status, { error: error.message });
          log(`request rejected: ${error instanceof Error ? error.message : String(error)}`);
          return json(500, { error: "internal error" });
        }
        // Disable the per-connection idle timeout for the approval long poll.
        srv.timeout(request, 0);
        return longPollResponse(pending, log, deps.approvalTimeoutMs
          ? { [APPROVAL_TIMEOUT_HEADER]: String(Math.ceil(deps.approvalTimeoutMs / 1000)) }
          : {});
      }

      if (url.pathname === "/v1/envs" || url.pathname.startsWith("/v1/envs/")) {
        if (!deps.envs) {
          return json(404, { error: "ephemeral environments are not enabled on this broker" });
        }
        try {
          if (url.pathname === "/v1/envs/capabilities" && request.method === "GET") {
            return json(200, { capabilities: deps.envs.listCapabilities() });
          }
          if (url.pathname === "/v1/envs" && request.method === "GET") {
            return json(200, { envs: deps.envs.listForClient(client) });
          }
          if (url.pathname === "/v1/envs" && request.method === "POST") {
            const body = await readJsonBody(request);
            if ("error" in body) return json(body.status, { error: body.error }, body.close === true);
            const { env_id, pending } = deps.envs.open(body.value, client);
            srv.timeout(request, 0);
            return longPollResponse(pending, log, {
              [ENV_ID_HEADER]: env_id,
              ...(deps.approvalTimeoutMs
                ? { [APPROVAL_TIMEOUT_HEADER]: String(Math.ceil(deps.approvalTimeoutMs / 1000)) }
                : {}),
            });
          }
          const grantMatch = url.pathname.match(/^\/v1\/envs\/([^/]+)\/grant$/);
          if (grantMatch && request.method === "POST") {
            const body = await readJsonBody(request);
            if ("error" in body) return json(body.status, { error: body.error }, body.close === true);
            const envId = decodeURIComponent(grantMatch[1]);
            const pending = deps.envs.grant(envId, body.value, client);
            srv.timeout(request, 0);
            return longPollResponse(pending, log, {
              [ENV_ID_HEADER]: envId,
              ...(deps.approvalTimeoutMs
                ? { [APPROVAL_TIMEOUT_HEADER]: String(Math.ceil(deps.approvalTimeoutMs / 1000)) }
                : {}),
            });
          }
          const execMatch = url.pathname.match(/^\/v1\/envs\/([^/]+)\/exec$/);
          if (execMatch && request.method === "POST") {
            const body = await readJsonBody(request);
            if ("error" in body) return json(body.status, { error: body.error }, body.close === true);
            const envId = decodeURIComponent(execMatch[1]);
            srv.timeout(request, 0);
            const result = await deps.envs.exec(envId, body.value, client);
            return json(200, result);
          }
          const envMatch = url.pathname.match(/^\/v1\/envs\/([^/]+)$/);
          if (envMatch && request.method === "GET") {
            const envId = decodeURIComponent(envMatch[1]);
            return json(200, { env: deps.envs.getStatus(envId, client) });
          }
          if (envMatch && request.method === "DELETE") {
            const envId = decodeURIComponent(envMatch[1]);
            const env = await deps.envs.close(envId, "client_closed", client);
            return json(200, { env });
          }
        } catch (error) {
          if (error instanceof EnvError) return json(error.status, { error: error.message });
          log(`env request failed: ${error instanceof Error ? error.message : String(error)}`);
          return json(500, { error: "internal error" });
        }
      }

      return json(404, { error: "not found" });
    },
  });
  log(`secretary broker listening on ${deps.hostname}:${server.port}`);
  return server;
}
