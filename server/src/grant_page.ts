// Repo Grants page: the Owner's phone-first page for long-term, all-clients
// Grants (ADR-0011).
//
// Security shape:
// - Authentication is a FIXED token configured at deployment time
//   (`GRANT_PAGE_TOKEN`), not a one-time Entry Form link: this page is a
//   long-lived settings surface, not a single capability. The token arrives
//   once as `?token=`, is compared in constant time, and is exchanged for an
//   HttpOnly, SameSite=Lax cookie so form posts never carry it.
// - The page is 404 unless the token is configured. Losing the token, or
//   leaking it, is a deploy-time decision: the token is deliberately NOT
//   appended to the `/grants` link that goes through Telegram.
// - Add and remove are two-step: a confirmation page always renders the
//   details (and the Q9 risk warning for adds) before anything is written.
// - The page only ever writes ordinary, all-clients Grants. Inline permission
//   stays on the approval cards (ADR-0009), and ordinary Approvals' rows are
//   not editable here — `revokeLongTerm` is scoped by the admin approval-id
//   prefix.
// - Create and delete each send one SILENT Telegram record through the
//   existing write-note channel. Nothing changes grants silently.

import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import type { WriteNote } from "./approver.ts";
import { STYLE, escapeHtml } from "./entry.ts";
import {
  ALL_CLIENTS,
  assertSecretRepo,
  clientScopeLabel,
  GrantStore,
  LONG_TERM_APPROVAL_PREFIX,
  type SecretGrant,
} from "./grants.ts";
import { readFormBodyLimited } from "./http_body.ts";
import {
  isSecretGrantTtl,
  secretGrantTtlHours,
  type SecretField,
  type SecretGrantTtl,
} from "./types.ts";
import type { SafeCatalogItem, Vault } from "./vault.ts";

export const GRANT_PAGE_PATH = "/repo-grants";
export const GRANT_PAGE_COOKIE = "secretary_grant_page";

/** The Owner should not have to re-enter the token on every phone visit. */
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

/**
 * Soft online-guessing limit: one instance-wide sliding window, no per-IP
 * state. This is a single-Owner tool, so "per client" would be the same bucket
 * once a reverse proxy or container port mapping hides the peer address; a
 * single window is simpler, bounded, and cannot grow without limit.
 *
 * Semantics:
 * - A request carrying an already-valid session cookie bypasses the window
 *   entirely (the Owner's own browser is never locked out).
 * - Only failed authentication enters the window; a success does not reset
 *   it (an attacker must not wash away attempts by lucking into one correct
 *   request).
 * - Once the window holds the limit, every new authentication attempt is
 *   answered 429 — including a correct token — until old failures age out.
 *   That is the intended cost of the soft limit: an attacker can briefly block
 *   a NEW login, but never an existing session.
 */
const AUTH_FAILURE_LIMIT = 10;
const AUTH_FAILURE_WINDOW_MS = 60 * 1000;

/** Q9 from the parent spec: the repo is client-reported and forgeable. */
export const REPO_GRANTS_RISK_WARNING =
  "「仓库」由客户端自报、可以伪造，只适合低风险的条目。";

const TTL_CHOICES: ReadonlyArray<{ value: SecretGrantTtl; label: string }> = [
  { value: "permanent", label: "永久" },
  { value: "1h", label: "1 小时" },
  { value: "8h", label: "8 小时" },
  { value: "7d", label: "7 天" },
  { value: "30d", label: "30 天" },
];

/** Fields the page offers; the parent spec deliberately confines the page to these. */
const PAGE_FIELDS: readonly SecretField[] = ["password", "username"];

export type GrantPageDeps = {
  store: GrantStore;
  vault: Pick<Vault, "catalog" | "itemNames" | "resolveByName">;
  /** Empty disables the page (404), the safest default. */
  token: string;
  /** Silent Telegram record for every add/remove. */
  notify: (note: WriteNote) => Promise<void> | void;
  now?: () => number;
  log?: (message: string) => void;
};

/** One row as the page shows it. */
export type GrantRowView = {
  grant_key: string;
  repo: string;
  item_id: string;
  item_name: string;
  field: SecretField;
  ttl: SecretGrantTtl;
  permanent: boolean;
  expires_at?: string;
  created_at: string;
};

type Prefill = { repo: string; item: string; field: string; ttl: string };

type ValidatedAdd = {
  repo: string;
  item_name: string;
  item_id: string;
  field: SecretField;
  ttl: SecretGrantTtl;
};

function ttlLabel(ttl: SecretGrantTtl): string {
  return TTL_CHOICES.find((choice) => choice.value === ttl)?.label ?? ttl;
}

function shortTime(iso: string): string {
  return `${iso.slice(0, 16).replace("T", " ")} UTC`;
}

function limitText(value: string, max: number): string {
  return value.length <= max ? value : `${value.slice(0, max - 1)}…`;
}

/** Constant-time token comparison over fixed-length digests. */
function tokenMatches(expected: string, provided: string): boolean {
  const expectedDigest = createHash("sha256").update(expected, "utf8").digest();
  const providedDigest = createHash("sha256").update(provided, "utf8").digest();
  return timingSafeEqual(expectedDigest, providedDigest);
}

function isTlsRequest(request: Request, url: URL): boolean {
  if (url.protocol === "https:") return true;
  const forwarded = request.headers.get("x-forwarded-proto")?.split(",")[0]?.trim().toLowerCase();
  return forwarded === "https";
}

// ---------------------------------------------------------------------------
// Page shell
// ---------------------------------------------------------------------------

const PAGE_STYLE = `
h2 { font-size:1rem; margin:1.75rem 0 .35rem; }
h3 { font-size:.95rem; margin:1.1rem 0 .4rem; word-break:break-word; }
input[type=text], select { width:100%; box-sizing:border-box; padding:.6rem .7rem; font-size:1rem;
  border:1px solid #c9c9cf; border-radius:8px; background:inherit; color:inherit; }
select { appearance:auto; }
button.secondary { background:transparent; color:inherit; border:1px solid #c9c9cf; }
button.danger { background:#b3261e; }
.warn { margin:0 0 1.25rem; padding:.75rem .9rem; border-radius:8px; font-size:.9rem;
  background:#fff4e5; border:1px solid #f0c36d; color:#6b4a00; }
@media (prefers-color-scheme: dark) { .warn { background:#33280f; border-color:#6b5320; color:#f3d9a4; } }
.row { display:flex; gap:.75rem; align-items:flex-start; justify-content:space-between;
  padding:.7rem 0; border-top:1px solid rgba(127,127,127,.25); }
.row:first-child { border-top:0; }
.row .body { min-width:0; }
.row .title { font-weight:600; word-break:break-word; }
.row form { margin:0; flex:0 0 auto; }
.row button { width:auto; padding:.45rem .7rem; font-size:.85rem; }
.meta { margin-top:.15rem; font-size:.82rem; opacity:.7; word-break:break-word; }
.nowrap { white-space:nowrap; }
.badge { display:inline-block; margin-right:.35rem; padding:.05rem .4rem; border-radius:999px;
  font-size:.75rem; background:rgba(127,127,127,.16); }
.empty { opacity:.7; font-size:.9rem; }
form.add { margin:0 0 .5rem; }
.note-inline { margin:.1rem 0 1rem; font-size:.85rem; opacity:.7; }
`;

const PAGE_HEADERS: Record<string, string> = {
  "Content-Type": "text/html; charset=utf-8",
  "Cache-Control": "no-store, no-cache, must-revalidate",
  "Referrer-Policy": "no-referrer",
  "X-Robots-Tag": "noindex, nofollow",
  "X-Content-Type-Options": "nosniff",
  // No inline script on this page at all; keep the policy as tight as the
  // Entry Form's while reflecting that.
  "Content-Security-Policy":
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
};

function page(title: string, body: string): string {
  return `<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<meta name="referrer" content="no-referrer">
<title>${escapeHtml(title)}</title>
<style>${STYLE}${PAGE_STYLE}</style>
</head><body><main><div class="card">${body}</div></main></body></html>`;
}

function htmlResponse(status: number, body: string, extraHeaders: Record<string, string> = {}): Response {
  return new Response(body, { status, headers: { ...PAGE_HEADERS, ...extraHeaders } });
}

export function renderGrantPageNotFound(): string {
  // Same page whether the feature is disabled or the token was wrong on a
  // disabled deployment; an unconfigured page must not advertise itself.
  return page("页面不存在 · secretary", `
    <h1 class="bad">页面不存在</h1>
    <p class="sub">这个配置页没有在本部署中启用。</p>`);
}

export function renderGrantPageRateLimited(): string {
  return page("尝试次数过多 · secretary", `
    <h1 class="bad">尝试次数过多</h1>
    <p class="sub">访问令牌校验失败太多次，请 1 分钟后再试。</p>`);
}

export function renderGrantPageDenied(): string {
  return page("需要访问令牌 · secretary", `
    <h1>需要访问令牌</h1>
    <p class="sub">在地址后加上部署时配置的 <code>?token=…</code> 再打开一次；之后这台设备会用 cookie 记住。</p>
    <p class="note">令牌来自 broker 的 <code>GRANT_PAGE_TOKEN</code> 配置。</p>`);
}

export function renderGrantPageList(input: {
  rows: GrantRowView[];
  repos: string[];
  items: SafeCatalogItem[];
  error?: string;
  notice?: string;
  prefill?: Prefill;
}): string {
  const prefill = input.prefill ?? { repo: "", item: "", field: "password", ttl: "permanent" };
  const repoOptions = input.repos
    .map((repo) => `<option value="${escapeHtml(repo)}"></option>`)
    .join("");
  const itemOptions = input.items
    .map((item) => `<option value="${escapeHtml(item.name)}"${item.name === prefill.item ? " selected" : ""}>${escapeHtml(item.name)}（${escapeHtml(item.fields.join("、"))}）</option>`)
    .join("");
  const fieldOptions = PAGE_FIELDS
    .map((field) => `<option value="${escapeHtml(field)}"${field === prefill.field ? " selected" : ""}>${escapeHtml(field)}</option>`)
    .join("");
  const ttlOptions = TTL_CHOICES
    .map((choice) => `<option value="${choice.value}"${choice.value === prefill.ttl ? " selected" : ""}>${choice.label}</option>`)
    .join("");

  const byRepo = new Map<string, GrantRowView[]>();
  for (const row of input.rows) {
    byRepo.set(row.repo, [...(byRepo.get(row.repo) ?? []), row]);
  }
  const groups = [...byRepo].map(([repo, rows]) => `
    <h3>${escapeHtml(limitText(repo, 200))}</h3>
    ${rows.map(grantRowHtml).join("")}`).join("");

  return page("仓库授权 · secretary", `
    <h1>仓库授权</h1>
    <p class="sub">这些长期授权对<strong>所有客户端</strong>生效：在对应仓库里用非内联命令取这些字段时不再需要审批。</p>
    ${input.notice ? `<p class="good">${escapeHtml(input.notice)}</p>` : ""}
    ${input.error ? `<p class="bad">${escapeHtml(input.error)}</p>` : ""}
    <form class="add" method="post" action="${GRANT_PAGE_PATH}" autocomplete="off">
      <input type="hidden" name="action" value="confirm_add">
      <label><span>仓库</span>
        <input type="text" name="repo" list="repo-options" value="${escapeHtml(prefill.repo)}"
               placeholder="github.com/owner/repo" maxlength="200" required>
        <datalist id="repo-options">${repoOptions}</datalist>
      </label>
      <label><span>条目</span>
        <select name="item" required>${itemOptions || `<option value="">（vault 里暂无可用条目）</option>`}</select>
      </label>
      <label><span>字段</span>
        <select name="field" required>${fieldOptions}</select>
      </label>
      <label><span>有效期</span>
        <select name="ttl" required>${ttlOptions}</select>
      </label>
      <p class="note-inline">客户端范围：所有客户端</p>
      <button type="submit">下一步：确认添加</button>
    </form>

    <h2>已有长期授权</h2>
    ${groups || `<p class="empty">还没有长期授权。</p>`}
    <p class="note">普通审批卡产生的授权不在这里显示；它们用 <code>/grants</code> 查看和吊销。</p>`);
}

function grantRowHtml(row: GrantRowView): string {
  // "永久" is a validity; a finite row's badge must say it is an expiry time,
  // not leave a bare timestamp next to it.
  const validity = row.permanent
    ? "永久"
    : row.expires_at ? `到期 ${shortTime(row.expires_at)}` : "—";
  return `
    <div class="row">
      <div class="body">
        <div class="title">${escapeHtml(row.item_name)}（${escapeHtml(row.field)}）</div>
        <div class="meta">
          <span class="badge">${escapeHtml(clientScopeLabel(ALL_CLIENTS))}</span>
          <span class="badge">${escapeHtml(validity)}</span>
          <span class="nowrap">创建于 ${escapeHtml(shortTime(row.created_at))}</span>
        </div>
      </div>
      <form method="post" action="${GRANT_PAGE_PATH}">
        <input type="hidden" name="action" value="confirm_delete">
        <input type="hidden" name="grant_key" value="${escapeHtml(row.grant_key)}">
        <button class="danger" type="submit">删除</button>
      </form>
    </div>`;
}

export function renderGrantPageAddConfirm(value: ValidatedAdd): string {
  return page("确认添加 · secretary", `
    <h1>确认添加长期授权</h1>
    <p class="sub">确认后立刻生效，不需要再经过 Telegram 审批。</p>
    <div class="warn"><strong>⚠️ 风险提醒：</strong>${escapeHtml(REPO_GRANTS_RISK_WARNING)}</div>
    <dl>
      <dt>仓库</dt><dd>${escapeHtml(limitText(value.repo, 200))}</dd>
      <dt>条目</dt><dd>${escapeHtml(limitText(value.item_name, 200))}</dd>
      <dt>字段</dt><dd>${escapeHtml(value.field)}</dd>
      <dt>客户端范围</dt><dd>所有客户端</dd>
      <dt>有效期</dt><dd>${escapeHtml(ttlLabel(value.ttl))}</dd>
    </dl>
    <form method="post" action="${GRANT_PAGE_PATH}">
      <input type="hidden" name="action" value="commit_add">
      <input type="hidden" name="repo" value="${escapeHtml(value.repo)}">
      <input type="hidden" name="item" value="${escapeHtml(value.item_name)}">
      <input type="hidden" name="field" value="${escapeHtml(value.field)}">
      <input type="hidden" name="ttl" value="${escapeHtml(value.ttl)}">
      <button type="submit">确认添加</button>
    </form>
    <form method="post" action="${GRANT_PAGE_PATH}">
      <input type="hidden" name="action" value="cancel">
      <button class="secondary" type="submit">返回</button>
    </form>`);
}

export function renderGrantPageDeleteConfirm(row: GrantRowView): string {
  const validity = row.permanent ? "永久" : row.expires_at ? shortTime(row.expires_at) : "—";
  return page("确认删除 · secretary", `
    <h1>确认删除这条长期授权？</h1>
    <p class="sub">删除后，这个仓库里的这个条目字段会重新进入审批。</p>
    <dl>
      <dt>仓库</dt><dd>${escapeHtml(limitText(row.repo, 200))}</dd>
      <dt>条目</dt><dd>${escapeHtml(limitText(row.item_name, 200))}</dd>
      <dt>字段</dt><dd>${escapeHtml(row.field)}</dd>
      <dt>客户端范围</dt><dd>所有客户端</dd>
      <dt>有效期</dt><dd>${escapeHtml(validity)}</dd>
    </dl>
    <form method="post" action="${GRANT_PAGE_PATH}">
      <input type="hidden" name="action" value="commit_delete">
      <input type="hidden" name="grant_key" value="${escapeHtml(row.grant_key)}">
      <button class="danger" type="submit">确认删除</button>
    </form>
    <form method="post" action="${GRANT_PAGE_PATH}">
      <input type="hidden" name="action" value="cancel">
      <button class="secondary" type="submit">返回</button>
    </form>`);
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

export class GrantPageHandler {
  private readonly store: GrantStore;
  private readonly vault: Pick<Vault, "catalog" | "itemNames" | "resolveByName">;
  private readonly token: string;
  private readonly notify: (note: WriteNote) => Promise<void> | void;
  private readonly now: () => number;
  private readonly log: (message: string) => void;
  private readonly sessions = new Map<string, number>();
  /** Recent failed-authentication timestamps (unix ms), oldest first. */
  private authFailures: number[] = [];

  constructor(deps: GrantPageDeps) {
    this.store = deps.store;
    this.vault = deps.vault;
    this.token = deps.token;
    this.notify = deps.notify;
    this.now = deps.now ?? Date.now;
    this.log = deps.log ?? ((message) => console.log(message));
  }

  /** Whether the page is enabled at all (a missing token means 404). */
  get enabled(): boolean {
    return this.token.length > 0;
  }

  async handle(request: Request, url: URL): Promise<Response> {
    if (!this.enabled) return htmlResponse(404, renderGrantPageNotFound());
    if (request.method !== "GET" && request.method !== "POST") {
      return htmlResponse(405, renderGrantPageNotFound());
    }

    const now = this.now();
    const tokenParam = url.searchParams.get("token");
    const sessionId = this.sessionFromRequest(request, now);
    let setCookie: string | undefined;

    // An existing session is recognized BEFORE the limiter: the Owner's
    // browser must keep working while an attacker burns through attempts.
    if (sessionId) {
      // Still strip a token from the address bar on a top-level visit; the
      // token must exist in exactly one URL, never in history or a Referer.
      if (request.method === "GET" && tokenParam !== null) {
        const rest = new URLSearchParams(url.searchParams);
        rest.delete("token");
        const query = rest.toString();
        return this.redirect(`${GRANT_PAGE_PATH}${query ? `?${query}` : ""}`);
      }
      const response = request.method === "GET"
        ? await this.renderList(url)
        : await this.handlePost(request, url);
      return response;
    }

    // A new authentication attempt is refused outright once the window is
    // full, even if the token happens to be correct: that is what makes the
    // lockout meaningful. Existing sessions took the branch above.
    if (this.recentFailureCount(now) >= AUTH_FAILURE_LIMIT) return this.rateLimited();

    if (tokenParam !== null && tokenMatches(this.token, tokenParam)) {
      const newSession = this.newSession(now);
      setCookie = this.cookieHeader(newSession, isTlsRequest(request, url));
      // Drop the token from browser history/the address bar; keep any other
      // query parameters (e.g. a status notice).
      if (request.method === "GET") {
        const rest = new URLSearchParams(url.searchParams);
        rest.delete("token");
        const query = rest.toString();
        return this.redirect(`${GRANT_PAGE_PATH}${query ? `?${query}` : ""}`, setCookie);
      }
    } else {
      return this.recordFailureAndDeny(now);
    }

    // The GET-with-correct-token case returned above; a POST lands here so
    // the form action can use the freshly set cookie.
    const response = await this.handlePost(request, url);
    if (setCookie) response.headers.set("Set-Cookie", setCookie);
    return response;
  }

  /** Sliding one-minute failure count across the whole instance. */
  private recentFailureCount(now: number): number {
    const cutoff = now - AUTH_FAILURE_WINDOW_MS;
    this.authFailures = this.authFailures.filter((at) => at > cutoff);
    return this.authFailures.length;
  }

  private recordFailureAndDeny(now: number): Response {
    this.authFailures.push(now);
    // The attempt that reaches the limit is already refused with 429; later
    // attempts are blocked by the pre-check, so this array is bounded by the
    // limit and never grows with unique client addresses.
    if (this.recentFailureCount(now) >= AUTH_FAILURE_LIMIT) return this.rateLimited();
    return htmlResponse(401, renderGrantPageDenied());
  }

  private rateLimited(): Response {
    return htmlResponse(429, renderGrantPageRateLimited(), { "Retry-After": "60" });
  }

  private newSession(now: number): string {
    // Drop expired sessions lazily; there is at most one Owner.
    for (const [id, expiresAt] of this.sessions) {
      if (expiresAt <= now) this.sessions.delete(id);
    }
    const id = randomBytes(32).toString("base64url");
    this.sessions.set(id, now + SESSION_TTL_MS);
    return id;
  }

  private sessionFromRequest(request: Request, now: number): string | null {
    const header = request.headers.get("cookie") ?? "";
    for (const part of header.split(";")) {
      const trimmed = part.trim();
      if (!trimmed.startsWith(`${GRANT_PAGE_COOKIE}=`)) continue;
      const id = trimmed.slice(GRANT_PAGE_COOKIE.length + 1);
      const expiresAt = this.sessions.get(id);
      if (expiresAt === undefined) return null;
      if (expiresAt <= now) {
        this.sessions.delete(id);
        return null;
      }
      return id;
    }
    return null;
  }

  private cookieHeader(sessionId: string, secure: boolean): string {
    const maxAge = Math.floor(SESSION_TTL_MS / 1000);
    return `${GRANT_PAGE_COOKIE}=${sessionId}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure ? "; Secure" : ""}`;
  }

  private redirect(location: string, setCookie?: string): Response {
    const headers: Record<string, string> = {
      Location: location,
      "Cache-Control": "no-store",
      ...(setCookie ? { "Set-Cookie": setCookie } : {}),
    };
    return new Response(null, { status: 303, headers });
  }

  private async renderList(
    url: URL,
    extra: { error?: string; prefill?: Prefill; status?: number } = {},
  ): Promise<Response> {
    const rows = await this.rowViews();
    const repos = this.store.knownRepos();
    let items: SafeCatalogItem[] = [];
    try {
      items = (await this.vault.catalog()).filter((item) =>
        PAGE_FIELDS.some((field) => item.fields.includes(field)));
    } catch (error) {
      this.log(`grant page: catalog unavailable: ${error instanceof Error ? error.message : String(error)}`);
      return htmlResponse(503, renderGrantPageList({
        rows,
        repos,
        items,
        error: "读取 vault 目录失败，请稍后重试。",
        prefill: extra.prefill,
      }));
    }
    const notice = url.searchParams.get("added") === "1"
      ? "已添加长期授权，并已静默记录到 Telegram。"
      : url.searchParams.get("removed") === "1"
        ? "已删除长期授权，并已静默记录到 Telegram。"
        : undefined;
    return htmlResponse(extra.status ?? 200, renderGrantPageList({
      rows,
      repos,
      items,
      notice,
      error: extra.error,
      prefill: extra.prefill,
    }));
  }

  private async rowViews(): Promise<GrantRowView[]> {
    const grants = this.store.listLongTermGrants();
    let names = new Map<string, string>();
    if (this.vault.itemNames) {
      try {
        names = await this.vault.itemNames();
      } catch (error) {
        this.log(`grant page: item names unavailable: ${error instanceof Error ? error.message : String(error)}`);
      }
    }
    return grants.map((grant) => ({
      grant_key: grant.grant_key,
      repo: grant.repo,
      item_id: grant.item_id,
      item_name: names.get(grant.item_id) ?? grant.item_id,
      field: grant.field,
      ttl: grant.ttl,
      permanent: grant.permanent,
      ...(grant.permanent ? {} : { expires_at: grant.expires_at }),
      created_at: grant.created_at,
    }));
  }

  private async handlePost(request: Request, _url: URL): Promise<Response> {
    let form: FormData;
    try {
      form = await readFormBodyLimited(request);
    } catch {
      // The body was refused mid-upload, so the connection must not be reused:
      // unread bytes would be parsed as the start of the next request.
      return new Response(renderGrantPageDenied(), {
        status: 400,
        headers: { ...PAGE_HEADERS, Connection: "close" },
      });
    }
    const action = String(form.get("action") ?? "");
    switch (action) {
      case "confirm_add": {
        const validated = await this.validateAdd(form);
        if ("error" in validated) {
          return this.renderList(new URL(`http://local${GRANT_PAGE_PATH}`), {
            error: validated.error,
            prefill: validated.prefill,
            status: 400,
          });
        }
        return htmlResponse(200, renderGrantPageAddConfirm(validated.value));
      }
      case "commit_add": {
        const validated = await this.validateAdd(form);
        if ("error" in validated) {
          return this.renderList(new URL(`http://local${GRANT_PAGE_PATH}`), {
            error: validated.error,
            prefill: validated.prefill,
            status: 400,
          });
        }
        const value = validated.value;
        const approvalId = this.store.newLongTermApprovalId();
        let grant: SecretGrant;
        try {
          [grant] = this.store.saveLongTerm(
            value.repo,
            [{ item_id: value.item_id, field: value.field }],
            value.ttl,
            approvalId,
            "owner",
            new Date(this.now()).toISOString(),
          );
        } catch (error) {
          this.log(`grant page: save failed: ${error instanceof Error ? error.message : String(error)}`);
          return this.renderList(new URL(`http://local${GRANT_PAGE_PATH}`), {
            error: "保存失败，请稍后重试。",
            prefill: { ...value, item: value.item_name },
            status: 400,
          });
        }
        await this.notifyChange("add", grant, value.item_name);
        return this.redirect(`${GRANT_PAGE_PATH}?added=1`);
      }
      case "confirm_delete": {
        const row = await this.findRow(String(form.get("grant_key") ?? ""));
        if (!row) {
          return this.renderList(new URL(`http://local${GRANT_PAGE_PATH}`), {
            error: "这条授权已经不存在了。",
            status: 400,
          });
        }
        return htmlResponse(200, renderGrantPageDeleteConfirm(row));
      }
      case "commit_delete": {
        const row = await this.findRow(String(form.get("grant_key") ?? ""));
        if (!row) {
          return this.renderList(new URL(`http://local${GRANT_PAGE_PATH}`), {
            error: "这条授权已经不存在了。",
            status: 400,
          });
        }
        const removed = this.store.revokeLongTerm(row.grant_key);
        if (removed === 0) {
          return this.renderList(new URL(`http://local${GRANT_PAGE_PATH}`), {
            error: "这条授权已经不存在了。",
            status: 400,
          });
        }
        const grant: SecretGrant = {
          grant_key: row.grant_key,
          caller_id: ALL_CLIENTS,
          client_id: ALL_CLIENTS,
          repo: row.repo,
          item_id: row.item_id,
          field: row.field,
          ttl: row.ttl,
          approval_id: `${LONG_TERM_APPROVAL_PREFIX}deleted`,
          expires_at: row.expires_at ?? new Date(0).toISOString(),
          permanent: row.permanent,
          created_at: row.created_at,
        };
        await this.notifyChange("remove", grant, row.item_name);
        return this.redirect(`${GRANT_PAGE_PATH}?removed=1`);
      }
      case "cancel":
        return this.redirect(GRANT_PAGE_PATH);
      default:
        return htmlResponse(400, renderGrantPageNotFound());
    }
  }

  private async findRow(grantKey: string): Promise<GrantRowView | null> {
    if (!/^[a-f0-9]{64}$/.test(grantKey)) return null;
    const grant = this.store.listLongTermGrants().find((row) => row.grant_key === grantKey);
    if (!grant) return null;
    let names = new Map<string, string>();
    if (this.vault.itemNames) {
      try {
        names = await this.vault.itemNames();
      } catch {
        // Display-only: fall back to the item id.
      }
    }
    return {
      grant_key: grant.grant_key,
      repo: grant.repo,
      item_id: grant.item_id,
      item_name: names.get(grant.item_id) ?? grant.item_id,
      field: grant.field,
      ttl: grant.ttl,
      permanent: grant.permanent,
      ...(grant.permanent ? {} : { expires_at: grant.expires_at }),
      created_at: grant.created_at,
    };
  }

  private async validateAdd(
    form: FormData,
  ): Promise<{ value: ValidatedAdd } | { error: string; prefill: Prefill }> {
    const repoRaw = String(form.get("repo") ?? "").trim();
    const itemRaw = String(form.get("item") ?? "").trim();
    const fieldRaw = String(form.get("field") ?? "").trim();
    const ttlRaw = String(form.get("ttl") ?? "").trim() || "permanent";
    const prefill: Prefill = { repo: repoRaw, item: itemRaw, field: fieldRaw, ttl: ttlRaw };

    let repo: string;
    try {
      repo = assertSecretRepo(repoRaw);
    } catch {
      return { error: "仓库标识无效：不能为空、不能超过 200 字符，也不能含控制字符。", prefill };
    }
    if (!PAGE_FIELDS.includes(fieldRaw)) {
      return { error: "字段只能是 username 或 password。", prefill };
    }
    if (!isSecretGrantTtl(ttlRaw)) {
      return { error: "有效期选项无效。", prefill };
    }
    let catalog: SafeCatalogItem[];
    try {
      catalog = await this.vault.catalog();
    } catch (error) {
      this.log(`grant page: catalog unavailable: ${error instanceof Error ? error.message : String(error)}`);
      return { error: "读取 vault 目录失败，请稍后重试。", prefill };
    }
    const item = catalog.find((candidate) => candidate.name === itemRaw);
    if (!item) {
      return { error: "条目不存在（可能已被改名或删除），请刷新页面重新选择。", prefill };
    }
    if (!item.fields.includes(fieldRaw)) {
      return { error: `条目「${itemRaw}」没有 ${fieldRaw} 字段。`, prefill };
    }
    // The catalog deliberately carries no item ids (they are not safe metadata
    // for agents); resolve the exact name for the Grant key.
    let resolved: { item_id: string; fields: SecretField[] };
    try {
      [resolved] = await this.vault.resolveByName([item.name]);
    } catch (error) {
      this.log(`grant page: item resolution failed: ${error instanceof Error ? error.message : String(error)}`);
      return { error: "解析条目失败，请稍后重试。", prefill };
    }
    if (!resolved || !resolved.fields.includes(fieldRaw)) {
      return { error: `条目「${itemRaw}」没有 ${fieldRaw} 字段。`, prefill };
    }
    return {
      value: { repo, item_name: item.name, item_id: resolved.item_id, field: fieldRaw, ttl: ttlRaw },
    };
  }

  private async notifyChange(action: "add" | "remove", grant: SecretGrant, itemName: string): Promise<void> {
    const hours = secretGrantTtlHours(grant.ttl);
    const validity = grant.permanent || hours === null ? "永久" : ttlLabel(grant.ttl);
    const note: WriteNote = {
      id: grant.approval_id,
      headline: action === "add" ? "长期授权已新增" : "长期授权已删除",
      lines: [
        { label: "条目", value: itemName },
        { label: "字段", value: grant.field },
        { label: "客户端范围", value: clientScopeLabel(ALL_CLIENTS) },
        { label: "有效期", value: validity },
        { label: "操作", value: action === "add" ? "新增" : "删除" },
        { label: "操作者", value: "Owner（仓库授权页）" },
      ],
      repo: grant.repo,
      host: "仓库授权页",
      user: "Owner",
      client_name: "仓库授权页",
    };
    try {
      await this.notify(note);
    } catch (error) {
      // The grant already changed; a failed record must not undo it.
      this.log(`grant page: Telegram record failed: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
}

export function createGrantPage(deps: GrantPageDeps): GrantPageHandler {
  return new GrantPageHandler(deps);
}
