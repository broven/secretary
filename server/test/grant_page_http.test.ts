// The Repo Grants page over the real HTTP server: fixed-token auth, the
// cookie exchange, and the two-step add/delete flow. The bearer API must not
// be involved at all — this page has its own auth (ADR-0011).

import { afterEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { randomBytes } from "node:crypto";
import type {
  ApprovalCard,
  ApprovalDecision,
  Approver,
  SightingCard,
  SpecApprovalCard,
  SpecApprovalDecision,
  WriteCard,
  WriteDecision,
  WriteNote,
} from "../src/approver.ts";
import { ClientRegistry } from "../src/clients.ts";
import { createGrantPage, GRANT_PAGE_PATH, REPO_GRANTS_RISK_WARNING } from "../src/grant_page.ts";
import { GrantStore } from "../src/grants.ts";
import { startHttpServer } from "../src/http.ts";
import { RequestBroker } from "../src/requests.ts";
import type { BwItem, ResolvedItem, Vault, VaultItemSnapshot } from "../src/vault.ts";
import { resolveNamesAgainstCatalog, snapshotItemsNamed } from "../src/vault.ts";
import { WriteBroker } from "../src/writes.ts";

class FakeVault implements Vault {
  readonly items: ResolvedItem[] = [{
    item_id: "11111111-aaaa-bbbb-cccc-000000000001",
    revision: "2030-01-01T00:00:00.000Z",
    name: "Example API",
    description: "test item",
    fields: ["username", "password"],
    how_to_get: "",
    created_at: "2029-01-01T00:00:00.000Z",
  }];

  async catalog(query = "") {
    return this.items
      .filter((item) => !query || item.name.toLowerCase().includes(query.toLowerCase()))
      .map(({ item_id: _id, revision: _revision, ...safe }) => safe);
  }
  async resolveByName(names: string[]) {
    return resolveNamesAgainstCatalog(names, this.items);
  }
  async itemNames() {
    return new Map(this.items.map((item) => [item.item_id, item.name]));
  }
  async readValues(): Promise<never> {
    throw new Error("not used");
  }
  async findItemsByName(name: string): Promise<VaultItemSnapshot[]> {
    return snapshotItemsNamed([] as BwItem[], name);
  }
  async createItem(): Promise<never> { throw new Error("not used"); }
  async replaceItem(): Promise<never> { throw new Error("not used"); }
  async trashItem(): Promise<never> { throw new Error("not used"); }
}

class FakeApprover implements Approver {
  notes: WriteNote[] = [];
  async requestApproval(_card: ApprovalCard): Promise<ApprovalDecision> {
    throw new Error("the page must not ask for an approval");
  }
  async requestSpecApproval(_card: SpecApprovalCard): Promise<SpecApprovalDecision> {
    throw new Error("not used");
  }
  async notifySighting(_card: SightingCard): Promise<void> {}
  async requestWriteApproval(_card: WriteCard): Promise<WriteDecision> {
    throw new Error("the page must not ask for an approval");
  }
  async notifyWrite(note: WriteNote): Promise<void> {
    this.notes.push(note);
  }
  start(): void {}
  stop(): void {}
}

const cleanups: Array<() => void> = [];
afterEach(() => {
  while (cleanups.length) cleanups.pop()!();
});

const PAGE_TOKEN = randomBytes(32).toString("base64url");

function makeStack(token: string, now?: () => number) {
  const db = new Database(":memory:");
  const store = new GrantStore(db);
  const clients = new ClientRegistry(db);
  const vault = new FakeVault();
  const approver = new FakeApprover();
  const broker = new RequestBroker({ vault, grants: store, approver, approvalTimeoutMs: 1_000, log: () => {} });
  const writes = new WriteBroker({ vault, grants: store, approver, approvalTimeoutMs: 1_000, entryTtlMs: 10_000, log: () => {} });
  const grantPage = createGrantPage({ store, vault, token, notify: (note) => approver.notifyWrite(note), log: () => {}, now });
  const server = startHttpServer({
    clients,
    broker,
    writes,
    vault,
    hostname: "127.0.0.1",
    port: 0,
    grantPage,
    log: () => {},
  });
  cleanups.push(() => {
    server.stop(true);
    db.close();
  });
  return { url: `http://127.0.0.1:${server.port}`, store, approver, grantPage };
}

function postForm(
  url: string,
  fields: Record<string, string>,
  cookie?: string,
): Promise<Response> {
  return fetch(`${url}${GRANT_PAGE_PATH}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      ...(cookie ? { Cookie: cookie } : {}),
    },
    body: new URLSearchParams(fields),
    redirect: "manual",
  });
}

test("the page is a 404 unless GRANT_PAGE_TOKEN is configured", async () => {
  const { url } = makeStack("");
  expect((await fetch(`${url}${GRANT_PAGE_PATH}`)).status).toBe(404);
  expect((await fetch(`${url}${GRANT_PAGE_PATH}?token=anything`)).status).toBe(404);
  expect((await postForm(url, { action: "cancel" })).status).toBe(404);
});

test("a wrong or missing token is refused; a good one becomes an HttpOnly cookie", async () => {
  const { url, grantPage } = makeStack(PAGE_TOKEN);
  expect((await fetch(`${url}${GRANT_PAGE_PATH}`)).status).toBe(401);
  expect((await fetch(`${url}${GRANT_PAGE_PATH}?token=wrong`)).status).toBe(401);

  const login = await fetch(`${url}${GRANT_PAGE_PATH}?token=${PAGE_TOKEN}`, {
    redirect: "manual",
  });
  expect(login.status).toBe(303);
  expect(login.headers.get("location")).toBe(GRANT_PAGE_PATH);
  const setCookie = login.headers.get("set-cookie") ?? "";
  expect(setCookie).toContain("secretary_grant_page=");
  expect(setCookie).toContain("HttpOnly");
  expect(setCookie).toContain("SameSite=Lax");
  expect(setCookie).not.toContain(PAGE_TOKEN);

  const cookie = setCookie.split(";")[0]!;
  const list = await fetch(`${url}${GRANT_PAGE_PATH}`, { headers: { Cookie: cookie } });
  expect(list.status).toBe(200);
  const html = await list.text();
  expect(html).toContain("仓库授权");
  expect(html).toContain("还没有长期授权");
  expect(html).toContain('name="repo"');
  // The token lives only in the first URL; the redirect strips it and the
  // rendered page (or its forms) never carries it.
  expect(html).not.toContain(PAGE_TOKEN);

  // A TLS request marks the cookie Secure. The handler is called directly so
  // the test does not need a real TLS listener.
  const secureRequest = new Request(`https://broker.example.test/repo-grants?token=${PAGE_TOKEN}`);
  const secure = await grantPage.handle(secureRequest, new URL(secureRequest.url));
  expect(secure.status).toBe(303);
  expect(secure.headers.get("set-cookie")).toContain("Secure");
});

test("a finite long-term row's badge says 到期, while a permanent row says 永久", async () => {
  const { url, store } = makeStack(PAGE_TOKEN);
  const login = await fetch(`${url}${GRANT_PAGE_PATH}?token=${PAGE_TOKEN}`, { redirect: "manual" });
  const cookie = (login.headers.get("set-cookie") ?? "").split(";")[0]!;
  const [finite] = store.saveLongTerm(
    "github.com/acme/repo",
    [{ item_id: "11111111-aaaa-bbbb-cccc-000000000001", field: "password" }],
    "7d",
    store.newLongTermApprovalId(),
    "owner",
  );
  store.saveLongTerm(
    "github.com/acme/repo",
    [{ item_id: "11111111-aaaa-bbbb-cccc-000000000001", field: "username" }],
    "permanent",
    store.newLongTermApprovalId(),
    "owner",
  );
  const html = await (await fetch(`${url}${GRANT_PAGE_PATH}`, { headers: { Cookie: cookie } })).text();
  const expectedExpiry = `${finite!.expires_at.slice(0, 16).replace("T", " ")} UTC`;
  expect(html).toContain(`<span class="badge">到期 ${expectedExpiry}</span>`);
  expect(html).toContain('<span class="badge">永久</span>');
  // The bare timestamp must not be the whole badge any more.
  expect(html).not.toContain(`<span class="badge">${expectedExpiry}</span>`);
  // On a 390px phone the creation line must wrap as a whole, not inside the
  // date: the phrase is one nowrap span, and the stylesheet backs it up.
  const expectedCreated = `${finite!.created_at.slice(0, 16).replace("T", " ")} UTC`;
  expect(html).toContain(`<span class="nowrap">创建于 ${expectedCreated}</span>`);
  expect(html).toContain(".nowrap { white-space:nowrap; }");
});

test("add is two-step: the confirmation carries the risk warning and writes nothing", async () => {
  const { url, store, approver } = makeStack(PAGE_TOKEN);
  const login = await fetch(`${url}${GRANT_PAGE_PATH}?token=${PAGE_TOKEN}`, { redirect: "manual" });
  const cookie = (login.headers.get("set-cookie") ?? "").split(";")[0]!;

  const add = {
    action: "confirm_add",
    repo: "github.com/acme/repo",
    item: "Example API",
    field: "password",
    ttl: "permanent",
  };
  const confirm = await postForm(url, add, cookie);
  expect(confirm.status).toBe(200);
  const html = await confirm.text();
  expect(html).toContain(REPO_GRANTS_RISK_WARNING);
  expect(html).toContain("确认添加");
  expect(store.listLongTermGrants()).toHaveLength(0);

  const commit = await postForm(url, { ...add, action: "commit_add" }, cookie);
  expect(commit.status).toBe(303);
  expect(commit.headers.get("location")).toBe(`${GRANT_PAGE_PATH}?added=1`);
  const rows = store.listLongTermGrants();
  expect(rows).toHaveLength(1);
  expect(rows[0]).toMatchObject({
    repo: "github.com/acme/repo",
    item_id: "11111111-aaaa-bbbb-cccc-000000000001",
    field: "password",
    client_id: "*",
    permanent: true,
  });
  expect(approver.notes).toHaveLength(1);
  expect(approver.notes[0]!.headline).toBe("长期授权已新增");
  expect(JSON.stringify(approver.notes[0])).toContain("所有客户端");
  expect(JSON.stringify(approver.notes[0])).toContain("永久");

  // The delete flow asks first too.
  const del = { action: "confirm_delete", grant_key: rows[0]!.grant_key };
  const delConfirm = await postForm(url, del, cookie);
  expect(delConfirm.status).toBe(200);
  expect(await delConfirm.text()).toContain("确认删除");
  expect(store.listLongTermGrants()).toHaveLength(1);
  const delCommit = await postForm(url, { ...del, action: "commit_delete" }, cookie);
  expect(delCommit.status).toBe(303);
  expect(delCommit.headers.get("location")).toBe(`${GRANT_PAGE_PATH}?removed=1`);
  expect(store.listLongTermGrants()).toHaveLength(0);
  expect(approver.notes).toHaveLength(2);
  expect(approver.notes[1]!.headline).toBe("长期授权已删除");
});

test("invalid add input re-renders the page with an error and writes nothing", async () => {
  const { url, store } = makeStack(PAGE_TOKEN);
  const login = await fetch(`${url}${GRANT_PAGE_PATH}?token=${PAGE_TOKEN}`, { redirect: "manual" });
  const cookie = (login.headers.get("set-cookie") ?? "").split(";")[0]!;

  const badRepo = await postForm(url, {
    action: "confirm_add", repo: "", item: "Example API", field: "password", ttl: "permanent",
  }, cookie);
  expect(badRepo.status).toBe(400);
  expect(await badRepo.text()).toContain("仓库标识无效");

  const badField = await postForm(url, {
    action: "confirm_add", repo: "github.com/acme/repo", item: "Example API", field: "api_key", ttl: "permanent",
  }, cookie);
  expect(badField.status).toBe(400);
  expect(await badField.text()).toContain("username 或 password");

  const unknownItem = await postForm(url, {
    action: "confirm_add", repo: "github.com/acme/repo", item: "Missing", field: "password", ttl: "permanent",
  }, cookie);
  expect(unknownItem.status).toBe(400);
  expect(await unknownItem.text()).toContain("条目不存在");
  expect(store.listLongTermGrants()).toHaveLength(0);
});

test("a forged grant key cannot delete an ordinary Approval's row", async () => {
  const { url, store } = makeStack(PAGE_TOKEN);
  const login = await fetch(`${url}${GRANT_PAGE_PATH}?token=${PAGE_TOKEN}`, { redirect: "manual" });
  const cookie = (login.headers.get("set-cookie") ?? "").split(";")[0]!;

  store.save(
    { caller_id: "laptop", client_id: "11111111-2222-4333-8444-555555555555", repo: "github.com/acme/repo" },
    [{ item_id: "11111111-aaaa-bbbb-cccc-000000000001", field: "password" }],
    "8h",
    "approval_abcdef12",
  );
  const ordinary = store.listAliveGrants()[0]!;
  expect(ordinary.approval_id).toBe("approval_abcdef12");
  const response = await postForm(url, { action: "commit_delete", grant_key: ordinary.grant_key }, cookie);
  expect(response.status).toBe(400);
  expect(store.listAliveGrants()).toHaveLength(1);
});

test("instance-wide failures lock out new logins, but an existing session still works and the window expires", async () => {
  const clock = { now: Date.UTC(2030, 0, 1) };
  const { grantPage } = makeStack(PAGE_TOKEN, () => clock.now);
  const base = "https://broker.example.test";
  const loginUrl = new URL(`${base}${GRANT_PAGE_PATH}?token=${PAGE_TOKEN}`);
  const login = await grantPage.handle(new Request(loginUrl), loginUrl);
  expect(login.status).toBe(303);
  const cookie = (login.headers.get("set-cookie") ?? "").split(";")[0]!;

  // Ten failures fill the window; the attempt that reaches the limit is 429.
  for (let attempt = 1; attempt <= 9; attempt++) {
    const url = new URL(`${base}${GRANT_PAGE_PATH}?token=wrong-${attempt}`);
    expect((await grantPage.handle(new Request(url), url)).status).toBe(401);
  }
  const tenthUrl = new URL(`${base}${GRANT_PAGE_PATH}?token=wrong-10`);
  expect((await grantPage.handle(new Request(tenthUrl), tenthUrl)).status).toBe(429);

  // The next authentication attempt is refused even with the right token...
  const correctUrl = new URL(`${base}${GRANT_PAGE_PATH}?token=${PAGE_TOKEN}`);
  expect((await grantPage.handle(new Request(correctUrl), correctUrl)).status).toBe(429);

  // ...while the Owner's existing session keeps working, even with a stale
  // wrong token in the address bar.
  const listUrl = new URL(`${base}${GRANT_PAGE_PATH}`);
  const list = await grantPage.handle(new Request(listUrl, { headers: { Cookie: cookie } }), listUrl);
  expect(list.status).toBe(200);
  const staleUrl = new URL(`${base}${GRANT_PAGE_PATH}?token=wrong`);
  const stale = await grantPage.handle(
    new Request(staleUrl, { headers: { Cookie: cookie } }),
    staleUrl,
  );
  expect(stale.status).toBe(303);
  expect(stale.headers.get("location")).toBe(GRANT_PAGE_PATH);

  // The window slides; after it, a correct token logs in again.
  clock.now += 61_000;
  const recoveredUrl = new URL(`${base}${GRANT_PAGE_PATH}?token=${PAGE_TOKEN}`);
  expect((await grantPage.handle(new Request(recoveredUrl), recoveredUrl)).status).toBe(303);
});
