# Long-term grants are Grant rows the Owner configures, not a server allow-list

## Status

Accepted. Extends ADR-0009; leaves its inline rules in force.

## Context

Every Grant used to start life on an approval card: an agent asked, the Owner
tapped 1h / 8h / 7d / 30d, and the Grant lasted that long for that one Client.
Two consequences became the problem:

- **Unattended work stalls at first use.** The Owner can only approve after the
  agent asks, so a run at night still waits for a phone.
- **The model cannot say "everywhere".** A card can now say "always" (#22),
  but only to the Client that asked: the Grant key names one `client_id` (one
  CLI installation), so a decision made for the control plane does not cover
  the Mac or the box.

The Owner needs to grant *ahead of time*: "in this repo, this Item's password
may be used without asking me again, from any of my Clients." That is still
one authorization for one Item and one Field — the same shape as a Grant — so
it belongs in the Grant store, not in a second mechanism.

ADR-0009 rejected a **repository allow-list in Broker configuration**. This
decision must be read against that rejection, not as a reversal of it.

## Decision

**A long-term grant is a `secret_grants` row.** Two model extensions, nothing
parallel:

- **Permanent** is the `expires_at = 0` sentinel (the column stays `NOT NULL`).
  `grantCoverageExpiry` returns `Number.MAX_SAFE_INTEGER` for a permanent
  ordinary permission; the never-shorten rule becomes "0 wins": a later finite
  approval can never cut it. `sweep` and inline revocation never delete a 0
  row. A row created by an inline-only approval uses `expires_at = 1` (just
  past the epoch, still "no ordinary permission"), because reusing 0 for both
  meanings would silently widen every legacy inline Grant into a permanent
  ordinary one; the store migrates v3 rows at boot.
- **All clients** is `client_id = "*"`. There is no caller to name, so the
  wildcard row's v3 key also hashes `caller_id = "*"`; the format is unchanged,
  and no registered Client can collide (`*` is outside both id alphabets).
  Lookup checks the exact-client key and the all-clients key per unit and
  takes the one that covers the request longer; revocation and the Sighting
  revoke button act on the row that actually covered it. The exact and
  wildcard rows remain independent, so revoking one never touches the other.

**Only ordinary permission.** `save` refuses an inline approval with a
permanent TTL, and long-term rows have no inline expiry. An all-clients
permanent grant never covers `sh -c`; ADR-0009's separate, expiring,
card-issued inline permission is untouched.

**The ordinary approval card offers 永久 too (#22).** Beside 1h / 8h / 7d / 30d
it carries a 永久 button that calls the same `save` with `permanent`, so it
writes exactly the row described here: ordinary permission only, for the one
Client named on the card (never `*`). Inline cards do not show it, and an
`approve_permanent` callback forged against an inline card is refused as an
unknown action rather than reaching `save` — the inline permission keeps its
own, always-finite expiry.

**The Owner creates them on a page, not through an agent.** `/repo-grants` is a
phone-first page served by the Broker:

- Authentication is a fixed deployment token (`GRANT_PAGE_TOKEN`, `_FILE`
  variant supported). With no token configured the page is a 404 — off by
  default. The token is exchanged once for an HttpOnly, SameSite=Lax cookie so
  form posts do not carry it; `?token=` is stripped from the URL.
- It lists long-term rows by repo (repo, Item, Field, client scope, validity,
  creation time) and offers add/delete. Both are two-step: a confirmation page
  shows the details before anything is written, and an add carries the Q9
  warning: **「仓库」由客户端自报、可以伪造，只适合低风险的条目。**
- Add is the Owner acting directly, like an Entry Form submission (ADR-0004),
  so it creates no Approval. Both add and delete send one **silent** Telegram
  record through the existing write-note channel. Nothing changes grants
  silently (the `/grants` and Sighting rules in ADR-0009).
- Rows are written with an `admin-` approval-id prefix. `/grants` lists them
  (showing 永久 / 所有客户端) and the existing revoke path removes them; the
  prefix scopes page deletes so a tampered form cannot delete an Approval's
  row.

**`/grants` links the page without the token.** The link is
`PUBLIC_BASE_URL` + `/repo-grants`; with no base URL configured the link is
omitted rather than guessed. The token never goes through the Approver
channel.

## Relationship to ADR-0009

ADR-0009 rejected a **repository allow-list in Broker configuration**: a rule,
written in advance on the server, saying "this repo may use these secrets.
The Owner does not look there while approving, and it would be one more place
that must stay true. This decision does neither:

- The unit is exactly the Grant unit — one `(repo, item, field)` pair, never a
  repo-wide blanket. It is the same row a card could have minted, not a
  parallel authorization semantics.
- It is created, listed and revoked on an Owner-facing surface; `/grants`
  shows it with everything else. There is no static config file, no binding in
  the repository, and no Broker rule that grants anything on its own.
- Inline permission stays out. ADR-0009's core objection — a reusable
  authorization must not authorize code nobody read — is preserved in full,
  because the wide permission still requires its own card, always expires, and
  can still be withdrawn alone.

What ADR-0009 defends against is *configuration* replacing an *Owner decision*.
Here the Owner makes the decision, repeatedly visible and individually
revocable; the store is just where it is kept.

## Threat model: mistakes, not malice

`repo` is a string the Client reads from its local git remote and sends. A
Client can claim any repo, so a stolen Client token can use every all-clients
grant for whatever repo it names — the page says this on its confirmation
screen, and long-term grants are meant for low-risk Items, not for credentials
whose exposure is unacceptable.

That is the same threat model the rest of the Broker uses: **it prevents
mistakes, not a determined malicious Client.** The mitigations are:

- Client bearer auth is still required; "all clients" means every
  *authenticated* Client, not the unauthenticated internet.
- Ordinary permission only; inline code still needs a fresh card.
- The silent Sighting stream still records the first use of each command, so
  the Owner can see what a permanent grant was used for.
- The page token is a deployment secret; if it leaks, an attacker can add
  grants, but reading a secret still needs a Client token and a matching repo
  claim. Rotate by changing `GRANT_PAGE_TOKEN` and restarting the Broker.

## Consequences

- The CLI must accept `ttl: "permanent"` with `expires_at: 0`; older CLIs
  reject it as an invalid lease. Deploy the Broker and the CLI together.
- A permanent row has no expiry to end it; only the Owner (page or `/grants`)
  removes it. Backups of the SQLite file matter more.
- `PUBLIC_BASE_URL` is required for the `/grants` link, and only for that link;
  nothing else uses it.
- The 永久 button on ordinary approval cards is the third writer of permanent
  rows (with this page and the admin CLI); it is the only one scoped to a single
  Client. ADR-0009's objection to a standing inline permission is untouched.
- **Do not run old and new Broker instances against one database, including a
  blue/green cutover.** A pre-ADR-0011 Broker reads `expires_at = 0` as an
  expired timestamp; its sweep deletes those rows. That is fail-closed (the
  next use asks for approval) but the grants are lost. Before a rollback,
  delete the long-term grants on the page (or in `/grants`), as the release
  runbook already says; recreate them after upgrading again.
