# Domain glossary

The ubiquitous language of secretary. Terms are used with exactly these meanings in
code, docs, and approval UI.

## Broker

The resident server process that owns vault access and mediates every secret
request. The only component that ever holds plaintext secrets and the vault
session.

## Client

One installation of the CLI on one machine, identified by a `client_id` and
authenticated to the Broker with a bearer token. A Client can request, but a
request alone never yields a secret — it must be covered by a Grant or approved by
the Owner.

## Owner

The human who owns the vault and answers approval requests. There is exactly one
Owner per Broker deployment.

## Item / Field

An Item is one vault entry (matched by exact name); a Field is one credential
inside it (password, username, a custom field). Requests name Items and map Fields
to environment variable names (aliases).

An Item belongs either to an Organization (through one or more Collections) or
to the vault account's personal space. See Vault placement.

## Vault placement

Where a newly created Item lands: an Organization plus one Collection, from
`VAULT_ORG_ID` / `VAULT_COLLECTION_ID`. Placement is not cosmetic — a personal
Item is readable by its account alone, and not by an Organization that account
belongs to, so an agent's Item filed personally is invisible to the Owner's own
vault account. Unset placement means the personal space, which is correct only
when the Broker's account and the Owner's are the same. With a placement set, a
write that would touch a still-personal Item is refused rather than applied:
the vault is where the Owner looks, and half-placed Items make it lie.

## Request

One attempt by a Client to run a command with secrets: the tuple of caller
identity, Client, Repo, Items/Fields, the command argv, and a human-readable
reason. A Request either hits Grants (fast path) or becomes an Approval.

## Approval

An Owner decision on a Request, delivered through an Approver channel. Approving
carries a TTL choice (1h / 8h / 7d / 30d on any card, or 永久 on an ordinary
one) and creates Grants; rejecting fails the Request. No decision within the
window fails closed — but the window belongs to the Broker, not to whoever is
waiting: the Client stops waiting long before it closes (ADR-0006). On a Write
Request there is no TTL to choose — approving it changes the vault once and
grants nothing.

## Approval card

One rendering of a pending Approval in the Approver's channel. A Request has one
Approval but may have several cards over its life: the Broker replaces the
standing card on a timer until the window runs out, because editing a message in
place produces no notification and an edited card is one the Owner never learns
about. Any card's buttons resolve the Request it belongs to; the last one is left
in the chat marked abandoned rather than deleted, so a chat the Owner returns to
is never silent about what was missed (ADR-0006).

## Approver

The channel interface through which the Owner receives Approvals and revocations.
It also carries notifications the Owner cannot answer — Sightings, and the record
of a completed Write Request — so that nothing changes the vault silently. Only
messages that need a tap to proceed ring the phone; notifications arrive without
a sound, but they arrive.
Telegram is the first implementation. One Broker uses one Approver at a time.

## Grant

A stored authorization that lets matching Requests skip Approval until it expires.
Keyed by (caller, client_id, repo, item_id, field) — deliberately *not* by env
alias or item revision, so renaming an alias or rotating a password does not
re-trigger Approval, but adding an Item or Field does. A Request is covered only
if *every* requested (item, field) pair has an unexpired Grant (containment
match). Extending never shortens: a new short TTL cannot cut an existing longer
Grant.

A Grant carries two independent expiries. The **ordinary** one covers named
commands; the **inline** one covers Inline shell and is written only by an
inline card's TTL buttons. Inline permission contains ordinary permission, so
an ordinary command is covered by either; inline code only by the inline one.
Neither approval path moves the other's expiry, and the Owner can withdraw the
inline one alone. The Owner lists live Grants — one entry per Approval — with
`/grants` in the Approver's chat (ADR-0009).

A **long-term grant** is one the Owner creates ahead of time — on the Repo
Grants page or with the admin CLI — instead of waiting for an agent to ask. It
is written for **all clients** (`*`), and its ordinary expiry may be finite
(1h / 8h / 7d / 30d) or **permanent** (no expiry). The 永久 button on an
ordinary approval card also writes a permanent ordinary Grant, but for the one
Client on that card. Inline cards never offer it, so a long-term grant never
carries inline permission, and the never-shorten rule is unchanged (permanent
is the longest possible expiry). It is still one (repo, Item, Field) row, so
the ordinary Grant rules — containment matching, Sighting on first reuse,
revocation — apply exactly as they do to any other card-minted Grant
(ADR-0011).

## Spec grant（spec 授权）

A stored authorization created when the Owner approves **one spec reference**
(canonical lowercase `owner/repo#N`) for **7 days**. Its unit is
`(spec, item, field)`, deliberately without caller, client, or repo: any
authenticated Client, in any repository, that names the spec in its Request is
covered. It is the one form of Grant that also covers Inline shell — with the
warning on its card that it does.

The spec reference is client-reported and forgeable, exactly like Repo; it is a
statement of intent, not an identity. Only low-risk Items belong in one. A spec
grant expires naturally and has no revoke surface of its own; a unit with under
two days left is asked again (and re-extended to seven days), and deleting an
Item or Field through Remove also deletes the spec grants pointing at it. The
Approver never gets a revoke button for a spec-only Sighting. `spec status` lists
what it covers, while `spec approve` creates it through a two-button card
(ADR-0012).

## Repo

The identity of the codebase a Request originates from, derived from the git
remote of the caller's working directory. Part of the Grant key: the same secret
in a different repo needs its own Approval.

## Inline shell

A command whose argv embeds code to evaluate (`sh -c`, `python -c`, …). Detected
by the Broker and covered only by a Grant's inline permission. Its card offers
"this run only" first — approved, remembered nowhere — and TTL buttons whose
labels say they cover *any* inline code in that repo, not just the code on the
card. The Owner judges on the card; no Item is pre-marked and no repo is
allow-listed for it (ADR-0009).

## Sighting

The first time a given command argv fingerprint is seen under an existing Grant.
A Sighting does not block; it sends the Owner a *silent* notification — only
cards that need a tap to proceed may ring — carrying the full command (for
Inline shell, the full code) and a revoke button, plus "revoke only the inline
permission" when the Grant has one. The command is informational — it is not
part of what a Grant authorizes.

## Envelope

The end-to-end encryption wrapper for secret delivery: the Client generates an
ephemeral P-256 keypair per Request; the Broker encrypts credentials to it
(ECDH + HKDF-SHA256 + AES-256-GCM). Nothing between Broker memory and the Client
process — TLS terminators, tunnels, proxies — can read the secrets.

## Fast path

The Request flow when Grants fully cover it: no Approval, secrets delivered
immediately. The latency budget (p50 < 1 s) is defined against this path.

## Write Request

One attempt by a Client to change the vault: a Write Operation, one Item, a
reason, and the caller/Client/Repo identity. Every Write Request needs an
Approval and never creates a Grant — storing a credential and being allowed to
use it are separate decisions, judged on different evidence.

## Write Operation

What a Write Request does. Exactly one per Request, on exactly one Item:
**Create** (a new Item, or a new Field on an existing one), **Update** (an
Item's name, its Description, or a Field's value), **Remove** (an Item to the
vault's trash, or a Field — irreversibly, since the vault keeps no history for
Fields).

Write Operations are *declarative*: a Request that asks for a state the vault is
already in succeeds without disturbing the Owner. Create is the exception — a
name already taken is an error, because the Item behind that name may be
somebody else's and silently adopting it would hand the Client the wrong
credential.

## Field Source

Where a Field's value comes from, chosen per Field. **Agent-supplied** means the
plaintext is already in the agent's context; the vault is its archive, not its
first hiding place. **Owner-supplied** means it must never enter that context —
the Owner types it into an Entry Form instead. Owner-supplied values are
confined to Create: the one path that skips an Approval may only add, never
overwrite or destroy.

## Entry Form

The one-time page where the Owner enters Owner-supplied values. Its link *is*
the capability — whoever holds it can complete that one Create, and nothing
else. Deliberately bound to no Approver channel, so a second channel needs no
second design. Write-only, single-use, short-lived, and it never displays a
value already in the vault.

## Repo Grants page

The Owner's phone-first settings page at `/repo-grants`, where long-term Grants
are listed by repo and added or removed. It is *not* the Entry Form: its link
is a long-lived settings surface, so it is unlocked by a fixed
deployment-configured token (`GRANT_PAGE_TOKEN`) rather than a one-time nonce;
the token is exchanged for an HttpOnly cookie and never appears in the
`/grants` link. Adding is two-step and carries the warning that a Repo is
client-reported and forgeable; every add and remove sends a silent Approver
record (ADR-0011).

## Description

An Item's stated purpose, carried in the vault's own notes field. It is the only
thing about an Item a Client may read without an Approval, so it is what an
agent uses to tell one Item from another — and therefore required when creating
one.

## How-to-get

Where a credential comes from and what steps produce a fresh one: an Item-level
plain-text note, stored as a reserved custom field. Best effort and never
required — filled in when the writer knows, left out when they do not, and never
invented, because a plausible-sounding invention reads as knowledge and nobody
will think to replace it. Enforcement is the Owner's eye on the Approval card,
not a validator (ADR-0007). It is documentation, not a credential: excluded from
the Item's Fields and refused as a binding.

## Fingerprint

A short per-card keyed digest of a secret value, shown on Approval cards so the
Owner can confirm *which* value is being written without the card ever carrying
the value itself. Every card uses a fresh key: low-entropy values cannot be
guessed offline, and equal values cannot be correlated across cards. Within one
card, equal values keep the same Fingerprint and different values get visibly
different Fingerprints.
