# External Webhook Approver channel (`APPROVER_MODE=webhook`)

## Status

Proposed. Keeps `TelegramApprover` intact as the default `Approver` implementation (`APPROVER_MODE=telegram`).

## Context

`Approver` (`server/src/approver.ts`) was designed as a small channel interface
so the Broker does not assume Telegram is the only approval surface. Today a
single deployment may want deterministic policy rules (e.g. a local decision
tree) or a personal assistant agent to pre-screen routine requests and only
escalate high-risk or ambiguous requests to the Owner — while reusing the
Owner's existing Telegram bot for interactive conversation.

Telegram Bot API allows only one `getUpdates` consumer per bot token (a second
consumer triggers `409 Conflict`). When an external agent owns that Telegram
bot, the Broker must be able to run without Telegram credentials and delegate
approval delivery and decision collection over HTTP.

## Decision

Add a second production `Approver` implementation, `WebhookApprover`, selected
via `APPROVER_MODE=webhook` (default remains `telegram`):

1. **No Telegram required in webhook mode.** `TELEGRAM_BOT_TOKEN`,
   `TELEGRAM_CHAT_ID`, and `TELEGRAM_ALLOWED_USER_IDS` are only required when
   `APPROVER_MODE=telegram`. Webhook mode requires `APPROVER_WEBHOOK_URL` and
   `APPROVER_WEBHOOK_SECRET` (or `APPROVER_WEBHOOK_SECRET_FILE`, minimum 32
   characters).
2. **Signed outbound events.** Every blocking approval (`approval.requested`,
   `write.requested`) and best-effort notification (`sighting.notified`,
   `write.notified`) is sent as JSON with `X-Secretary-Event`,
   `X-Secretary-Timestamp`, and `X-Secretary-Signature: sha256=<hex>`
   (`HMAC-SHA256(secret, timestamp + "\n" + rawBody)`). Payloads contain only
   the display-safe `ApprovalCard` / `WriteCard` / `SightingCard` / `WriteNote`
   structures — never plaintext secrets.
3. **Fail-closed parking and delivery.** Blocking requests park in memory
   until decided or `APPROVAL_TIMEOUT_S` expires. If webhook delivery fails
   after bounded retries, the parked request immediately fails closed rather
   than hanging silently.
4. **Dedicated callback & grant-management API.** When `APPROVER_MODE=webhook`
   is active, the Broker mounts `/v1/approver/*`, authenticated exclusively
   with `Bearer <APPROVER_WEBHOOK_SECRET>` (never ordinary client tokens):
   - `GET /v1/approver/pending`
   - `POST /v1/approver/requests/:id/decide`
   - `POST /v1/approver/writes/:id/decide`
   - `GET /v1/approver/grants`
   - `POST /v1/approver/grants/revoke`
   When `APPROVER_MODE=telegram` (or dev auto-approve), `/v1/approver/*`
   returns `404`.
5. **Same Grant and inline invariants.** `WebhookApprover.decideApproval`
   enforces the same rules as `TelegramApprover`: first-decision-wins,
   ordinary requests reject `ttl="once"`, and inline shell requests reject
   `ttl="permanent"` (ADR-0009, ADR-0011).

## Consequences

- Existing Telegram deployments require zero config changes and can switch
  between `telegram` and `webhook` cleanly.
- The Broker remains the single source of truth for vault sessions, envelope
  encryption, Grants, Sightings, and fail-closed timeouts; the external
  approver never touches plaintext credentials.
- `APPROVER_WEBHOOK_SECRET` has approval authority, so it must be treated as
  an operator secret (Docker secret file or `0600` env file) and reachable
  only over trusted loopback/tailnet paths.
