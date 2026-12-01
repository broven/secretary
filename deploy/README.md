# Deploying the secretary broker

Operator guide for running the broker with docker compose. Architecture and
security model: see [../ARCHITECTURE.md](../ARCHITECTURE.md).

## Prerequisites

- Docker with the compose plugin, on an amd64 host or one that can emulate
  linux/amd64 (the Bitwarden CLI ships x64-only; the compose file pins the
  platform).
- A Telegram account (the Owner's).
- A Bitwarden-compatible vault: Bitwarden cloud, an existing Vaultwarden, or
  the bundled `vaultwarden` compose profile.
- For approvals, the broker needs only outbound HTTPS (Telegram long-polling).
  Inbound, only the CLI API port (8787) must be reachable from agent machines,
  however you choose to expose it (reverse proxy, tunnel, VPN, ...).

## 1. Create the Telegram bot

1. Talk to [@BotFather](https://t.me/BotFather), `/newbot`, and save the bot
   token — it becomes the `telegram_bot_token` secret.
2. Get your numeric chat id and user id, e.g. by messaging
   [@userinfobot](https://t.me/userinfobot). Put the chat id in
   `TELEGRAM_CHAT_ID` and your user id in `TELEGRAM_ALLOWED_USER_IDS`
   (comma-separated if several).
3. The token must NOT have an active webhook — the broker uses long polling,
   and Telegram serves only one mode per token. If the token was ever used
   with a webhook, delete it first:
   `curl "https://api.telegram.org/bot<TOKEN>/deleteWebhook"`.
4. Send your bot one message (`/start`) so it can message you back.

## 2. Prepare the vault

Either:

- **Bitwarden cloud**: set `VAULT_URL=https://vault.bitwarden.com` in `.env`.
- **Bundled Vaultwarden**: start it first so you can create the account:

  ```sh
  docker compose --profile vaultwarden up -d vaultwarden
  ```

  Temporarily uncomment the `ports: "8222:80"` mapping in
  `docker-compose.yml` to reach the web UI in a browser, and keep
  `SIGNUPS_ALLOWED=true` for now. After setup, set `SIGNUPS_ALLOWED=false`
  and remove the port mapping again — the broker reaches vaultwarden over
  the compose network. When using this profile, always pass
  `--profile vaultwarden` to compose commands.

### TLS for the bundled vaultwarden

The bw CLI baked into the broker image refuses plain-http vault servers, so
the compose-internal `http://vaultwarden` does NOT work. Terminate TLS inside
the vaultwarden container:

```sh
mkdir -p deploy/vw-tls
openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
  -keyout deploy/vw-tls/key.pem -out deploy/vw-tls/cert.pem \
  -subj "/CN=vaultwarden" \
  -addext "subjectAltName=DNS:vaultwarden,DNS:localhost,IP:127.0.0.1"
# The private key must not be world-readable. The vaultwarden container runs
# as root by default, so root-owned 0600 works through the read-only bind
# mount; the cert stays world-readable for the broker and your tooling.
chmod 600 deploy/vw-tls/key.pem
chmod 644 deploy/vw-tls/cert.pem
```

Then in `docker-compose.yml` uncomment `ROCKET_TLS` and `ROCKET_PORT: "443"`
and the `./vw-tls:/ssl:ro` mount on the vaultwarden service, and
`NODE_EXTRA_CA_CERTS: /vw-tls/cert.pem` plus a `./vw-tls:/vw-tls:ro` mount on
the broker service. The default `VAULT_URL=https://vaultwarden` then resolves
to port 443 and validates against that cert.
(Alternatively front vaultwarden with your own TLS proxy and point
`VAULT_URL` at it.)

Then, in the vault's web UI, with the dedicated automation account:

1. Create the account and store the secrets your agents will need as vault
   items.
2. Create the personal API key: **Settings → Security → Keys → View API key**.
   `client_id` is `BW_CLIENTID`, `client_secret` is `BW_CLIENTSECRET`.
3. `BW_PASSWORD` is the account's master password; `BW_EMAIL` its email.

## 3. Write the secret files

The compose file wires four docker secrets from `deploy/secrets/` (the
directory is gitignored). One value per file, no quotes; trailing newlines are
fine.

```sh
cd deploy
printf '%s' 'user.xxxxxxxx-....' > secrets/bw_clientid
printf '%s' '...client secret...' > secrets/bw_clientsecret
printf '%s' '...master password...' > secrets/bw_password
printf '%s' '123456:ABC-...' > secrets/telegram_bot_token
chmod 600 secrets/bw_clientid secrets/bw_clientsecret secrets/bw_password secrets/telegram_bot_token
```

## 4. Fill .env and start

```sh
cp .env.example .env   # then edit: VAULT_URL, BW_EMAIL, TELEGRAM_CHAT_ID, TELEGRAM_ALLOWED_USER_IDS
docker compose up -d --build
# or, with the bundled vault:
docker compose --profile vaultwarden up -d --build
docker compose logs -f broker
```

The broker binds `127.0.0.1:8787` by default: it speaks plain HTTP, and the
bearer tokens must never cross an untrusted network in the clear. To let agent
machines reach it, put your TLS ingress or tunnel (Caddy, Traefik,
cloudflared, Tailscale, …) in front of the loopback port; only switch the
compose mapping to `0.0.0.0:8787:8787` if you consciously terminate TLS
elsewhere on the same host boundary.

### Upgrading the bundled vaultwarden

The image tag is pinned in `docker-compose.yml` on purpose — see the comment
there. To move to a newer release, back the volume up first and verify after:

```sh
docker run --rm -v <project>_vw-data:/data -v "$PWD":/backup alpine \
  tar czf /backup/vw-data-$(date +%Y%m%d-%H%M%S).tar.gz -C /data .
# then bump the image tag, and:
docker compose --profile vaultwarden up -d
curl -fsS https://<vault-url>/api/config >/dev/null && echo alive
```

Check the release notes for endpoint removals before bumping: 1.37.4 dropped
two legacy routes that older `bw` builds still call, so a broker whose baked-in
CLI is older than the vault it talks to starts failing at login, not at the
call site.

## 5. Issue a client token

Each agent machine gets its own client identity:

```sh
docker compose exec broker bun run server/src/cli_admin.ts client add <name>
```

The token is printed once — copy it now; it is not stored in recoverable form.

## 6. Install the CLI on the agent machine

The quickest path is `skills/use-approved-secrets/install.sh`, which builds the CLI and installs the
binary, the entrypoint wrapper and the agent-facing `SKILL.md` together (pass a
destination to override the default `~/.agents/skills/use-approved-secrets`).

By hand:

1. Build it: run `cli/build.sh` (produces a compiled Bun binary).
2. Put `cli/scripts/secretary` on your `PATH`.
3. Store the config:
   - macOS: `secretary auth set-url https://your-broker.example.com` then
     `secretary auth import` (the token is read twice without echo and goes into Keychain).
   - Linux: use the same `auth set-url`, `auth import` and optional
     `auth set-client-id` commands. They store
     `${XDG_CONFIG_HOME:-$HOME/.config}/secretary/config.json` with directory
     mode `0700` and file mode `0600`.
   - CI or other automated runs: export `SECRETARY_URL`, `SECRETARY_TOKEN` and
     optional `SECRETARY_CLIENT_ID`; environment variables override platform storage.

### Item ownership (who can see what the broker writes)

Every Item the broker creates is filed by `bw` in the **vault account's personal
space** unless the deployment says otherwise, and a personal Item is visible to
that account only — not to an organization the account belongs to, however
privileged. If the Owner logs into the vault with their own account while the
broker runs as a dedicated automation account, everything the agents stored is
invisible to them.

Set both ids to file new Items into an organization collection instead:

```sh
# vault web UI → that collection → the URL contains both ids
VAULT_ORG_ID=<organization uuid>
VAULT_COLLECTION_ID=<collection uuid>
```

The automation account needs **write** access to that collection (Vaultwarden
collection permissions: not read-only); collection management is not required.
With the pair set, the broker also refuses to add Fields to Items that are
still personal rather than quietly extending the problem — move those first
(`bw move <item-id> <org-id> <encoded collection ids>` from the automation
account, or drag them in the web UI).

## 7. Smoke test

```sh
secretary list
secretary exec --reason "smoke test" --item NAME password=MY_TOKEN -- some-command
```

The first `exec` sends an approval card to your Telegram; approve it and the
command runs with `MY_TOKEN` set in its environment only.

## 8. Repo Grants page (optional)

The Repo Grants page is where the Owner creates **long-term** grants ahead of
an agent's first request: repo + Item + Field, valid for 1h/8h/7d/30d or
permanently, and applying to **all clients** at once. (An ordinary approval card
also offers 永久, which grants ordinary permission permanently to the one Client
on that card.) Long-term grants carry ordinary permission only — inline code
still needs its own card (ADR-0009, ADR-0011).

1. Generate a fixed token with `openssl rand -hex 32` and configure it as
   `GRANT_PAGE_TOKEN` (plain env) or mount it as a docker secret and set
   `GRANT_PAGE_TOKEN_FILE`. Hex keeps the value URL-safe (base64's `+` would
   decode to a space in a query string). The Broker refuses to start with a
   token shorter than 32 characters. With neither set, the page answers 404 —
   that is the safe default. Failed token attempts are soft-limited
   instance-wide (10 in a minute → 429); an existing session cookie bypasses
   the limiter, so an attacker can at most briefly block a new login, never
   the Owner's open page. A success does not reset the window.
2. Set `PUBLIC_BASE_URL` to the **origin** agents and the Owner actually use
   (e.g. `https://infra.tailaa7c2.ts.net:8787`). It is used **only** to link
   `/repo-grants` from the Telegram `/grants` listing; no token is appended,
   and a path prefix is rejected (the page is mounted at the root).
3. Restart the broker, then open
   `https://<broker>/repo-grants?token=<token>` once. The page exchanges the
   token for an HttpOnly cookie and strips it from the URL.
4. Add a grant: choose a repo (the picker offers repos the broker has seen,
   and accepts a hand-typed normalized identity such as
   `github.com/owner/repo`), an Item from the vault catalog, the `password` or
   `username` Field, and a validity. The confirmation screen repeats the risk:
   **a Repo is client-reported and can be forged**, so long-term grants are
   appropriate only for low-risk Items. Add and remove each send a silent
   Telegram record.
5. Agents use it with a *non-inline* command from that repo:
   `secretary exec --reason "..." --item NAME password=TOKEN -- some-command`.
   Inline code (`sh -c '…'`) is deliberately not covered. `/grants` lists the
   long-term grant (marked 永久 / 所有客户端) and can revoke it; deleting it on
   the page brings the next request back to approval.

### Upgrading or rolling back the Broker

Long-term grants store `expires_at = 0` for "permanent". A Broker older than
this change treats 0 as an expired timestamp, and its periodic sweep deletes
those rows — fail-closed (the next use asks for approval), but the long-term
grants are gone. Therefore:

- **Never run old and new Broker instances against the same database**,
  including a blue/green cutover. There is exactly one Broker.
- **Before rolling back, delete the long-term grants on the Repo Grants page**
  (or in `/grants`) as the release runbook says. After the rollback they
  cannot be recovered; recreate them once the new Broker is back.

## Security notes

- **Fail closed**: no decision within the timeout (default 300 s), or any
  ambiguity, means no secrets.
- **Envelope encryption** is end-to-end (ephemeral P-256 + HKDF + AES-GCM):
  TLS terminators, tunnels, and proxies in front of the broker never see
  plaintext secrets **on the read path**.
- **The write path has no envelope** (ADR-0004). Values sent to `/v1/writes`,
  and values typed into the Entry Form at `/entry/<nonce>`, are protected by
  the transport alone. Reach the broker over a path you trust end to end — a
  tailnet, a VPN, or TLS terminated by the broker's own ingress — and do not
  front it with a terminating tunnel you would not trust with the values.
- **The Entry Form link is the capability** for the one write it completes. It
  is single-use and expires after `ENTRY_TTL_S` (default 1800 s — long enough to
  follow an Item's How-to-get to a console and generate the value). Because
  holding it is enough, Owner-supplied values are accepted only by `create`,
  which can add but never overwrite or destroy.
- **Destructive writes revoke authorization before and after mutation.** Removing
  an Item or Field advances its durable revocation watermark on both sides of the
  vault change, so neither an already-pending read nor one that resolves during
  the mutation can issue a late Grant. Restoring an Item from trash does not
  restore its Grants.
- **The Repo Grants page is a long-lived settings surface.** Its fixed token
  is a deployment secret, not a one-time capability like the Entry Form link.
  It is never appended to the `/grants` link. If it leaks, an attacker can add
  or remove long-term grants; rotate the token and restart. Long-term grants
  are ordinary-only and individually revocable, and "all clients" still means
  authenticated Clients.
- **Secrets as files**: every secret env accepts a `_FILE` variant; the
  docker-secrets wiring in the compose file is the documented default. Plain
  env works but leaks more easily (inspect, logs). Setting both a variable
  and its `_FILE` variant is a configuration error.
- **`SECRETARY_DEV_AUTO_APPROVE` is test-only**: it auto-approves every
  request and refuses to activate when `NODE_ENV=production`. Never set it on
  a real deployment.
