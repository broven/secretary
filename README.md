# secretary

Approval-gated secrets for code agents, backed by Bitwarden / Vaultwarden.

A code agent never sees your vault and never holds a standing credential. It
asks secretary to run a command with named secrets injected as environment
variables; you approve or reject the request from Telegram; the values travel
end-to-end encrypted from the broker to the agent's machine and exist only in
the child process's environment.

```
code agent ──> secretary CLI ──HTTPS──> secretary broker ──> Bitwarden / Vaultwarden
                                              │
                                              └──> Telegram (1h / 8h / 7d / 30d / 永久 / reject)
```

```sh
$ secretary exec --reason "deploy needs the CF token" \
    --item "cloudflare-api-dns-edit" password=CF_API_TOKEN \
    -- npx wrangler deploy
# → an approval card lands on the Owner's phone; on 批准, the command runs
#   with CF_API_TOKEN set. Approve for 8h and repeats run instantly.
```

## Why

Code agents need API keys, tokens, and passwords, but handing them a `.env`
means every prompt-injected or simply confused agent holds your credentials
forever. secretary replaces standing access with **per-use, human-approved
grants that stay finite unless you say otherwise**:

- **Every use is authorized.** A request is either covered by an unexpired
  Grant or goes to the Owner's phone. No decision within the timeout →
  fail closed.
- **Grants are narrow and finite by default.** Keyed by (caller, client,
  repo, item, field) with TTLs of 1h / 8h / 7d / 30d; a Grant is permanent only
  when you pick 永久 on the card (that one client) or create a long-term grant
  on the page. The same secret in a different repo needs its own approval.
- **Inline code earns trust only on its own terms.** `sh -c`, `python -c`,
  `node -e` (and their combined-flag and `env`-wrapped variants) are never
  covered by an ordinary Grant. The card offers "this run only" first; its
  time-limited buttons say plainly that they cover *any* inline code in that
  repo, and that inline permission can be revoked on its own.
- **You stay informed.** The first sighting of a new command under an
  existing Grant sends a silent notification with the full command and a
  one-tap revoke; `/grants` in the bot chat lists everything live.
- **Secrets stay sealed.** Envelope encryption (ephemeral P-256 ECDH +
  HKDF-SHA256 + AES-256-GCM) means TLS terminators, tunnels, and proxies
  between broker and CLI never see plaintext. Nothing is persisted server-side
  but grants and sightings.
- **It's fast.** A granted request is one HTTP round trip against a resident
  vault session: sub-second in production (measured 0.7–0.9 s over a WireGuard
  link, vs 10–30 s for the Windmill-orchestrated predecessor).

## How it works

The **broker** is the only stateful service: it logs into the vault once at
startup and keeps an unlocked session resident (syncing on demand), stores
Grants in SQLite, talks to Telegram via `getUpdates` long-polling (outbound
only — no public webhook endpoint needed), and parks each pending request
until the Owner taps a button or the timeout fires.

The **CLI** runs on the agent machine behind a strict `env -i` wrapper: it
validates the request, generates an ephemeral keypair, sends one long-polling
HTTPS request, decrypts the envelope, and spawns the child command with the
secrets in its environment — restoring the caller's `PATH`, and nothing else.

Full design: [ARCHITECTURE.md](./ARCHITECTURE.md) · domain glossary:
[CONTEXT.md](./CONTEXT.md) · key decisions: [docs/adr/](./docs/adr/).

## Getting started

### 1. Run the broker

```sh
git clone https://github.com/broven/secretary && cd secretary/deploy
cp .env.example .env          # fill in vault + telegram settings
# put secrets under deploy/secrets/ (bw_clientid, bw_clientsecret,
# bw_password, telegram_bot_token) — docker secrets, never env
docker compose up -d --build broker
# or, to also run a bundled Vaultwarden:
docker compose --profile vaultwarden up -d --build
```

The broker binds `127.0.0.1:8787` by default — front it with your TLS
ingress, tunnel, or VPN before widening the bind. Approvals need only
outbound HTTPS. Step-by-step operator guide (bot setup, vault account,
bundled-vaultwarden TLS): [deploy/README.md](./deploy/README.md).

### 2. Register a client

```sh
docker exec <broker> bun run /app/server/src/cli_admin.ts client add my-mac
# prints client_id + token, shown exactly once
```

### 3. Set up the agent machine

One command. It installs the CLI — a prebuilt binary for your platform,
checksum-verified, no bun or compiler needed — then hands you over to the skill
installer, which asks which of your code agents should get it and whether to
install for this project or user-wide:

```sh
curl -fsSL https://raw.githubusercontent.com/broven/secretary/main/install.sh | sh
```

The skill step needs `npx`; without Node.js the CLI still installs and the
command to run later is printed. `SECRETARY_SKIP_SKILL=1` skips it outright,
and it can always be done separately:

```sh
npx skills add broven/secretary
```

<details>
<summary><b>If you are a code agent setting this up for someone, read this.</b></summary>

<br>

Install the CLI **without** the skill step — it opens an interactive picker,
and you have no terminal to answer it:

```sh
curl -fsSL https://raw.githubusercontent.com/broven/secretary/main/install.sh | SECRETARY_SKIP_SKILL=1 sh
```

Then install the skill yourself, so *you* decide where it lands. The user may
have several agents on this machine and want it in one of them, not all.

The skill is a single file:

```
https://raw.githubusercontent.com/broven/secretary/main/skills/use-approved-secrets/SKILL.md
```

Pick whichever fits:

- **One agent, or a few** — write that file to each agent's skills directory,
  e.g. `~/.claude/skills/use-approved-secrets/SKILL.md`. Ask the user which
  ones if it is not obvious; do not guess your way across their whole machine.
- **All of them** — `npx skills add broven/secretary --all -g` does exactly
  that, non-interactively, for every agent it detects.

Then **stop and hand back**. The remaining setup is the user's alone:

```sh
approved-secret auth set-url <their broker URL>
approved-secret auth import
```

The token must never pass through your context — do not ask for it, do not
accept it if offered, do not echo it. Print the commands and let them run them.

</details>

Prefer to read the installer before running it — it is a shell script from the
internet:

```sh
curl -fsSL https://raw.githubusercontent.com/broven/secretary/main/install.sh -o install.sh
less install.sh && sh install.sh
```

It installs into `~/.local/share/secretary/` and links `~/.local/bin/approved-secret`;
override with `SECRETARY_DIR` / `SECRETARY_BIN_DIR`, or pin a release with
`SECRETARY_VERSION=vX.Y.Z`.

Then the bootstrap, which is yours alone — a token must never be pasted into an
agent's conversation:

```sh
approved-secret auth set-url https://secretary.example.com
approved-secret auth set-client-id <client_id>
approved-secret auth import     # prompts twice without echo → macOS Keychain
```

On Linux, the same commands store `url`, `token` and optional `clientId` in
`${XDG_CONFIG_HOME:-$HOME/.config}/secretary/config.json` (directory `0700`,
file `0600`). `auth import` reads the token twice without echoing it. Environment
variables `SECRETARY_URL`, `SECRETARY_TOKEN` and `SECRETARY_CLIENT_ID` always
override the stored values; `auth delete` removes only the platform config and
never unsets environment variables.

### 3. Use it

```sh
secretary list                  # safe catalog: names and fields, no values
secretary exec --reason "why you need it" \
  --item "ITEM NAME" field=ENV_NAME [--item ...] -- command args...

# Owner approves one spec reference for 7 days; any client / repo may then use
# the listed fields by setting SECRETARY_SPEC on exec (inline code included).
secretary spec approve owner/repo#42 --item "ITEM NAME" field[,field] [--reason "why"]
secretary spec status owner/repo#42 [--json]
SECRETARY_SPEC=owner/repo#42 secretary exec --reason "..." \
  --item "ITEM NAME" field=ENV_NAME -- command args...
```

`SECRETARY_APPROVAL_WAIT_MS` (default `75000`) bounds how long the CLI itself
waits for a decision. It may only lower that wait (100–75000 ms); larger values
are rejected before any request is sent. The broker's approval window is
unaffected.

`field` is `password`, `username`, or a custom field name. Approve from the
Telegram card; repeats within the TTL run without a card. For code agents,
put the `secretary` wrapper script on `PATH` and tell the agent to use it for
any credential need — the approval discipline comes with the tool.

## Status & scope

Running in production for its author. Single Owner by design; Telegram is the
first Approver implementation behind a small interface. Not yet: multi-user
approval flows, Windows CLI, a web approval fallback. Vault compatibility:
official Bitwarden and Vaultwarden (anything the `bw` CLI accepts — the
broker requires an https vault URL).

## Development

Contributor setup and the complete local task loop are documented in
[ONBOARD.md](./ONBOARD.md). The underlying commands are:

```sh
bun test                                   # unit + integration (fake vault/Telegram)
INTEGRATION_REAL_BW=1 bun test server/test/real_bw.test.ts   # real vaultwarden + bw
bun run deploy/smoke.ts                    # full compose e2e smoke
bun run deploy/live.ts                # guided live test against real Telegram
```

The integration suite drives the real broker against a fake Telegram server
and injected vault; the smoke test builds the image and runs the compiled CLI
against a throwaway vaultwarden. No mocks of secretary's own code.
