# Execution Context (`exec_context`)

## Status

Accepted. Backward-compatible optional field on `POST /v1/requests`, `ApprovalCard`, and `SightingCard`.

## Context

Prior to this change, the Broker and its Approvers (both `TelegramApprover` and `WebhookApprover`, ADR-0012) saw only `command_argv`, `repo`, `host`, `user`, and a hardcoded `agent: "code-agent"`. That left three blind spots for deterministic L0 policy rules and L1/L2 reviewers:

1. **Opaque execution payloads**: `python3 -` or `bash -s` hid the executed code on stdin (and was not even flagged as `inline_shell = true`), while local scripts like `/tmp/q.sh` or `./scripts/deploy.py` gave no visibility into file content, digest, or whether the file was tracked and clean in git.
2. **Opaque caller identity**: every automated harness (`hermes`, `cotree`, `orca`, `claude`, `codex`) appeared identically as `"code-agent"`.
3. **Missing worktree integrity context**: `repo` identified the remote, not the branch, commit, dirty state, or working directory path.

## Decision

Introduce an optional `exec_context?: ExecContext` object on `POST /v1/requests` and forward it unchanged (after strict server-side schema and length validation) onto `ApprovalCard` and `SightingCard`:

### 1. Stdin Code Detection & TOCTOU-Free Buffering

- **Server-side classification**: `isInlineShellCommand` in `server/src/requests.ts` now also detects stdin-code invocations (`python`/`python3` with `-` as script target, `sh`/`bash`/`zsh`/`dash`/`ksh`/`fish` with `-s`, `-`, or no script file, `node`/`bun`/`deno` with `-`, `perl`/`ruby`/`php` with `-`) as `inline_shell = true`, while stopping option scanning at the first positional script file so arguments like `python3 script.py --out -` remain non-inline.
- **CLI stdin buffering**: when `command_argv` is a stdin-code invocation and stdin is not a TTY, the CLI reads and buffers stdin bytes **before** sending `POST /v1/requests`, enforcing a hard 64 KiB cap (fail closed if exceeded). It attaches `exec_context.stdin_code` (`sha256`, `bytes`, 4096-char UTF-8 `preview`, `truncated`). After approval succeeds, the CLI writes those exact buffered bytes to the spawned child's stdin. This eliminates stdin TOCTOU between what was approved and what actually executes.

### 2. Local Script Snapshot

- When `command_argv` targets a local script file (direct path like `/tmp/q.sh` or `./scripts/foo.py`, or interpreter + script path after unwrapping `env`), the CLI inspects it if it is a regular readable file within 1 MiB, contains no NUL bytes (non-binary), and does not match obvious secret filenames (`.env*`, `*.pem`, `*.key`, `id_rsa`, `credentials.json`, etc.).
- `exec_context.script` carries `path`, `resolved_path`, `sha256`, `bytes`, `preview` (max 4096 chars), `truncated`, and `git_status` (`tracked_clean` | `tracked_dirty` | `untracked` | `outside_repo` | `unknown`).

### 3. Caller Identity & Git Integrity Context

- `exec_context.caller` carries best-effort non-secret identity hints: `hermes_profile` (`HERMES_PROFILE` or `HERMES_HOME` matching `.../profiles/<name>`), `cotree_tree` (`COTREE_TREE`), `cotree_run_id` (`COTREE_RUN_ID`), `orca_bot` (`ORCA_BOT` or cwd hint), and `parent_process` (bounded POSIX `ps` ancestor inspection). The CLI also computes a more informative top-level `agent` string (e.g. `hermes:<profile>`, `cotree:<tree>`, `claude`, `codex`), falling back to `"code-agent"`.
- `exec_context.cwd` carries the canonical working directory path (bounded to 500 chars).
- `exec_context.git` carries `branch`, `commit`, `dirty`, and `repo_rel_cwd` when running inside a git worktree.

### 4. Wire Schema

```ts
type ExecContext = {
  cwd?: string;
  script?: {
    path: string;
    resolved_path: string;
    sha256: string;
    bytes: number;
    preview: string;      // max 4096 chars
    truncated: boolean;
    git_status: "tracked_clean" | "tracked_dirty" | "untracked" | "outside_repo" | "unknown";
  };
  stdin_code?: {
    sha256: string;
    bytes: number;        // max 65536 bytes
    preview: string;      // max 4096 chars
    truncated: boolean;
  };
  caller?: {
    hermes_profile?: string;
    cotree_tree?: string;
    cotree_run_id?: string;
    orca_bot?: string;
    parent_process?: string;
  };
  git?: {
    branch: string;
    commit: string;
    dirty: boolean;
    repo_rel_cwd: string;
  };
};
```

## Security Boundaries

- **Client-reported metadata is advisory, not a cryptographic trust root.** Like `repo`, `host`, `user`, and `reason`, `exec_context` is produced by the Client process. A compromised Client or local user can still modify a script file between approval and spawn (filesystem TOCTOU), or forge caller/git fields. Grant keys, inline-shell gating, and Owner approval remain enforced server-side.
- **Stdin TOCTOU is closed for honest CLIs.** Because piped stdin is buffered once in memory before the approval request and replayed verbatim into the child process after approval, the executed stdin payload is guaranteed byte-identical to `exec_context.stdin_code.sha256` and `preview` (when `truncated === false`).
- **Strict server validation & fail-closed bounds.** The Broker rejects unknown keys, invalid SHA-256/commit digests, control characters, and oversized fields with HTTP `400`, while keeping `exec_context` completely optional so older CLIs continue operating unchanged.
- **No secret exfiltration.** The CLI never reads credential files (`.env*`, private keys, etc.) into `exec_context.script` and never includes vault secret values in `exec_context`.

## Consequences

- `WebhookApprover` automatically delivers `exec_context` in `approval.requested`, `sighting.notified`, and `GET /v1/approver/pending`, giving external L0/L1/L2 approvers structured signals without protocol breakage.
- `TelegramApprover` renders a compact bounded summary (caller, git, script/stdin digest and short preview snippet) whenever `exec_context` is present, staying within Telegram's per-message size limits.
- Older CLIs that omit `exec_context` continue working with zero changes.
