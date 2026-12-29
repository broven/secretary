#!/usr/bin/env bun
// Self-contained secretary client. Runtime dependencies: macOS Keychain or the
// Linux XDG user config file (optional; SECRETARY_* env vars work everywhere)
// and HTTPS only.
//
// Wire contract mirrors server/src/types.ts and server/src/envelope.ts — this
// file must stay a single self-contained module (no imports from server/).

import { lstat, mkdir, open, readFile, realpath, rename, stat, unlink } from "node:fs/promises";
import { constants as fsConstants, realpathSync } from "node:fs";
import { createInterface } from "node:readline/promises";
import { createHash } from "node:crypto";
import { basename, isAbsolute, join, relative, resolve as resolvePath } from "node:path";
import { hostname, userInfo } from "node:os";

// Platform storage locations for the three config settings. Env vars always win.
export const URL_SERVICE = "secretary-url";
export const TOKEN_SERVICE = "secretary-token";
export const CLIENT_SERVICE = "secretary-client-id";
export const KEYCHAIN_ACCOUNT = "secretary";

export const URL_ENV = "SECRETARY_URL";
export const TOKEN_ENV = "SECRETARY_TOKEN";
export const CLIENT_ENV = "SECRETARY_CLIENT_ID";

/** Injected by cli/build.sh via --define; "dev" for an unreleased local build. */
declare const SECRETARY_BUILD_VERSION: string | undefined;
export const VERSION = typeof SECRETARY_BUILD_VERSION === "string" ? SECRETARY_BUILD_VERSION : "dev";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const ENV_NAME = /^[A-Z][A-Z0-9_]*$/;
const RESERVED_ENV = new Set([
  "PATH", "HOME", "SHELL", "USER", "LOGNAME", "PWD", "OLDPWD", "TMPDIR",
  "NODE_OPTIONS", "BUN_OPTIONS", "BITWARDENCLI_APPDATA_DIR",
]);
const RESERVED_PREFIXES = ["SECRETARY_", "WMILL_", "FNOX_", "SENV_", "BW_", "MISE_", "APPROVED_SECRET_"];
const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;
// Headers of the long poll arrive immediately.
const HEADER_TIMEOUT_MS = 30_000;
/**
 * How long this process waits for a decision before giving up and telling its
 * caller to re-run (ADR-0006). It is deliberately far below the broker's
 * approval window, and below every agent harness's default command timeout —
 * a command killed by the harness reports nothing at all, which is exactly the
 * ambiguity this wait exists to remove. Giving up costs nothing: the Request
 * stays parked, the Owner still has a live card, and approving it mints the
 * Grant that makes the re-run a fast path.
 *
 * Measured against a live broker, not just the fakes: this clock starts when
 * the response headers arrive, so anything the server spends before its first
 * byte is added on top. 100 s here plus a 20 s pre-header pause came to 121 s
 * against a 120 s default harness timeout — the bug, restored, with a 1 s
 * margin. The server now flushes immediately; this number keeps the margin
 * even if it ever stops.
 */
const APPROVAL_WAIT_MS = 75_000;
/** Exit code for "the Owner has not answered yet" — distinct from a real failure. */
const EXIT_PENDING_APPROVAL = 75;
// The broker rejects bodies over 256 KiB; leave headroom for encoding.
const MAX_REQUEST_BODY_BYTES = 200_000;
const CATALOG_TIMEOUT_MS = 60_000;
const MAX_ITEMS = 10;
/** Mirrors the broker's reserved name (ADR-0007). */
const HOW_TO_GET_FIELD = "how_to_get";
const MAX_HOW_TO_GET = 500;
const EXEC_USAGE =
  "用法：secretary exec --reason \"申请理由\" --item ITEM field=ENV[,field=ENV] [--item ITEM field=ENV ...] -- command...";
const AUTH_USAGE = "用法：secretary auth import|status|delete|set-url <url>|set-client-id <id>";
const CREATE_USAGE =
  '用法：secretary create --item ITEM [--description "用途"] [--how-to-get "怎么再拿一份"] --field NAME=@stdin|@owner [...] --reason "理由"';
const ASK_OWNER_USAGE =
  '用法：secretary ask-owner --item ITEM [--description "用途"] [--how-to-get "怎么拿到"] --field NAME [...] --reason "理由"';
const UPDATE_USAGE =
  '用法：secretary update --item ITEM (--field NAME=@stdin [...] | --rename NEW | --description "用途") --reason "理由"';
const REMOVE_USAGE = '用法：secretary remove --item ITEM [--field NAME] --reason "理由"';
const ENV_USAGE =
  '用法：secretary env caps|list|open|grant|exec|status|close ...' +
  '\n  secretary env caps [--json]' +
  '\n  secretary env list [--json]' +
  '\n  secretary env open --caps CAP1,CAP2 [--ttl 15m|30m|1h|2h] --reason "理由" [--json]' +
  '\n  secretary env grant <env_id> --caps CAP3[,CAP4] [--ttl 15m|30m|1h|2h] --reason "理由" [--json]' +
  '\n  secretary env exec <env_id> [--cwd DIR] [--timeout SEC] -- command...' +
  '\n  secretary env status <env_id> [--json]' +
  '\n  secretary env close <env_id> [--json]';
const MAX_WRITE_FIELDS = 20;
/** 理由必传；服务端也会硬拒空/过短，这里先拦一道是为了给调用方一个明确的报错。 */
const MIN_REASON_LENGTH = 10;
const MAX_REASON_LENGTH = 2000;
const MAX_ARGV_ENTRIES = 200;
const MAX_ARGV_ENTRY_LENGTH = 4096;
const EXEC_PREVIEW_MAX_CHARS = 4096;
const EXEC_SCRIPT_MAX_BYTES = 1024 * 1024;
const EXEC_STDIN_CODE_MAX_BYTES = 64 * 1024;
const EXEC_PATH_MAX_LENGTH = 500;
const EXEC_CALLER_FIELD_MAX = 200;
const EXEC_GIT_BRANCH_MAX = 200;
const EXEC_GIT_COMMIT_MAX = 64;

export type ScriptGitStatus =
  | "tracked_clean"
  | "tracked_dirty"
  | "untracked"
  | "outside_repo"
  | "unknown";

export type ExecScriptContext = {
  path: string;
  resolved_path: string;
  sha256: string;
  bytes: number;
  preview: string;
  truncated: boolean;
  git_status: ScriptGitStatus;
};

export type ExecStdinCodeContext = {
  sha256: string;
  bytes: number;
  preview: string;
  truncated: boolean;
};

export type ExecCallerContext = {
  hermes_profile?: string;
  cotree_tree?: string;
  cotree_run_id?: string;
  orca_bot?: string;
  parent_process?: string;
};

export type ExecGitContext = {
  branch: string;
  commit: string;
  dirty: boolean;
  repo_rel_cwd: string;
};

export type ExecContext = {
  cwd?: string;
  script?: ExecScriptContext;
  stdin_code?: ExecStdinCodeContext;
  caller?: ExecCallerContext;
  git?: ExecGitContext;
};

export type GitInfo = {
  toplevel: string;
  branch: string;
  commit: string;
  dirty: boolean;
  /** Returns git status of a file inside `toplevel` (repo-relative path). */
  fileStatus: (repoRelPath: string) => ScriptGitStatus;
};

// "username", "password", or a custom field name on the login item. Custom
// names may not contain '=' or ',' (binding syntax) or control characters.
export type CatalogField = string;
const FIELD_NAME = /^[^=,\u0000-\u001f\u007f]{1,64}$/;
export function isValidFieldName(value: string): boolean {
  return value === value.trim() && FIELD_NAME.test(value);
}
export type Binding = { field: CatalogField; env: string };
export type CatalogResponse = {
  items: Array<{
    name: string;
    description: string;
    fields: CatalogField[];
    created_at: string;
    /** How to obtain a fresh copy; "" means not recorded (ADR-0007). */
    how_to_get: string;
  }>;
};
export type ApprovalResult = {
  approved?: boolean;
  denied_reason?: "denied" | "timeout";
  ttl?: string;
  credential_envelope?: CredentialEnvelope;
  /** ISO timestamp, or the `0` sentinel when the covering Grant is permanent. */
  expires_at?: string | number;
  lease_id?: string;
  grant_reused?: boolean;
};
export type CredentialEnvelope = {
  version: 1;
  algorithm: "P256-HKDF-SHA256+A256GCM";
  server_public_key: JsonWebKey;
  salt: string;
  iv: string;
  ciphertext: string;
};
export type ClientKeyExchange = { privateKey: CryptoKey; publicKeyJwk: JsonWebKey };

const CREDENTIAL_ENVELOPE_INFO = new TextEncoder().encode("secretary:credential-envelope:v1");

function credentialEnvelopeAad(requestId: string): Uint8Array<ArrayBuffer> {
  const id = requestId.toLowerCase();
  if (!UUID.test(id)) throw new Error("request_id 无效");
  return new TextEncoder().encode(`secretary:credential-envelope:v1\nrequest_id=${id}`);
}

export type Keychain = {
  read(service: string, account: string): Promise<string | null>;
  write(service: string, account: string, value: string): Promise<void>;
  promptWrite(service: string, account: string): Promise<void>;
  delete(service: string, account: string): Promise<void>;
};

export type ClientPlatform = "darwin" | "linux" | "unsupported";

export type ClientDeps = {
  env: Record<string, string | undefined>;
  /** Only the call shape the CLI uses — not the full runtime `fetch`, whose
   * extra members (e.g. Bun's `preconnect`) no test double needs to fake. */
  fetch: (input: string | URL | Request, init?: RequestInit) => Promise<Response>;
  keychain: Keychain;
  platform?: ClientPlatform;
  /** Canonical path of a directory; the string overload is the only one used. */
  realpath: (path: string) => Promise<string>;
  stat: typeof stat;
  now: () => number;
  randomUUID: () => string;
  hostname: () => string;
  username: () => string;
  gitRemote: (cwd: string) => string | undefined;
  gitInfo?: (cwd: string) => GitInfo | undefined;
  parentProcess?: () => string | undefined;
  stdinIsTTY?: () => boolean;
  /** Read raw stdin bytes up to `maxBytes` (returns null or throws if exceeded). */
  readStdinBytes?: (maxBytes: number) => Promise<Uint8Array>;
  /** Read a local file as bytes for script inspection; optional seam for tests. */
  readFileBytes?: (path: string) => Promise<Uint8Array>;
  spawn: (
    argv: string[],
    cwd: string,
    env: Record<string, string>,
    stdinData?: Uint8Array,
  ) => Promise<number>;
  stdout: (message: string) => void;
  stderr: (message: string) => void;
  /** Whole stdin as text. Field values arrive here and never through argv. */
  readStdin: () => Promise<string>;
  /** Read a secret from an interactive terminal without echoing it. */
  promptSecret?: () => Promise<string>;
  onInterrupt?: (handler: () => void) => () => void;
};

export type AuthAction = "import" | "status" | "delete" | "set-url" | "set-client-id";

export type ExecItem = { itemName: string; bindings: Binding[] };
export type WriteOperation = "create" | "update" | "remove";
export type WriteFieldSpec = { name: CatalogField; source: "inline" | "owner" };

export type EnvInvocation =
  | { envAction: "caps"; json: boolean }
  | { envAction: "list"; json: boolean }
  | { envAction: "open"; capabilities: string[]; ttl?: string; reason: string; json: boolean }
  | { envAction: "grant"; envId: string; capabilities: string[]; ttl?: string; reason: string; json: boolean }
  | { envAction: "exec"; envId: string; remoteCwd?: string; timeoutS?: number; command: string[] }
  | { envAction: "status"; envId: string; json: boolean }
  | { envAction: "close"; envId: string; json: boolean };

export type ParsedInvocation =
  | { action: "version" }
  | { action: "list"; cwd: string; query: string; json: boolean }
  | {
    action: "write";
    cwd: string;
    operation: WriteOperation;
    item: string;
    reason: string;
    description?: string;
    howToGet?: string;
    rename?: string;
    fields: WriteFieldSpec[];
    removeField?: string;
  }
  | { action: "exec"; cwd: string; items: ExecItem[]; command: string[]; reason: string }
  | { action: "auth"; cwd: string; authAction: AuthAction; value?: string }
  | ({ action: "env"; cwd: string } & EnvInvocation);

function isReservedEnv(name: string): boolean {
  return RESERVED_ENV.has(name) || RESERVED_PREFIXES.some((prefix) => name.startsWith(prefix));
}

function parseSingleBinding(value: string): Binding {
  const separator = value.indexOf("=");
  if (separator <= 0 || separator === value.length - 1) throw new Error(`无效 binding：${value}`);
  const field = value.slice(0, separator);
  const env = value.slice(separator + 1);
  if (!isValidFieldName(field)) throw new Error(`无效 binding 字段名：${field}`);
  if (field === HOW_TO_GET_FIELD) {
    throw new Error(`${HOW_TO_GET_FIELD} 是条目的获取说明，不是凭证，不能注入环境变量`);
  }
  if (!ENV_NAME.test(env)) throw new Error(`无效 binding：${value}`);
  if (isReservedEnv(env)) throw new Error(`不能绑定到环境变量：${env}`);
  return { field, env };
}

// Parse one or more `--item NAME field=ENV[,field=ENV]` groups. Groups naming the
// same item are merged into a single request, so `--item X username=U --item X
// password=P` and `--item X username=U,password=P` produce identical output. A
// field bound twice inside one item, or an env reused across items, fails closed.
export function parseItemGroups(tokens: string[]): ExecItem[] {
  if (tokens[0] !== "--item") throw new Error(EXEC_USAGE);
  const groups: Array<{ name: string; values: string[] }> = [];
  for (let index = 0; index < tokens.length; index++) {
    if (tokens[index] !== "--item") {
      groups[groups.length - 1].values.push(tokens[index]);
      continue;
    }
    const name = tokens[++index]?.trim();
    if (!name || name === "--item" || name.length > 200 || [...name].some((ch) => ch.charCodeAt(0) < 0x20 || ch.charCodeAt(0) === 0x7f)) {
      throw new Error("ITEM 无效");
    }
    groups.push({ name, values: [] });
  }
  const order: string[] = [];
  const byName = new Map<string, Binding[]>();
  for (const group of groups) {
    const bindings = group.values.flatMap((value) => value.split(",")).filter(Boolean).map(parseSingleBinding);
    if (bindings.length === 0) throw new Error(`条目缺少 field=ENV binding：${group.name}`);
    if (!byName.has(group.name)) {
      byName.set(group.name, []);
      order.push(group.name);
    }
    byName.get(group.name)!.push(...bindings);
  }
  if (order.length > MAX_ITEMS) throw new Error(`一次最多申请 ${MAX_ITEMS} 个条目`);
  const seenEnvs = new Set<string>();
  return order.map((name) => {
    const bindings = byName.get(name)!;
    const seenFields = new Set<string>();
    for (const binding of bindings) {
      if (seenFields.has(binding.field)) throw new Error(`条目「${name}」字段重复绑定：${binding.field}`);
      seenFields.add(binding.field);
      if (seenEnvs.has(binding.env)) throw new Error(`环境变量重复绑定：${binding.env}`);
      seenEnvs.add(binding.env);
    }
    bindings.sort((a, b) => a.field.localeCompare(b.field) || a.env.localeCompare(b.env));
    return { itemName: name, bindings };
  });
}

/**
 * 把 `--reason "..."` 从 exec 的前半段参数里摘出来。
 *
 * 理由由调用方自己写、可以不实——它是审批时的知情依据，不是安全边界。真正的边界
 * 是条目、字段和（内联 shell 时的）逐次人工审批。
 */
export function extractReason(tokens: string[]): { reason: string; tokens: string[] } {
  const rest: string[] = [];
  let reason = "";
  for (let index = 0; index < tokens.length; index++) {
    if (tokens[index] !== "--reason") {
      rest.push(tokens[index]);
      continue;
    }
    if (reason) throw new Error("--reason 只能给一次");
    const value = tokens[++index];
    if (value === undefined) throw new Error(EXEC_USAGE);
    reason = value.trim().replace(/\s+/g, " ");
  }
  if (reason.length < MIN_REASON_LENGTH) {
    throw new Error(`必须用 --reason 说明本次用途（至少 ${MIN_REASON_LENGTH} 个字符）`);
  }
  if (reason.length > MAX_REASON_LENGTH) throw new Error("--reason 过长");
  return { reason, tokens: rest };
}

/**
 * `--field NAME=@stdin` or `NAME=@owner`.
 *
 * A literal value is refused by construction, not by convention: argv is
 * visible to every process on the machine via `ps`, lands in shell history,
 * and is echoed in the agent's own transcript. Agent-supplied values come in
 * over stdin as JSON; Owner-supplied ones never reach the agent at all.
 */
export function parseWriteFieldSpec(value: string): WriteFieldSpec {
  const separator = value.indexOf("=");
  if (separator <= 0 || separator === value.length - 1) {
    throw new Error(`无效 --field：${value}（写成 NAME=@stdin 或 NAME=@owner）`);
  }
  const name = value.slice(0, separator);
  const source = value.slice(separator + 1);
  if (!isValidFieldName(name)) throw new Error(`无效字段名：${name}`);
  if (source === "@stdin") return { name, source: "inline" };
  if (source === "@owner") return { name, source: "owner" };
  throw new Error(
    `--field ${name} 的值只能是 @stdin 或 @owner：明文不能出现在命令行里，` +
    `agent 自己有的值请用 @stdin 从标准输入传 JSON`,
  );
}

function takeFlagValue(tokens: string[], index: number, flag: string): string {
  const value = tokens[index + 1];
  if (value === undefined || value.startsWith("--")) throw new Error(`${flag} 缺少取值`);
  return value;
}

export function parseWriteInvocation(
  operation: WriteOperation,
  cwd: string,
  rest: string[],
  /**
   * `ask-owner`: a Create whose every Field is Owner-supplied. A separate verb
   * because "create" reads as "I am writing a value now", which is the opposite
   * of what this does — it writes nothing and asks the Owner for the value
   * (ADR-0007). Fields are bare names here; the caller never spells `@owner`.
   */
  askOwner = false,
): ParsedInvocation {
  const usage = askOwner
    ? ASK_OWNER_USAGE
    : operation === "create" ? CREATE_USAGE : operation === "update" ? UPDATE_USAGE : REMOVE_USAGE;
  const { reason, tokens } = extractReason(rest);
  let item: string | undefined;
  let description: string | undefined;
  let howToGet: string | undefined;
  let rename: string | undefined;
  let removeField: string | undefined;
  const fields: WriteFieldSpec[] = [];

  for (let index = 0; index < tokens.length; index++) {
    const flag = tokens[index];
    switch (flag) {
      case "--item":
        if (item !== undefined) throw new Error("--item 只能给一次");
        item = takeFlagValue(tokens, index++, flag).trim();
        break;
      case "--description":
        if (description !== undefined) throw new Error("--description 只能给一次");
        description = takeFlagValue(tokens, index++, flag).trim();
        break;
      case "--how-to-get":
        if (howToGet !== undefined) throw new Error("--how-to-get 只能给一次");
        howToGet = takeFlagValue(tokens, index++, flag).trim();
        break;
      case "--rename":
        if (rename !== undefined) throw new Error("--rename 只能给一次");
        rename = takeFlagValue(tokens, index++, flag).trim();
        break;
      case "--field": {
        const value = takeFlagValue(tokens, index++, flag);
        if (operation === "remove") {
          if (removeField !== undefined) throw new Error("remove 的 --field 只能给一次");
          if (!isValidFieldName(value)) throw new Error(`无效字段名：${value}`);
          removeField = value;
          break;
        }
        if (askOwner) {
          if (!isValidFieldName(value)) throw new Error(`无效字段名：${value}`);
          fields.push({ name: value, source: "owner" });
          break;
        }
        fields.push(parseWriteFieldSpec(value));
        break;
      }
      default:
        throw new Error(`未知参数：${flag}\n${usage}`);
    }
  }

  if (!item) throw new Error(usage);
  if (item.length > 200 || /[\u0000-\u001f\u007f]/.test(item)) throw new Error("ITEM 无效");
  if (fields.length > MAX_WRITE_FIELDS) throw new Error(`一次最多 ${MAX_WRITE_FIELDS} 个字段`);
  const names = new Set<string>();
  for (const field of fields) {
    if (names.has(field.name)) throw new Error(`字段重复：${field.name}`);
    names.add(field.name);
  }

  if (howToGet !== undefined) {
    if (!howToGet) throw new Error("--how-to-get 不能是空串：不知道就整个不要给");
    if (howToGet.length > MAX_HOW_TO_GET) throw new Error(`--how-to-get 最多 ${MAX_HOW_TO_GET} 个字符`);
  }
  if (operation === "create") {
    if (fields.length === 0) {
      throw new Error(askOwner ? `ask-owner 至少要一个 --field\n${ASK_OWNER_USAGE}` : `create 至少要一个 --field\n${CREATE_USAGE}`);
    }
    if (rename !== undefined) throw new Error("create 不接受 --rename");
  } else if (operation === "update") {
    // @owner is create-only: the lane that skips an Approval may only add.
    const owner = fields.find((field) => field.source === "owner");
    if (owner) {
      throw new Error(
        `@owner 只能用于 create（字段 ${owner.name}）：修改已有值必须经过审批，请改用 @stdin，` +
        "或者自己去 vault 客户端里改。",
      );
    }
    const intents = [
      rename !== undefined,
      description !== undefined,
      howToGet !== undefined,
      fields.length > 0,
    ].filter(Boolean).length;
    if (intents === 0) throw new Error(UPDATE_USAGE);
    if (intents > 1) throw new Error("update 一次只能改一类东西：字段值、条目名、描述、获取方式，请分开提交");
  } else {
    if (fields.length > 0) throw new Error("remove 的 --field 只写字段名，不带 =");
    if (rename !== undefined || description !== undefined || howToGet !== undefined) {
      throw new Error(REMOVE_USAGE);
    }
  }

  return { action: "write", cwd, operation, item, reason, description, howToGet, rename, fields, removeField };
}

const AUTH_ACTIONS_NO_VALUE: AuthAction[] = ["import", "status", "delete"];
const AUTH_ACTIONS_WITH_VALUE: AuthAction[] = ["set-url", "set-client-id"];

function parseEnvCapsList(raw: string): string[] {
  const caps = raw.split(",").map((s) => s.trim()).filter(Boolean);
  if (caps.length === 0) throw new Error("--caps 不能为空");
  return [...new Set(caps)];
}

function parseEnvInvocation(cwd: string, rest: string[]): ParsedInvocation {
  const sub = rest[0];
  const args = rest.slice(1);
  if (sub === "caps" || sub === "list") {
    const unknown = args.filter((a) => a !== "--json");
    if (unknown.length > 0) throw new Error(ENV_USAGE);
    return { action: "env", cwd, envAction: sub, json: args.includes("--json") };
  }
  if (sub === "status" || sub === "close") {
    const json = args.includes("--json");
    const pos = args.filter((a) => a !== "--json");
    if (pos.length !== 1 || !pos[0] || pos[0].startsWith("-")) throw new Error(ENV_USAGE);
    return { action: "env", cwd, envAction: sub, envId: pos[0], json };
  }
  if (sub === "open" || sub === "grant") {
    let idx = 0;
    let envId: string | undefined;
    if (sub === "grant") {
      envId = args[0];
      if (!envId || envId.startsWith("-")) throw new Error(ENV_USAGE);
      idx = 1;
    }
    const caps: string[] = [];
    let ttl: string | undefined;
    let reason: string | undefined;
    let json = false;
    for (; idx < args.length; idx++) {
      const token = args[idx];
      if (token === "--caps" || token === "--cap") {
        const val = args[++idx];
        if (!val) throw new Error("--caps 需要参数");
        caps.push(...parseEnvCapsList(val));
      } else if (token === "--ttl") {
        ttl = args[++idx];
        if (!ttl) throw new Error("--ttl 需要参数（15m/30m/1h/2h）");
      } else if (token === "--reason") {
        reason = args[++idx];
        if (!reason) throw new Error("--reason 不能为空");
      } else if (token === "--json") {
        json = true;
      } else {
        throw new Error(`未知参数：${token}\n${ENV_USAGE}`);
      }
    }
    const dedupCaps = [...new Set(caps)];
    if (dedupCaps.length === 0) throw new Error("必须至少指定一项 --caps");
    if (!reason || reason.trim().length < 4) throw new Error("--reason 至少需要 4 个字符");
    if (sub === "open") {
      return { action: "env", cwd, envAction: "open", capabilities: dedupCaps, ttl, reason: reason.trim(), json };
    }
    return { action: "env", cwd, envAction: "grant", envId: envId!, capabilities: dedupCaps, ttl, reason: reason.trim(), json };
  }
  if (sub === "exec") {
    const envId = args[0];
    if (!envId || envId.startsWith("-")) throw new Error(ENV_USAGE);
    const sep = args.indexOf("--", 1);
    if (sep < 0 || sep === args.length - 1) throw new Error(ENV_USAGE);
    const flagTokens = args.slice(1, sep);
    const command = args.slice(sep + 1);
    let remoteCwd: string | undefined;
    let timeoutS: number | undefined;
    for (let i = 0; i < flagTokens.length; i++) {
      const token = flagTokens[i];
      if (token === "--cwd") {
        remoteCwd = flagTokens[++i];
        if (!remoteCwd) throw new Error("--cwd 需要路径参数");
      } else if (token === "--timeout") {
        const raw = flagTokens[++i];
        const parsed = Number(raw);
        if (!Number.isInteger(parsed) || parsed < 1 || parsed > 600) {
          throw new Error("--timeout 必须是 1~600 之间的整数秒");
        }
        timeoutS = parsed;
      } else {
        throw new Error(`未知参数：${token}\n${ENV_USAGE}`);
      }
    }
    return { action: "env", cwd, envAction: "exec", envId, remoteCwd, timeoutS, command };
  }
  throw new Error(ENV_USAGE);
}

export function parseInvocation(args: string[]): ParsedInvocation {
  // Answered before the --cwd contract so `approved-secret --version` works
  // no matter how the entrypoint was reached.
  if (args.includes("--version") || args.includes("-v")) return { action: "version" };
  // The wrapper script always injects `--cwd <caller dir>` first.
  if (args[0] !== "--cwd" || !args[1]) throw new Error("内部调用缺少 --cwd");
  const cwd = args[1];
  const action = args[2];
  const rest = args.slice(3);
  if (action === "list") {
    const unknown = rest.filter((arg) => arg.startsWith("--") && arg !== "--json");
    if (unknown.length) throw new Error("用法：secretary list [关键词] [--json]");
    return { action, cwd, query: rest.filter((arg) => arg !== "--json").join(" ").trim(), json: rest.includes("--json") };
  }
  if (action === "auth") {
    const sub = rest[0] as AuthAction;
    if (AUTH_ACTIONS_NO_VALUE.includes(sub)) {
      if (rest.length !== 1) throw new Error(AUTH_USAGE);
      return { action, cwd, authAction: sub };
    }
    if (AUTH_ACTIONS_WITH_VALUE.includes(sub)) {
      if (rest.length !== 2 || !rest[1]) throw new Error(AUTH_USAGE);
      return { action, cwd, authAction: sub, value: rest[1] };
    }
    throw new Error(AUTH_USAGE);
  }
  if (action === "create" || action === "update" || action === "remove") {
    return parseWriteInvocation(action, cwd, rest);
  }
  if (action === "ask-owner") return parseWriteInvocation("create", cwd, rest, true);
  if (action === "env") {
    return parseEnvInvocation(cwd, rest);
  }
  if (action === "exec") {
    const separator = rest.indexOf("--");
    if (separator < 0 || separator === rest.length - 1) throw new Error(EXEC_USAGE);
    const { reason, tokens } = extractReason(rest.slice(0, separator));
    const command = rest.slice(separator + 1);
    if (command.length > MAX_ARGV_ENTRIES) throw new Error(`命令参数过多（上限 ${MAX_ARGV_ENTRIES} 个）`);
    if (command.some((part) => part.length > MAX_ARGV_ENTRY_LENGTH)) throw new Error("命令参数过长");
    return { action, cwd, items: parseItemGroups(tokens), command, reason };
  }
  throw new Error("用法：secretary list|exec|env|create|ask-owner|update|remove|auth ...（--version 查看版本）");
}

function parseJson(text: string, context: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`${context} 返回了无效 JSON`);
  }
}

export function parseCatalogResponse(value: unknown): CatalogResponse {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("密钥目录格式无效");
  const source = value as Record<string, unknown>;
  if (!Array.isArray(source.items) || source.items.length > 1000) throw new Error("密钥目录格式无效");
  const items = source.items.map((raw): CatalogResponse["items"][number] => {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("密钥目录条目无效");
    const item = raw as Record<string, unknown>;
    if (typeof item.name !== "string" || !item.name.trim() || item.name.length > 500 ||
      !Array.isArray(item.fields)) throw new Error("密钥目录条目无效");
    const fields = item.fields.filter((field): field is CatalogField =>
      typeof field === "string" && isValidFieldName(field));
    if (fields.length === 0 || fields.length !== item.fields.length || new Set(fields).size !== fields.length) {
      throw new Error("密钥目录字段无效");
    }
    return {
      name: item.name.trim(),
      description: typeof item.description === "string" ? item.description.trim().slice(0, 1000) : "",
      fields: fields.sort(),
      created_at: typeof item.created_at === "string" ? item.created_at.trim().slice(0, 100) : "",
      how_to_get: typeof item.how_to_get === "string" ? item.how_to_get.trim().slice(0, 500) : "",
    };
  });
  return { items };
}

function fromBase64Url(value: string, maximumBytes: number): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]+$/.test(value) || value.length > Math.ceil(maximumBytes * 4 / 3) + 4) {
    throw new Error("凭证密文格式无效");
  }
  const bytes = Uint8Array.from(Buffer.from(value, "base64url"));
  if (bytes.length === 0 || bytes.length > maximumBytes || Buffer.from(bytes).toString("base64url") !== value) {
    throw new Error("凭证密文格式无效");
  }
  return bytes;
}

export async function generateClientKeyExchange(): Promise<ClientKeyExchange> {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    false,
    ["deriveBits"],
  );
  return {
    privateKey: pair.privateKey,
    publicKeyJwk: await crypto.subtle.exportKey("jwk", pair.publicKey),
  };
}

export async function decryptCredentialEnvelope(
  envelope: CredentialEnvelope,
  privateKey: CryptoKey,
  requestId: string,
): Promise<Record<string, string>> {
  if (!envelope || envelope.version !== 1 || envelope.algorithm !== "P256-HKDF-SHA256+A256GCM" ||
    !envelope.server_public_key || envelope.server_public_key.kty !== "EC" ||
    envelope.server_public_key.crv !== "P-256" || "d" in envelope.server_public_key ||
    typeof envelope.salt !== "string" || typeof envelope.iv !== "string" ||
    typeof envelope.ciphertext !== "string") {
    throw new Error("凭证密文格式无效");
  }
  const serverPublicKey = await crypto.subtle.importKey(
    "jwk",
    envelope.server_public_key,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );
  const salt = fromBase64Url(envelope.salt, 32);
  const iv = fromBase64Url(envelope.iv, 12);
  if (salt.length !== 32 || iv.length !== 12) throw new Error("凭证密文格式无效");
  const sharedSecret = await crypto.subtle.deriveBits(
    { name: "ECDH", public: serverPublicKey },
    privateKey,
    256,
  );
  const hkdfKey = await crypto.subtle.importKey("raw", sharedSecret, "HKDF", false, ["deriveKey"]);
  new Uint8Array(sharedSecret).fill(0);
  const key = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info: CREDENTIAL_ENVELOPE_INFO,
    },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );
  let plaintext: ArrayBuffer;
  try {
    plaintext = await crypto.subtle.decrypt({
      name: "AES-GCM",
      iv,
      additionalData: credentialEnvelopeAad(requestId),
      tagLength: 128,
    }, key, fromBase64Url(envelope.ciphertext, 1024 * 1024));
  } catch {
    throw new Error("无法解密凭证结果");
  }
  const bytes = new Uint8Array(plaintext);
  try {
    const value = parseJson(new TextDecoder("utf-8", { fatal: true }).decode(bytes), "凭证密文");
    if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("凭证密文内容无效");
    return value as Record<string, string>;
  } finally {
    bytes.fill(0);
  }
}

// Bun's fetch surfaces TLS verification failures as an Error (not a TypeError)
// carrying an OpenSSL-style `code`, or the opaque message
// "unknown certificate verification error". Detect that family so we can rewrite
// the message with the target host and a concrete remedy — the raw string names
// no host and is nearly impossible to self-diagnose.
export function isTlsCertError(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  if (error.name === "TimeoutError" || error.name === "AbortError") return false;
  const code = String((error as { code?: unknown }).code ?? "");
  return /CERT|SELF_SIGNED|UNABLE_TO_(GET|VERIFY)|certificate/i.test(`${code} ${error.message}`);
}

export function describeTlsCertError(host: string, error: unknown): Error {
  const code = (error instanceof Error && (error as { code?: unknown }).code)
    ? String((error as { code?: unknown }).code)
    : (error instanceof Error ? error.message : String(error));
  return new Error(
    `TLS 证书校验失败：无法验证 ${host} 的证书（${code}）。` +
    `这通常是本机 TLS 拦截代理（如 Surge）做了中间人；secretary 基于 Bun，只信任内置 CA，不读取 macOS 钥匙串。` +
    `若确认信任该代理，把其根证书导出为 PEM 文件，并在调用前设置 NODE_EXTRA_CA_CERTS 指向该文件后重试。`,
  );
}

// ---------------------------------------------------------------------------
// Config resolution: environment variables win over platform storage. macOS
// uses Keychain; Linux uses a deliberately small, permission-checked JSON file.

export type SettingSource = "env" | "keychain" | "file";
export type BrokerConfig = { url: string; token: string; clientId?: string };
type LinuxConfig = { url?: string; token?: string; clientId?: string };

const LINUX_CONFIG_DIR_MODE = 0o700;
const LINUX_CONFIG_FILE_MODE = 0o600;
const MAX_LINUX_CONFIG_BYTES = 16 * 1024;

function isMissingFile(error: unknown): boolean {
  return !!error && typeof error === "object" && (error as { code?: unknown }).code === "ENOENT";
}

function currentUserId(): number {
  const uid = process.getuid?.();
  if (uid === undefined) throw new Error("无法确认当前用户，拒绝访问 secretary Linux 配置");
  return uid;
}

export function linuxConfigPaths(env: Record<string, string | undefined> = process.env): { directory: string; file: string } {
  let base = env.XDG_CONFIG_HOME?.trim();
  if (!base) {
    let home = env.HOME?.trim();
    if (!home) {
      try {
        home = userInfo().homedir;
      } catch {
        throw new Error("无法确定 HOME，拒绝访问 secretary Linux 配置");
      }
    }
    base = join(home, ".config");
  }
  if (!base.startsWith("/")) throw new Error("XDG_CONFIG_HOME 必须是绝对路径");
  const directory = join(base, "secretary");
  return { directory, file: join(directory, "config.json") };
}

function securedLinuxDirectoryPath(directory: string, handle: { fd: number }): string {
  // Linux keeps the directory inode pinned while the caller checks and mutates
  // its children. The macOS test seam uses the ordinary path because this
  // store is selected only on Linux in production.
  return process.platform === "linux" ? `/proc/self/fd/${handle.fd}` : directory;
}

async function openLinuxDirectory(directory: string) {
  const flags = fsConstants.O_RDONLY | (fsConstants.O_DIRECTORY ?? 0) | (fsConstants.O_NOFOLLOW ?? 0);
  return await open(directory, flags);
}

function assertOwnedMode(path: string, info: { uid?: number; mode: number }, expectedMode: number): void {
  if (info.uid !== currentUserId()) throw new Error(`secretary 配置所有者不安全：${path}`);
  if ((info.mode & 0o7777) !== expectedMode) {
    throw new Error(`secretary 配置权限不安全：${path}（需要 ${expectedMode.toString(8)}）`);
  }
}

function validateLinuxConfig(value: unknown): LinuxConfig {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("secretary Linux 配置 JSON 无效：必须是对象");
  }
  const record = value as Record<string, unknown>;
  const allowed = new Set(["url", "token", "clientId"]);
  const unknown = Object.keys(record).filter((key) => !allowed.has(key));
  if (unknown.length) throw new Error(`secretary Linux 配置含未知字段：${unknown.join(", ")}`);
  const result: LinuxConfig = {};
  if ("url" in record) {
    if (typeof record.url !== "string" || !record.url.trim()) throw new Error("secretary Linux 配置中的 url 无效");
    result.url = normalizeBrokerUrl(record.url);
  }
  if ("token" in record) {
    if (typeof record.token !== "string" || !record.token.trim() || record.token.length > 8192 || /[\u0000-\u001f\u007f]/.test(record.token)) {
      throw new Error("secretary Linux 配置中的 token 无效");
    }
    result.token = record.token;
  }
  if ("clientId" in record) {
    if (typeof record.clientId !== "string" || !record.clientId.trim() || record.clientId.length > 200 || /[\u0000-\u001f\u007f]/.test(record.clientId)) {
      throw new Error("secretary Linux 配置中的 clientId 无效");
    }
    result.clientId = record.clientId;
  }
  return result;
}

async function readLinuxConfig(env: Record<string, string | undefined>): Promise<LinuxConfig> {
  const { directory, file } = linuxConfigPaths(env);
  let dirInfo;
  try {
    dirInfo = await lstat(directory);
  } catch (error) {
    if (isMissingFile(error)) return {};
    throw new Error(`无法检查 secretary 配置目录：${String(error)}`);
  }
  if (dirInfo.isSymbolicLink()) throw new Error(`secretary 配置目录是符号链接，拒绝访问：${directory}`);
  if (!dirInfo.isDirectory()) throw new Error(`secretary 配置目录不是目录：${directory}`);
  assertOwnedMode(directory, dirInfo, LINUX_CONFIG_DIR_MODE);

  const directoryHandle = await openLinuxDirectory(directory);
  try {
    const securedDirectory = securedLinuxDirectoryPath(directory, directoryHandle);
    const securedFile = join(securedDirectory, "config.json");
    let fileInfo;
    try {
      fileInfo = await lstat(securedFile);
    } catch (error) {
      if (isMissingFile(error)) return {};
      throw new Error(`无法检查 secretary 配置文件：${String(error)}`);
    }
    if (fileInfo.isSymbolicLink()) throw new Error(`secretary 配置文件是符号链接，拒绝访问：${file}`);
    if (!fileInfo.isFile()) throw new Error(`secretary 配置路径不是普通文件：${file}`);
    assertOwnedMode(file, fileInfo, LINUX_CONFIG_FILE_MODE);

    const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
    const handle = await open(securedFile, flags);
    try {
      const openedInfo = await handle.stat();
      if (!openedInfo.isFile()) throw new Error(`secretary 配置路径不是普通文件：${file}`);
      assertOwnedMode(file, openedInfo, LINUX_CONFIG_FILE_MODE);
      if (openedInfo.size > MAX_LINUX_CONFIG_BYTES) throw new Error("secretary Linux 配置文件过大");
      let text: string;
      try {
        text = await handle.readFile({ encoding: "utf8" });
      } catch {
        throw new Error("无法读取 secretary Linux 配置文件");
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(text);
      } catch {
        throw new Error("secretary Linux 配置 JSON 无效");
      }
      return validateLinuxConfig(parsed);
    } finally {
      await handle.close();
    }
  } finally {
    await directoryHandle.close();
  }
}

async function ensureLinuxConfigDirectory(env: Record<string, string | undefined>): Promise<string> {
  const { directory } = linuxConfigPaths(env);
  try {
    await mkdir(directory, { recursive: true, mode: LINUX_CONFIG_DIR_MODE });
  } catch (error) {
    throw new Error(`无法创建 secretary 配置目录：${String(error)}`);
  }
  const info = await lstat(directory);
  if (info.isSymbolicLink()) throw new Error(`secretary 配置目录是符号链接，拒绝写入：${directory}`);
  if (!info.isDirectory()) throw new Error(`secretary 配置目录不是目录：${directory}`);
  assertOwnedMode(directory, info, LINUX_CONFIG_DIR_MODE);
  return directory;
}

async function updateLinuxConfig(
  env: Record<string, string | undefined>,
  update: (config: LinuxConfig) => LinuxConfig,
): Promise<void> {
  const current = await readLinuxConfig(env);
  const next = validateLinuxConfig(update({ ...current }));
  const directory = await ensureLinuxConfigDirectory(env);
  const directoryHandle = await openLinuxDirectory(directory);
  let temporary: string | undefined;
  let handle;
  try {
    const securedDirectory = securedLinuxDirectoryPath(directory, directoryHandle);
    temporary = join(securedDirectory, `.config.json.${process.pid}.${crypto.randomUUID()}.tmp`);
    const file = join(securedDirectory, "config.json");
    const flags = fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | (fsConstants.O_NOFOLLOW ?? 0);
    handle = await open(temporary, flags, LINUX_CONFIG_FILE_MODE);
    await handle.writeFile(`${JSON.stringify(next)}\n`, { encoding: "utf8" });
    // Keep the descriptor open while checking and setting its mode. This avoids
    // a pathname race where a same-user process swaps the temporary path for a
    // symlink between close() and chmod().
    await handle.chmod(LINUX_CONFIG_FILE_MODE);
    const temporaryInfo = await handle.stat();
    if (!temporaryInfo.isFile()) throw new Error("临时配置文件不是普通文件");
    assertOwnedMode(temporary, temporaryInfo, LINUX_CONFIG_FILE_MODE);
    await handle.sync();
    await handle.close();
    handle = undefined;
    await rename(temporary, file);
    temporary = undefined;
  } catch (error) {
    if (handle) await handle.close().catch(() => undefined);
    if (temporary) await unlink(temporary).catch(() => undefined);
    throw new Error(`无法原子写入 secretary Linux 配置：${String(error)}`);
  } finally {
    await directoryHandle.close();
  }
}

async function deleteLinuxConfig(env: Record<string, string | undefined>): Promise<void> {
  const { directory, file } = linuxConfigPaths(env);
  let dirInfo;
  try {
    dirInfo = await lstat(directory);
  } catch (error) {
    if (isMissingFile(error)) return;
    throw new Error(`无法检查 secretary 配置目录：${String(error)}`);
  }
  if (dirInfo.isSymbolicLink()) throw new Error(`secretary 配置目录是符号链接，拒绝删除：${directory}`);
  if (!dirInfo.isDirectory()) throw new Error(`secretary 配置目录不是目录：${directory}`);
  if (dirInfo.uid !== currentUserId()) throw new Error(`secretary 配置目录所有者不安全：${directory}`);

  const directoryHandle = await openLinuxDirectory(directory);
  try {
    const securedFile = join(securedLinuxDirectoryPath(directory, directoryHandle), "config.json");
    let fileInfo;
    try {
      fileInfo = await lstat(securedFile);
    } catch (error) {
      if (isMissingFile(error)) return;
      throw new Error(`无法检查 secretary 配置文件：${String(error)}`);
    }
    if (fileInfo.uid !== currentUserId()) throw new Error(`secretary 配置文件所有者不安全：${file}`);
    if (!fileInfo.isFile() && !fileInfo.isSymbolicLink()) throw new Error(`secretary 配置路径不是普通文件：${file}`);
    await unlink(securedFile);
  } finally {
    await directoryHandle.close();
  }
}

function linuxConfigField(service: string): keyof LinuxConfig {
  if (service === URL_SERVICE) return "url";
  if (service === TOKEN_SERVICE) return "token";
  if (service === CLIENT_SERVICE) return "clientId";
  throw new Error(`未知 secretary 配置项：${service}`);
}

export function createLinuxConfigStore(
  env: Record<string, string | undefined> = process.env,
  promptSecret: () => Promise<string> = promptHiddenSecret,
): Keychain {
  return {
    read: async (service) => {
      const config = await readLinuxConfig(env);
      return config[linuxConfigField(service)] ?? null;
    },
    write: async (service, _account, value) => {
      const field = linuxConfigField(service);
      await updateLinuxConfig(env, (config) => ({ ...config, [field]: value }));
    },
    promptWrite: async (service, _account) => {
      const value = await promptSecret();
      if (!value) throw new Error("secretary token 不能为空");
      const field = linuxConfigField(service);
      await updateLinuxConfig(env, (config) => ({ ...config, [field]: value }));
    },
    delete: async () => deleteLinuxConfig(env),
  };
}

async function resolveSetting(
  deps: ClientDeps,
  envName: string,
  service: string,
): Promise<{ value: string; source: SettingSource } | null> {
  // Read platform storage even when an environment value exists: malformed or
  // unsafe on-disk configuration must never be hidden by an override.
  const fromStored = (await deps.keychain.read(service, KEYCHAIN_ACCOUNT))?.trim();
  const fromEnv = deps.env[envName]?.trim();
  if (fromEnv) return { value: fromEnv, source: "env" };
  if (fromStored) return { value: fromStored, source: deps.platform === "linux" ? "file" : "keychain" };
  return null;
}

export function normalizeBrokerUrl(raw: string): string {
  const value = raw.trim().replace(/\/+$/, "");
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error("broker URL 无效（需要 http(s):// URL）");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("broker URL 无效（需要 http(s):// URL）");
  }
  return value;
}

async function resolveConfig(deps: ClientDeps): Promise<BrokerConfig> {
  const url = await resolveSetting(deps, URL_ENV, URL_SERVICE);
  if (!url) throw new Error(`尚未配置 secretary broker 地址；运行 secretary auth set-url <url> 或设置 ${URL_ENV} 环境变量`);
  const token = await resolveSetting(deps, TOKEN_ENV, TOKEN_SERVICE);
  if (!token) throw new Error(`尚未配置 secretary token；运行 secretary auth import 或设置 ${TOKEN_ENV} 环境变量`);
  if (token.value.length > 8192 || /[\u0000-\u001f\u007f]/.test(token.value)) {
    throw new Error("secretary token 无效");
  }
  const clientId = await resolveSetting(deps, CLIENT_ENV, CLIENT_SERVICE);
  return {
    url: normalizeBrokerUrl(url.value),
    token: token.value,
    clientId: clientId?.value || undefined,
  };
}

// ---------------------------------------------------------------------------
// HTTP: one authenticated JSON request. The broker may flush leading whitespace
// heartbeat bytes before the JSON body — trim before parsing.

async function readTextLimited(response: Response): Promise<string> {
  const declared = Number(response.headers.get("content-length") || 0);
  if (declared > MAX_RESPONSE_BYTES) throw new Error("secretary 响应超过安全限制");
  if (!response.body) return "";
  // Enforce the cap while streaming: never buffer an oversized body first.
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_RESPONSE_BYTES) {
        await reader.cancel().catch(() => undefined);
        throw new Error("secretary 响应超过安全限制");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(bytes);
}

function timeoutError(): Error {
  return Object.assign(new Error("secretary 请求超时"), { name: "TimeoutError" });
}

async function brokerJson(
  deps: ClientDeps,
  token: string,
  url: URL,
  init: {
    method: string;
    body?: unknown;
    timeoutMs: number;
    /** When set, the deadline for reading the (long-polled) body is derived
     * from the response headers once they arrive — so the client deadline
     * always exceeds the server's configured approval timeout. */
    bodyTimeoutMsFromResponse?: (response: Response) => number;
    signal?: AbortSignal;
    onNetworkError?: (error: unknown) => Error;
  },
): Promise<unknown> {
  const controller = new AbortController();
  let timer = setTimeout(() => controller.abort(timeoutError()), init.timeoutMs);
  let response: Response;
  let text: string;
  try {
    try {
      response = await deps.fetch(url, {
        method: init.method,
        redirect: "error",
        headers: {
          Authorization: `Bearer ${token}`,
          ...(init.body === undefined ? {} : { "Content-Type": "application/json" }),
        },
        body: init.body === undefined ? undefined : JSON.stringify(init.body),
        signal: init.signal
          ? AbortSignal.any([controller.signal, init.signal])
          : controller.signal,
      });
    } catch (error) {
      // A cert failure gets rewritten with the host and remedy. Any other network
      // failure goes through the caller's wrapper (exec fails closed: no resend).
      if (isTlsCertError(error)) throw describeTlsCertError(url.host, error);
      throw init.onNetworkError ? init.onNetworkError(error) : error;
    }
    if (init.bodyTimeoutMsFromResponse) {
      clearTimeout(timer);
      timer = setTimeout(() => controller.abort(timeoutError()), init.bodyTimeoutMsFromResponse(response));
    }
    try {
      text = await readTextLimited(response);
    } catch (error) {
      throw init.onNetworkError ? init.onNetworkError(error) : error;
    }
  } finally {
    clearTimeout(timer);
  }
  if (!response.ok) {
    let detail = "";
    try {
      const parsed = JSON.parse(text.trim()) as { error?: unknown };
      if (parsed && typeof parsed.error === "string") detail = `：${parsed.error.slice(0, 500)}`;
    } catch {
      // Non-JSON error body: report the status alone.
    }
    throw new Error(`secretary 请求失败：HTTP ${response.status}${detail}`);
  }
  return parseJson(text.trim(), "secretary");
}

// ---------------------------------------------------------------------------
// Execution Context (exec_context) collection: script inspection, TOCTOU-free
// stdin buffering, caller identity inference, and git integrity context.

const STDIN_SHELL_BINARIES = new Set(["sh", "bash", "zsh", "dash", "ksh", "fish"]);
const SCRIPT_INTERPRETER_BINARIES = new Set([
  "sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh",
  "python", "python3", "node", "bun", "deno", "perl", "ruby", "php",
]);
const SECRET_FILE_BASENAME = /^\.env(\.|$)|\.pem$|\.key$|\.p12$|\.pfx$|id_rsa|id_ed25519|credentials\.json$/i;
const CONTROL_CHARS_INLINE = /[\u0000-\u001f\u007f]/g;
const PREVIEW_CONTROL_CHARS = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g;

function sanitizeShortField(value: string | undefined, maxLen: number): string | undefined {
  if (!value) return undefined;
  const cleaned = value.trim().replace(CONTROL_CHARS_INLINE, " ").trim();
  if (!cleaned) return undefined;
  return cleaned.slice(0, maxLen);
}

function unwrapEnvArgv(argv: string[]): string[] | null {
  let parts = argv;
  while (parts.length > 1 && (parts[0].split("/").pop() || "") === "env") {
    let index = 1;
    let optionsDone = false;
    while (index < parts.length && !optionsDone) {
      const part = parts[index];
      if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(part)) {
        index++;
      } else if (part === "--") {
        index++;
        optionsDone = true;
      } else if (part === "-i" || part === "--ignore-environment" || part === "-0" || part === "--null") {
        index++;
      } else if (part === "-u" || part === "-C") {
        index += 2;
      } else if (part.startsWith("--unset=") || part.startsWith("--chdir=")) {
        index++;
      } else if (part.startsWith("-")) {
        return null;
      } else {
        break;
      }
    }
    if (index >= parts.length) return [];
    parts = parts.slice(index);
  }
  return parts;
}

function optionClusterHas(flag: string, letters: string): boolean {
  return /^-[A-Za-z0-9]+$/.test(flag) && [...flag.slice(1)].some((letter) => letters.includes(letter));
}

/**
 * Mirrors server/src/requests.ts `isStdinCodeCommand`: returns true when the
 * invocation executes code from stdin (`python3 -`, `bash -s`, `sh`, `node -`,
 * etc.) so the CLI can buffer stdin BEFORE requesting approval and feed the
 * exact approved bytes to the child process.
 */
export function isStdinCodeInvocation(argv: string[]): boolean {
  if (!Array.isArray(argv) || argv.length === 0) return false;
  const parts = unwrapEnvArgv(argv);
  if (!parts || parts.length === 0) return false;
  const binary = (parts[0].split("/").pop() || "").toLowerCase();
  const args = parts.slice(1);

  if (STDIN_SHELL_BINARIES.has(binary)) {
    let i = 0;
    while (i < args.length) {
      const arg = args[i];
      if (arg === "--") {
        i++;
        break;
      }
      if (arg === "-") return true;
      if (optionClusterHas(arg, "s")) return true;
      if (arg === "-o" || arg === "+o") {
        i += 2;
        continue;
      }
      if (arg === "-c" || optionClusterHas(arg, "c")) return false;
      if (arg.startsWith("-") || arg.startsWith("+")) {
        i++;
        continue;
      }
      return false;
    }
    if (i < args.length) return args[i] === "-";
    return true;
  }

  if (binary === "python" || binary === "python3") {
    const valueFlags = new Set(["-W", "-X", "-m", "-c", "--check-hash-based-pycs"]);
    for (let i = 0; i < args.length; i++) {
      const arg = args[i];
      if (arg === "--") return args[i + 1] === "-";
      if (arg === "-") return true;
      if (arg === "-m" || arg === "-c" || optionClusterHas(arg, "cm")) return false;
      if (valueFlags.has(arg)) {
        i++;
        continue;
      }
      if (arg.startsWith("-")) continue;
      return false;
    }
    return false;
  }

  if (binary === "node" || binary === "bun" || binary === "deno") {
    const valueFlags = new Set([
      "-r", "--require", "--import", "--loader", "--conditions", "-C",
      "--env-file", "--preload", "--config", "-c", "--eval", "-e", "--print", "-p",
    ]);
    let start = 0;
    if ((binary === "bun" || binary === "deno") && args[0] === "run") start = 1;
    for (let i = start; i < args.length; i++) {
      const arg = args[i];
      if (arg === "--") return args[i + 1] === "-";
      if (arg === "-") return true;
      if (valueFlags.has(arg)) {
        i++;
        continue;
      }
      if (arg.startsWith("-")) continue;
      return false;
    }
    return false;
  }

  if (binary === "perl" || binary === "ruby" || binary === "php") {
    const valueFlags = binary === "perl"
      ? new Set(["-I", "-M", "-m", "-e", "-E", "-x", "-C"])
      : binary === "ruby"
        ? new Set(["-I", "-r", "-C", "-E", "-e", "-K", "-F"])
        : new Set(["-c", "-d", "-B", "-R", "-F", "-E", "-r", "-z"]);
    for (let i = 0; i < args.length; i++) {
      const arg = args[i];
      if (arg === "--") return args[i + 1] === "-";
      if (arg === "-") return true;
      if (binary === "php" && arg === "-f") return args[i + 1] === "-";
      if (valueFlags.has(arg)) {
        i++;
        continue;
      }
      if (arg.startsWith("-")) continue;
      return false;
    }
    return false;
  }

  return false;
}

/**
 * Extract the local script path from `command_argv`, unwrapping leading `env`
 * wrappers. Handles both direct script paths (`./scripts/foo.py`, `/tmp/q.sh`)
 * and interpreter + script path (`python3 foo.py`, `bash /tmp/a.sh`, `bun run a.ts`).
 */
export function extractScriptCandidate(argv: string[]): string | undefined {
  const parts = unwrapEnvArgv(argv);
  if (!parts || parts.length === 0) return undefined;
  const cmd = parts[0];
  const binary = (cmd.split("/").pop() || "").toLowerCase();

  if (SCRIPT_INTERPRETER_BINARIES.has(binary)) {
    const args = parts.slice(1);
    if (STDIN_SHELL_BINARIES.has(binary) || binary === "csh" || binary === "tcsh") {
      for (let i = 0; i < args.length; i++) {
        const arg = args[i];
        if (arg === "--") return args[i + 1] && args[i + 1] !== "-" ? args[i + 1] : undefined;
        if (arg === "-") return undefined;
        if (arg === "-c" || optionClusterHas(arg, "cs")) return undefined;
        if (arg === "-o" || arg === "+o") {
          i++;
          continue;
        }
        if (arg.startsWith("-") || arg.startsWith("+")) continue;
        return arg;
      }
      return undefined;
    }
    if (binary === "python" || binary === "python3") {
      const valueFlags = new Set(["-W", "-X", "-m", "-c", "--check-hash-based-pycs"]);
      for (let i = 0; i < args.length; i++) {
        const arg = args[i];
        if (arg === "--") return args[i + 1] && args[i + 1] !== "-" ? args[i + 1] : undefined;
        if (arg === "-") return undefined;
        if (arg === "-m" || arg === "-c" || optionClusterHas(arg, "cm")) return undefined;
        if (valueFlags.has(arg)) {
          i++;
          continue;
        }
        if (arg.startsWith("-")) continue;
        return arg;
      }
      return undefined;
    }
    if (binary === "node" || binary === "bun" || binary === "deno") {
      const valueFlags = new Set([
        "-r", "--require", "--import", "--loader", "--conditions", "-C",
        "--env-file", "--preload", "--config", "-c", "--eval", "-e", "--print", "-p",
      ]);
      let start = 0;
      if ((binary === "bun" || binary === "deno") && args[0] === "run") start = 1;
      for (let i = start; i < args.length; i++) {
        const arg = args[i];
        if (arg === "--") return args[i + 1] && args[i + 1] !== "-" ? args[i + 1] : undefined;
        if (arg === "-") return undefined;
        if (
          arg === "-e" || arg === "-p" || optionClusterHas(arg, "ep") ||
          arg === "--eval" || arg.startsWith("--eval=") ||
          arg === "--print" || arg.startsWith("--print=")
        ) {
          return undefined;
        }
        if (valueFlags.has(arg)) {
          i++;
          continue;
        }
        if (arg.startsWith("-")) continue;
        return arg;
      }
      return undefined;
    }
    if (binary === "perl" || binary === "ruby" || binary === "php") {
      const valueFlags = binary === "perl"
        ? new Set(["-I", "-M", "-m", "-e", "-E", "-x", "-C"])
        : binary === "ruby"
          ? new Set(["-I", "-r", "-C", "-E", "-e", "-K", "-F"])
          : new Set(["-c", "-d", "-B", "-R", "-F", "-E", "-r", "-z"]);
      for (let i = 0; i < args.length; i++) {
        const arg = args[i];
        if (arg === "--") return args[i + 1] && args[i + 1] !== "-" ? args[i + 1] : undefined;
        if (arg === "-") return undefined;
        if (binary === "php" && arg === "-f") {
          return args[i + 1] && args[i + 1] !== "-" ? args[i + 1] : undefined;
        }
        if (
          (binary === "perl" || binary === "ruby") && optionClusterHas(arg, "eE")
        ) return undefined;
        if (binary === "php" && optionClusterHas(arg, "rR")) return undefined;
        if (valueFlags.has(arg)) {
          i++;
          continue;
        }
        if (arg.startsWith("-")) continue;
        return arg;
      }
      return undefined;
    }
  }

  // Direct local script path (contains a slash, e.g. `./scripts/foo.py` or `/tmp/q.sh`).
  if (cmd.includes("/")) return cmd;
  return undefined;
}

function isLikelyBinary(bytes: Uint8Array): boolean {
  const sampleLen = Math.min(bytes.byteLength, 8192);
  for (let i = 0; i < sampleLen; i++) {
    if (bytes[i] === 0) return true;
  }
  return false;
}

function buildTextPreview(bytes: Uint8Array): { preview: string; truncated: boolean } {
  const decoded = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  const sanitized = decoded.replace(PREVIEW_CONTROL_CHARS, " ");
  if (sanitized.length <= EXEC_PREVIEW_MAX_CHARS) {
    return { preview: sanitized, truncated: false };
  }
  return { preview: sanitized.slice(0, EXEC_PREVIEW_MAX_CHARS), truncated: true };
}

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function isPathInside(root: string, target: string): string | null {
  const rel = relative(root, target);
  if (rel === "") return ".";
  if (rel.startsWith("..") || isAbsolute(rel)) return null;
  return rel;
}

export async function inspectScriptFile(
  argv: string[],
  canonicalCwd: string,
  gitInfo: GitInfo | undefined,
  deps: Pick<ClientDeps, "realpath" | "stat" | "readFileBytes">,
): Promise<ExecScriptContext | undefined> {
  const candidate = extractScriptCandidate(argv);
  if (!candidate) return undefined;
  const fullPath = isAbsolute(candidate) ? candidate : resolvePath(canonicalCwd, candidate);
  let resolved: string;
  try {
    resolved = await deps.realpath(fullPath);
  } catch {
    return undefined;
  }
  const base = basename(resolved);
  if (SECRET_FILE_BASENAME.test(base)) return undefined;

  let info;
  try {
    info = await deps.stat(resolved);
  } catch {
    return undefined;
  }
  if (!info.isFile()) return undefined;
  if (info.size > EXEC_SCRIPT_MAX_BYTES) return undefined;

  let bytes: Uint8Array;
  try {
    bytes = deps.readFileBytes ? await deps.readFileBytes(resolved) : new Uint8Array(await readFile(resolved));
  } catch {
    return undefined;
  }
  if (bytes.byteLength > EXEC_SCRIPT_MAX_BYTES) return undefined;
  if (isLikelyBinary(bytes)) return undefined;

  let gitStatus: ScriptGitStatus = "unknown";
  if (gitInfo) {
    const rel = isPathInside(gitInfo.toplevel, resolved);
    if (rel === null) {
      gitStatus = "outside_repo";
    } else {
      try {
        gitStatus = gitInfo.fileStatus(rel);
      } catch {
        gitStatus = "unknown";
      }
    }
  }

  const { preview, truncated } = buildTextPreview(bytes);
  const safePath = sanitizeShortField(candidate, EXEC_PATH_MAX_LENGTH);
  const safeResolved = sanitizeShortField(resolved, EXEC_PATH_MAX_LENGTH);
  if (!safePath || !safeResolved) return undefined;

  return {
    path: safePath,
    resolved_path: safeResolved,
    sha256: sha256Hex(bytes),
    bytes: bytes.byteLength,
    preview,
    truncated,
    git_status: gitStatus,
  };
}

export function collectCallerContext(
  env: Record<string, string | undefined>,
  canonicalCwd: string,
  parentProcess?: () => string | undefined,
): { caller?: ExecCallerContext; agent: string } {
  const caller: ExecCallerContext = {};

  let hermesProfile = sanitizeShortField(env.HERMES_PROFILE, EXEC_CALLER_FIELD_MAX);
  if (!hermesProfile && env.HERMES_HOME) {
    const match = env.HERMES_HOME.match(/(?:^|\/)profiles\/([^/]+)\/?$/);
    if (match) hermesProfile = sanitizeShortField(match[1], EXEC_CALLER_FIELD_MAX);
  }
  if (hermesProfile) caller.hermes_profile = hermesProfile;

  const cotreeTree = sanitizeShortField(env.COTREE_TREE, EXEC_CALLER_FIELD_MAX);
  if (cotreeTree) caller.cotree_tree = cotreeTree;

  const cotreeRunId = sanitizeShortField(env.COTREE_RUN_ID, EXEC_CALLER_FIELD_MAX);
  if (cotreeRunId) caller.cotree_run_id = cotreeRunId;

  let orcaBot = sanitizeShortField(env.ORCA_BOT, EXEC_CALLER_FIELD_MAX);
  if (!orcaBot) {
    const orcaMatch = canonicalCwd.match(/(?:^|\/)(?:\.orca\/bots|orca-bots)\/([^/]+)(?:\/|$)/);
    if (orcaMatch) orcaBot = sanitizeShortField(orcaMatch[1], EXEC_CALLER_FIELD_MAX);
  }
  if (orcaBot) caller.orca_bot = orcaBot;

  let parent: string | undefined;
  try {
    parent = sanitizeShortField(parentProcess?.(), EXEC_CALLER_FIELD_MAX);
  } catch {
    parent = undefined;
  }
  if (parent) caller.parent_process = parent;

  // Derive a more informative top-level `agent` while preserving backward compatibility.
  let agent = "code-agent";
  if (caller.hermes_profile) {
    agent = `hermes:${caller.hermes_profile}`;
  } else if (caller.cotree_tree) {
    agent = `cotree:${basename(caller.cotree_tree)}`;
  } else if (caller.orca_bot) {
    agent = `orca:${caller.orca_bot}`;
  } else if (caller.parent_process) {
    const lower = caller.parent_process.toLowerCase();
    if (lower.includes("claude")) agent = "claude";
    else if (lower.includes("codex")) agent = "codex";
    else if (lower.includes("hermes")) agent = "hermes";
    else if (lower.includes("cotree")) agent = "cotree";
  }

  return {
    caller: Object.keys(caller).length > 0 ? caller : undefined,
    agent: agent.slice(0, EXEC_CALLER_FIELD_MAX),
  };
}

export function buildGitContext(gitInfo: GitInfo | undefined, canonicalCwd: string): ExecGitContext | undefined {
  if (!gitInfo) return undefined;
  const branch = sanitizeShortField(gitInfo.branch, EXEC_GIT_BRANCH_MAX);
  const commit = sanitizeShortField(gitInfo.commit, EXEC_GIT_COMMIT_MAX);
  if (!branch || !commit || !/^[0-9a-f]{7,64}$/i.test(commit)) return undefined;
  const rel = isPathInside(gitInfo.toplevel, canonicalCwd) ?? ".";
  const repoRelCwd = sanitizeShortField(rel, EXEC_PATH_MAX_LENGTH) ?? ".";
  return {
    branch,
    commit,
    dirty: Boolean(gitInfo.dirty),
    repo_rel_cwd: repoRelCwd,
  };
}

async function readStdinBytesLimited(maxBytes: number): Promise<Uint8Array> {
  const reader = Bun.stdin.stream().getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw new Error(`标准输入代码超过上限（${maxBytes} 字节），已拒绝执行`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

function collectDefaultGitInfo(cwd: string): GitInfo | undefined {
  const runGit = (args: string[], targetCwd = cwd): string | undefined => {
    const result = Bun.spawnSync(["/usr/bin/git", "-C", targetCwd, ...args], {
      env: minimalSecurityEnv(),
      stdout: "pipe",
      stderr: "ignore",
    });
    return result.exitCode === 0 ? result.stdout.toString().trim() : undefined;
  };
  const rawToplevel = runGit(["rev-parse", "--show-toplevel"]);
  if (!rawToplevel) return undefined;
  let toplevel = rawToplevel;
  try { toplevel = realpathSync(rawToplevel); } catch { /* keep raw */ }
  const commit = runGit(["rev-parse", "HEAD"], toplevel);
  if (!commit) return undefined;
  const branch = runGit(["rev-parse", "--abbrev-ref", "HEAD"], toplevel) || "HEAD";
  const diffResult = Bun.spawnSync(["/usr/bin/git", "-C", toplevel, "diff", "--quiet", "HEAD"], {
    env: minimalSecurityEnv(),
    stdout: "ignore",
    stderr: "ignore",
  });
  const dirty = diffResult.exitCode !== 0;

  return {
    toplevel,
    branch,
    commit,
    dirty,
    fileStatus: (repoRelPath: string): ScriptGitStatus => {
      const tracked = Bun.spawnSync(
        ["/usr/bin/git", "-C", toplevel, "ls-files", "--error-unmatch", "--", repoRelPath],
        { env: minimalSecurityEnv(), stdout: "ignore", stderr: "ignore" },
      );
      if (tracked.exitCode !== 0) return "untracked";
      const statusRes = Bun.spawnSync(
        ["/usr/bin/git", "-C", toplevel, "status", "--porcelain", "--", repoRelPath],
        { env: minimalSecurityEnv(), stdout: "pipe", stderr: "ignore" },
      );
      if (statusRes.exitCode !== 0) return "unknown";
      return statusRes.stdout.toString().trim().length === 0 ? "tracked_clean" : "tracked_dirty";
    },
  };
}

const KNOWN_CALLER_NAMES = ["hermes", "claude", "codex", "cotree", "orca"];
const WRAPPER_PROCESS_NAMES = new Set(["sh", "bash", "zsh", "dash", "env", "secretary", "secretary-core"]);

function detectDefaultParentProcess(): string | undefined {
  try {
    let pid = process.ppid;
    let firstComm: string | undefined;
    for (let depth = 0; depth < 6 && pid > 1; depth++) {
      const res = Bun.spawnSync(["/bin/ps", "-o", "ppid=,comm=", "-p", String(pid)], {
        env: minimalSecurityEnv(),
        stdout: "pipe",
        stderr: "ignore",
      });
      if (res.exitCode !== 0) break;
      const line = res.stdout.toString().trim();
      const match = line.match(/^(\d+)\s+(.+)$/);
      if (!match) break;
      const nextPpid = Number(match[1]);
      const comm = basename(match[2].trim());
      if (!firstComm && comm && !WRAPPER_PROCESS_NAMES.has(comm)) firstComm = comm;
      const lower = comm.toLowerCase();
      if (KNOWN_CALLER_NAMES.some((name) => lower.includes(name))) {
        return comm;
      }
      if (!Number.isFinite(nextPpid) || nextPpid === pid) break;
      pid = nextPpid;
    }
    return firstComm;
  } catch {
    return undefined;
  }
}

// ---------------------------------------------------------------------------

/** Collision-resistant identity for a local path (no remote, or a path remote). */
function localRepoIdentity(path: string): string {
  const local = `local:${path}`;
  return local.length <= 200 ? local : `local:sha256:${createHash("sha256").update(path).digest("hex")}`;
}

export function normalizeRepoIdentity(remote: string | undefined, cwd: string): string {
  const value = remote?.trim().replace(/\/+$/, "").replace(/\.git$/, "");
  // No origin remote: two unrelated directories sharing a basename must not
  // share Grant keys, so the canonical absolute path is the identity.
  if (!value) return localRepoIdentity(cwd);
  if (value.includes("://")) {
    try {
      const url = new URL(value);
      // file:// remotes are local paths in disguise.
      if (url.protocol === "file:") return localRepoIdentity(decodeURIComponent(url.pathname) || cwd);
      const path = url.pathname.replace(/^\/+/, "");
      // url.host (not hostname) keeps a non-default port: host:8443/x and
      // host/x are different remotes.
      return path ? `${url.host}/${path}` : url.host;
    } catch {
      return localRepoIdentity(resolvePath(cwd, value));
    }
  }
  // Local-path remotes — relative (../remote.git) or absolute — resolve
  // against the caller's cwd so unrelated checkouts never share an identity.
  if (value.startsWith("/") || value.startsWith(".") || !value.includes(":")) {
    return localRepoIdentity(resolvePath(cwd, value));
  }
  const scp = value.match(/^([^@]+@)?([^:]+):(.+)$/);
  if (scp) return `${scp[2]}/${scp[3]}`;
  return localRepoIdentity(resolvePath(cwd, value));
}

export function commandEnvironment(
  source: Record<string, string | undefined>,
  credentials: Record<string, string>,
  cwd: string,
): Record<string, string> {
  const result: Record<string, string> = {};
  for (const [name, value] of Object.entries(source)) {
    if (typeof value === "string" && !isReservedEnv(name) && name !== "PWD" && name !== "OLDPWD") result[name] = value;
  }
  for (const name of ["HOME", "USER", "LOGNAME", "SHELL", "TMPDIR"] as const) {
    if (source[name]) result[name] = source[name];
  }
  result.PATH = source.SENV_TARGET_PATH || "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
  result.PWD = cwd;
  for (const [name, value] of Object.entries(credentials)) result[name] = value;
  return result;
}

async function validateApprovalResult(
  value: unknown,
  bindings: Binding[],
  now: number,
  privateKey: CryptoKey,
  requestId: string,
): Promise<ApprovalResult & { credentials: Record<string, string> }> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("secretary 审批结果无效");
  const result = value as ApprovalResult;
  if (result.approved !== true) {
    throw new Error(result.denied_reason === "timeout" ? "审批超时" : "审批被拒绝");
  }
  const expected = bindings.map((binding) => binding.env).sort();
  const credentials = result.credential_envelope
    ? await decryptCredentialEnvelope(result.credential_envelope, privateKey, requestId)
    : undefined;
  if (!credentials || typeof credentials !== "object" || Array.isArray(credentials) ||
    JSON.stringify(Object.keys(credentials).sort()) !== JSON.stringify(expected) ||
    Object.values(credentials).some((value) => typeof value !== "string" || value.length === 0 || value.length > 65_536)) {
    throw new Error("secretary 未返回本次申请的完整凭证");
  }
  // Permanent is exactly the 0 sentinel; it is never a timestamp. Finite
  // TTLs keep the old >0 / <=30 days + 10 min clock-skew envelope.
  if (result.ttl === "permanent") {
    if (result.expires_at !== 0 || !result.lease_id) {
      throw new Error("secretary 返回的永久授权无效");
    }
  } else {
    const expiry = typeof result.expires_at === "string" ? Date.parse(result.expires_at) : NaN;
    // 最长档位是 30 天；多给 10 分钟容忍时钟偏移。
    if (!Number.isFinite(expiry) || expiry <= now || expiry > now + 30 * 24 * 60 * 60 * 1000 + 10 * 60 * 1000 || !result.lease_id) {
      throw new Error("secretary 返回的授权有效期无效");
    }
  }
  return { ...result, credentials };
}

function formatCatalog(catalog: CatalogResponse): string {
  const headers = ["NAME", "FIELDS", "DESCRIPTION", "HOW_TO_GET", "CREATED_AT"];
  const rows = catalog.items.map((item) => [
    item.name,
    item.fields.join(","),
    item.description || "-",
    item.how_to_get || "-",
    item.created_at || "-",
  ]
    .map((value) => value.replace(/[\u0000-\u001f\u007f]/g, " ")));
  const widths = headers.map((header, index) => Math.max(header.length, ...rows.map((row) => row[index].length)));
  return [headers, ...rows].map((row) => row.map((cell, index) => cell.padEnd(widths[index])).join("  ").trimEnd()).join("\n") + "\n";
}

function configStorageLabel(deps: ClientDeps): string {
  return deps.platform === "linux" ? "Linux XDG 配置文件" : "macOS Keychain";
}

async function runAuth(invocation: Extract<ParsedInvocation, { action: "auth" }>, deps: ClientDeps): Promise<void> {
  const storage = configStorageLabel(deps);
  switch (invocation.authAction) {
    case "import": {
      await deps.keychain.promptWrite(TOKEN_SERVICE, KEYCHAIN_ACCOUNT);
      deps.stdout(`secretary token 已保存到 ${storage}。\n`);
      return;
    }
    case "set-url": {
      const url = normalizeBrokerUrl(invocation.value ?? "");
      await deps.keychain.write(URL_SERVICE, KEYCHAIN_ACCOUNT, url);
      deps.stdout(`secretary broker 地址已保存到 ${storage}：${url}\n`);
      return;
    }
    case "set-client-id": {
      const id = (invocation.value ?? "").trim();
      if (!id || id.length > 200 || /[\u0000-\u001f\u007f]/.test(id)) throw new Error("client-id 无效");
      await deps.keychain.write(CLIENT_SERVICE, KEYCHAIN_ACCOUNT, id);
      deps.stdout(`secretary client-id 已保存到 ${storage}。\n`);
      return;
    }
    case "status": {
      // Reports presence and source only — the token value itself never prints.
      const settings: Array<[string, string, string]> = [
        ["broker URL", URL_ENV, URL_SERVICE],
        ["token", TOKEN_ENV, TOKEN_SERVICE],
        ["client-id", CLIENT_ENV, CLIENT_SERVICE],
      ];
      const lines: string[] = [];
      for (const [label, envName, service] of settings) {
        const setting = await resolveSetting(deps, envName, service);
        const source = setting?.source === "env"
          ? `环境变量 ${envName}`
          : setting?.source === "file" ? "Linux XDG 配置文件" : "Keychain";
        lines.push(setting
          ? `${label}：已配置（来源：${source}）`
          : `${label}：未配置`);
      }
      deps.stdout(lines.join("\n") + "\n");
      return;
    }
    case "delete": {
      if (deps.platform === "linux") {
        await deps.keychain.delete(URL_SERVICE, KEYCHAIN_ACCOUNT);
      } else {
        for (const service of [URL_SERVICE, TOKEN_SERVICE, CLIENT_SERVICE]) {
          await deps.keychain.delete(service, KEYCHAIN_ACCOUNT);
        }
      }
      deps.stdout(`secretary 配置已从 ${storage} 删除。\n`);
      return;
    }
  }
}

export type WriteResponse =
  | { status: "applied"; operation: string; item: string; detail: string }
  | { status: "unchanged"; operation: string; item: string; detail: string }
  | { status: "pending_entry"; entry_path: string; expires_at: string; fields: string[] }
  | { status: "rejected"; reason: "denied" | "timeout" };

/** Inline values arrive as one JSON object on stdin — one shape for one and for
 * many, so the agent never has to decide which form to use. */
export function parseStdinValues(raw: string, expected: string[]): Record<string, string> {
  const trimmed = raw.trim();
  if (!trimmed) throw new Error(`需要从标准输入读取字段值 JSON：{"${expected[0]}":"…"}`);
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw new Error("标准输入不是合法 JSON（应为 {\"字段名\":\"值\"} 对象）");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("标准输入应为 JSON 对象：{\"字段名\":\"值\"}");
  }
  const record = parsed as Record<string, unknown>;
  const values: Record<string, string> = {};
  for (const name of expected) {
    const value = record[name];
    if (typeof value !== "string" || value.length === 0) throw new Error(`标准输入缺少字段值：${name}`);
    if (value.length > 65_536) throw new Error(`字段值过长：${name}`);
    // Assignment would invoke Object.prototype.__proto__'s setter instead of
    // creating an own property for that otherwise-valid field name.
    Object.defineProperty(values, name, {
      value,
      enumerable: true,
      configurable: true,
      writable: true,
    });
  }
  const extra = Object.keys(record).filter((key) => !expected.includes(key));
  // Fail closed rather than silently dropping: an unexpected key usually means
  // a `--field` was forgotten, and quietly ignoring it would write half an item.
  if (extra.length) throw new Error(`标准输入包含未声明的字段：${extra.join("、")}（需要对应的 --field NAME=@stdin）`);
  return values;
}

export function parseWriteResponse(value: unknown): WriteResponse {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("secretary 返回结构无效");
  const body = value as Record<string, unknown>;
  const status = body.status;
  if (status === "applied" || status === "unchanged") {
    if (typeof body.detail !== "string" || typeof body.item !== "string" || typeof body.operation !== "string") {
      throw new Error("secretary 返回结构无效");
    }
    const common = { operation: body.operation, item: body.item, detail: body.detail };
    return status === "applied" ? { status: "applied", ...common } : { status: "unchanged", ...common };
  }
  if (status === "pending_entry") {
    const path = body.entry_path;
    const fields = body.fields;
    if (typeof path !== "string" || !path.startsWith("/entry/") || path.length > 400) {
      throw new Error("secretary 返回的录入链接无效");
    }
    if (typeof body.expires_at !== "string" || !Array.isArray(fields) || fields.some((f) => typeof f !== "string")) {
      throw new Error("secretary 返回结构无效");
    }
    return { status, entry_path: path, expires_at: body.expires_at, fields: fields as string[] };
  }
  if (status === "rejected" && (body.reason === "denied" || body.reason === "timeout")) {
    return { status, reason: body.reason };
  }
  throw new Error("secretary 返回结构无效");
}

async function runWrite(
  invocation: Extract<ParsedInvocation, { action: "write" }>,
  config: BrokerConfig,
  canonicalCwd: string,
  deps: ClientDeps,
): Promise<number> {
  const requestId = deps.randomUUID().toLowerCase();
  if (!UUID.test(requestId)) throw new Error("无法生成安全 request id");
  const inlineNames = invocation.fields.filter((field) => field.source === "inline").map((field) => field.name);
  const values = inlineNames.length ? parseStdinValues(await deps.readStdin(), inlineNames) : undefined;

  const { agent } = collectCallerContext(deps.env, canonicalCwd, deps.parentProcess);
  const body = {
    request_id: requestId,
    operation: invocation.operation,
    item: invocation.item,
    reason: invocation.reason,
    repo: normalizeRepoIdentity(deps.gitRemote(canonicalCwd), canonicalCwd),
    host: deps.hostname().slice(0, 200),
    user: deps.username().slice(0, 200),
    agent,
    ...(invocation.description !== undefined ? { description: invocation.description } : {}),
    ...(invocation.howToGet !== undefined ? { how_to_get: invocation.howToGet } : {}),
    ...(invocation.rename !== undefined ? { rename: invocation.rename } : {}),
    ...(invocation.fields.length ? { fields: invocation.fields } : {}),
    ...(values ? { values } : {}),
    ...(invocation.removeField !== undefined ? { field: invocation.removeField } : {}),
    ...(config.clientId ? { client_id: config.clientId } : {}),
  };
  if (JSON.stringify(body).length > MAX_REQUEST_BODY_BYTES) throw new Error("请求体过大");

  deps.stderr("正在向 secretary 提交 vault 写入申请…");
  let interrupted = false;
  const operationAbort = new AbortController();
  const removeInterruptHandler = deps.onInterrupt?.(() => {
    interrupted = true;
    operationAbort.abort();
  }) ?? (() => {});
  let raw: unknown;
  try {
    raw = await brokerJson(deps, config.token, new URL(`${config.url}/v1/writes`), {
      method: "POST",
      body,
      timeoutMs: HEADER_TIMEOUT_MS,
      bodyTimeoutMsFromResponse: () => APPROVAL_WAIT_MS,
      signal: operationAbort.signal,
      // Never resend: the write may already have landed, and a blind retry of a
      // Create would be refused as a name collision anyway (ADR-0005).
      onNetworkError: (error) => {
        if (interrupted) return new Error("已中断等待审批");
        const message = error instanceof Error ? error.message : String(error);
        // A write has no fast path to re-run into: the vault changes at the
        // moment of approval, server-side. So the honest answer is "unknown",
        // and `list` is how the caller finds out.
        if (error instanceof Error && error.name === "TimeoutError") {
          return Object.assign(
            new Error(
              `Owner 尚未批准这次写入（request_id=${requestId}）。审批卡片已推送，仍然有效。\n` +
              `vault 目前未改动。等本人批准后，用 secretary list "${invocation.item}" 确认结果——不要重发这条申请。`,
            ),
            { exitCode: EXIT_PENDING_APPROVAL },
          );
        }
        return new Error(
          `与 secretary 的连接失败或在请求发出后中断（request_id=${requestId}）；不会自动重发。` +
          `请先用 secretary list "${invocation.item}" 确认写入是否已经生效：${message}`,
        );
      },
    });
  } finally {
    removeInterruptHandler();
  }
  if (raw && typeof raw === "object" && !Array.isArray(raw) && typeof (raw as { error?: unknown }).error === "string") {
    throw new Error(`secretary 服务端错误：${String((raw as { error: string }).error).slice(0, 500)}`);
  }

  const result = parseWriteResponse(raw);
  if (result.status === "applied") {
    deps.stdout(`${result.detail}\n`);
    return 0;
  }
  if (result.status === "unchanged") {
    deps.stdout(`${result.detail}（vault 已经是目标状态，未做改动）\n`);
    return 0;
  }
  if (result.status === "pending_entry") {
    // The link is the capability (ADR-0004): show it to the human once, do not
    // write it anywhere, and do not act as if the write has happened.
    deps.stdout(
      `需要 Owner 本人填写以下字段：${result.fields.join("、")}\n` +
      `录入链接（一次性，${result.expires_at} 前有效）：\n` +
      `${config.url}${result.entry_path}\n` +
      `尚未写入 vault。请把链接交给本人，填完后再继续。\n`,
    );
    return 0;
  }
  deps.stderr(result.reason === "denied" ? "写入被拒绝，vault 未改动。" : "审批超时，vault 未改动。");
  return 1;
}

function formatEnvView(env: Record<string, unknown>): string {
  const caps = Array.isArray(env.capabilities)
    ? (env.capabilities as Array<{ name: string; status: string; expires_at?: string }>)
        .map((c) => `${c.name}(${c.status}${c.expires_at ? `, 到期 ${c.expires_at}` : ""})`)
        .join(", ")
    : "";
  const lines = [
    `env_id: ${String(env.env_id ?? "")}`,
    `status: ${String(env.status ?? "")}`,
    `pod: ${String(env.pod_name ?? "")}`,
    ...(env.expires_at ? [`expires_at: ${String(env.expires_at)}`] : []),
    `capabilities: ${caps || "无"}`,
    ...(env.close_reason ? [`close_reason: ${String(env.close_reason)}`] : []),
  ];
  return `${lines.join("\n")}\n`;
}

async function runEnv(
  invocation: Extract<ParsedInvocation, { action: "env" }>,
  config: BrokerConfig,
  canonicalCwd: string,
  deps: ClientDeps,
): Promise<number> {
  if (invocation.envAction === "caps") {
    const res = (await brokerJson(deps, config.token, new URL(`${config.url}/v1/envs/capabilities`), {
      method: "GET",
      timeoutMs: CATALOG_TIMEOUT_MS,
    })) as { capabilities?: Array<{ name: string; kind: string; description?: string; max_ttl_s?: number }> };
    const caps = res.capabilities ?? [];
    if (invocation.json) {
      deps.stdout(`${JSON.stringify(caps, null, 2)}\n`);
      return 0;
    }
    if (caps.length === 0) {
      deps.stdout("服务端未配置任何环境能力。\n");
      return 0;
    }
    for (const c of caps) {
      deps.stdout(`${c.name}\t[${c.kind}]${c.description ? `\t${c.description}` : ""}\n`);
    }
    return 0;
  }

  if (invocation.envAction === "list") {
    const res = (await brokerJson(deps, config.token, new URL(`${config.url}/v1/envs`), {
      method: "GET",
      timeoutMs: CATALOG_TIMEOUT_MS,
    })) as { envs?: Array<Record<string, unknown>> };
    const envs = res.envs ?? [];
    if (invocation.json) {
      deps.stdout(`${JSON.stringify(envs, null, 2)}\n`);
      return 0;
    }
    if (envs.length === 0) {
      deps.stdout("暂无临时环境记录。\n");
      return 0;
    }
    for (const e of envs) {
      const active = Array.isArray(e.capabilities)
        ? (e.capabilities as Array<{ name: string; status: string }>)
            .filter((c) => c.status === "active")
            .map((c) => c.name)
            .join(",")
        : "";
      deps.stdout(`${String(e.env_id)}\t${String(e.status)}\t${String(e.expires_at ?? "-")}\t${active || "-"}\n`);
    }
    return 0;
  }

  if (invocation.envAction === "status") {
    const res = (await brokerJson(
      deps,
      config.token,
      new URL(`${config.url}/v1/envs/${encodeURIComponent(invocation.envId)}`),
      { method: "GET", timeoutMs: CATALOG_TIMEOUT_MS },
    )) as { env: Record<string, unknown> };
    deps.stdout(invocation.json ? `${JSON.stringify(res.env, null, 2)}\n` : formatEnvView(res.env));
    return 0;
  }

  if (invocation.envAction === "close") {
    const res = (await brokerJson(
      deps,
      config.token,
      new URL(`${config.url}/v1/envs/${encodeURIComponent(invocation.envId)}`),
      { method: "DELETE", timeoutMs: CATALOG_TIMEOUT_MS },
    )) as { env: Record<string, unknown> };
    deps.stdout(invocation.json ? `${JSON.stringify(res.env, null, 2)}\n` : formatEnvView(res.env));
    return 0;
  }

  if (invocation.envAction === "exec") {
    const timeoutS = invocation.timeoutS ?? 120;
    const res = (await brokerJson(
      deps,
      config.token,
      new URL(`${config.url}/v1/envs/${encodeURIComponent(invocation.envId)}/exec`),
      {
        method: "POST",
        body: {
          command: invocation.command,
          ...(invocation.remoteCwd ? { cwd: invocation.remoteCwd } : {}),
          timeout_s: timeoutS,
        },
        timeoutMs: (timeoutS + 30) * 1000,
      },
    )) as { exit_code: number; stdout?: string; stderr?: string };
    if (res.stdout) deps.stdout(res.stdout);
    if (res.stderr) deps.stderr(res.stderr.replace(/\n$/, ""));
    return typeof res.exit_code === "number" ? res.exit_code : 1;
  }

  // open / grant: blocking approval long-poll with ADR-0006 bounded wait.
  const repo = normalizeRepoIdentity(deps.gitRemote(canonicalCwd), canonicalCwd);
  const { agent } = collectCallerContext(deps.env, canonicalCwd, deps.parentProcess);
  const isOpen = invocation.envAction === "open";
  const url = isOpen
    ? new URL(`${config.url}/v1/envs`)
    : new URL(`${config.url}/v1/envs/${encodeURIComponent(invocation.envId)}/grant`);
  const body = isOpen
    ? {
        capabilities: invocation.capabilities,
        ...(invocation.ttl ? { ttl: invocation.ttl } : {}),
        reason: invocation.reason,
        repo,
        host: deps.hostname().slice(0, 200),
        user: deps.username().slice(0, 200),
        ...(agent ? { agent } : {}),
      }
    : {
        capabilities: invocation.capabilities,
        ...(invocation.ttl ? { ttl: invocation.ttl } : {}),
        reason: invocation.reason,
      };

  deps.stderr(isOpen
    ? "正在申请创建临时高权限环境（已推 Telegram 审批）…"
    : `正在向环境 ${invocation.envId} 申请热追加能力（已推 Telegram 审批）…`);

  let advertisedEnvId: string | undefined = isOpen ? undefined : invocation.envId;
  let timedOut = false;
  let result: { status?: string; env?: Record<string, unknown>; error?: string };
  try {
    result = (await brokerJson(deps, config.token, url, {
      method: "POST",
      body,
      timeoutMs: HEADER_TIMEOUT_MS,
      bodyTimeoutMsFromResponse: (response) => {
        const hdr = response.headers.get("X-Secretary-Env-Id");
        if (hdr) advertisedEnvId = hdr;
        return APPROVAL_WAIT_MS;
      },
      onNetworkError: (error) => {
        if (error instanceof Error && (error.name === "TimeoutError" || error.name === "AbortError")) {
          timedOut = true;
          return new Error("等待审批超时");
        }
        return error instanceof Error ? error : new Error(String(error));
      },
    })) as { status?: string; env?: Record<string, unknown>; error?: string };
  } catch (error) {
    if (timedOut) {
      const hint = advertisedEnvId
        ? `审批卡仍在 Telegram 有效，请等 Owner 批准后查看：approved-secret env status ${advertisedEnvId}`
        : "审批卡仍在 Telegram 有效，请等 Owner 批准后通过 approved-secret env list 查看状态";
      deps.stderr(`尚未批准（${hint}）`);
      return EXIT_PENDING_APPROVAL;
    }
    throw error;
  }

  if (result.status === "ready" || result.status === "granted") {
    if (result.env) {
      deps.stdout(invocation.json ? `${JSON.stringify(result.env, null, 2)}\n` : formatEnvView(result.env));
    }
    return 0;
  }
  if (result.status === "denied") {
    deps.stderr("审批已拒绝");
    return 1;
  }
  if (result.status === "timeout") {
    deps.stderr("审批超时未处理，已自动取消");
    return 1;
  }
  deps.stderr(`临时环境操作失败：${result.error ?? result.status ?? "未知错误"}`);
  return 1;
}

export async function main(args: string[], deps: ClientDeps = defaultDeps): Promise<number> {
  let invocation: ParsedInvocation;
  try {
    invocation = parseInvocation(args);
  } catch (error) {
    deps.stderr(error instanceof Error ? error.message : String(error));
    return 2;
  }

  try {
    if (invocation.action === "version") {
      deps.stdout(`${VERSION}\n`);
      return 0;
    }
    if (invocation.action === "auth") {
      await runAuth(invocation, deps);
      return 0;
    }

    const canonicalCwd = await deps.realpath(invocation.cwd);
    if (!(await deps.stat(canonicalCwd)).isDirectory()) throw new Error("调用目录不是目录");
    const config = await resolveConfig(deps);

    if (invocation.action === "list") {
      const url = new URL(`${config.url}/v1/catalog`);
      if (invocation.query) url.searchParams.set("query", invocation.query);
      const catalog = parseCatalogResponse(await brokerJson(deps, config.token, url, {
        method: "GET",
        timeoutMs: CATALOG_TIMEOUT_MS,
      }));
      deps.stdout(invocation.json ? `${JSON.stringify(catalog, null, 2)}\n` : formatCatalog(catalog));
      return 0;
    }

    if (invocation.action === "write") {
      return await runWrite(invocation, config, canonicalCwd, deps);
    }

    if (invocation.action === "env") {
      return await runEnv(invocation, config, canonicalCwd, deps);
    }

    // exec: exactly ONE blocking POST carries request + approval + credentials.
    // The request_id is the idempotency key and the envelope AAD binding.
    const requestId = deps.randomUUID().toLowerCase();
    if (!UUID.test(requestId)) throw new Error("无法生成安全 request id");
    const clientKeys = await generateClientKeyExchange();
    const repo = normalizeRepoIdentity(deps.gitRemote(canonicalCwd), canonicalCwd);
    const allBindings = invocation.items.flatMap((item) => item.bindings);

    // Collect execution context (caller, git, script snapshot, and TOCTOU-free stdin code).
    const { caller, agent } = collectCallerContext(deps.env, canonicalCwd, deps.parentProcess);
    let gitInfo: GitInfo | undefined;
    try {
      gitInfo = deps.gitInfo?.(canonicalCwd);
    } catch {
      gitInfo = undefined;
    }
    const gitContext = buildGitContext(gitInfo, canonicalCwd);

    let bufferedStdin: Uint8Array | undefined;
    let stdinCodeContext: ExecStdinCodeContext | undefined;
    if (isStdinCodeInvocation(invocation.command)) {
      const isTty = deps.stdinIsTTY ? deps.stdinIsTTY() : Boolean(process.stdin.isTTY);
      if (!isTty) {
        const readBytes = deps.readStdinBytes ?? readStdinBytesLimited;
        const raw = await readBytes(EXEC_STDIN_CODE_MAX_BYTES);
        if (raw.byteLength > EXEC_STDIN_CODE_MAX_BYTES) {
          throw new Error(`标准输入代码超过上限（${EXEC_STDIN_CODE_MAX_BYTES} 字节），已拒绝执行`);
        }
        bufferedStdin = raw;
        const { preview, truncated } = buildTextPreview(raw);
        stdinCodeContext = {
          sha256: sha256Hex(raw),
          bytes: raw.byteLength,
          preview,
          truncated,
        };
      }
    }

    const scriptContext = stdinCodeContext
      ? undefined
      : await inspectScriptFile(invocation.command, canonicalCwd, gitInfo, deps);

    const execContext: ExecContext = {};
    const boundedCwd = sanitizeShortField(canonicalCwd, EXEC_PATH_MAX_LENGTH);
    if (boundedCwd) execContext.cwd = boundedCwd;
    if (scriptContext) execContext.script = scriptContext;
    if (stdinCodeContext) execContext.stdin_code = stdinCodeContext;
    if (caller) execContext.caller = caller;
    if (gitContext) execContext.git = gitContext;

    const body = {
      request_id: requestId,
      reason: invocation.reason,
      repo,
      host: deps.hostname().slice(0, 200),
      user: deps.username().slice(0, 200),
      agent,
      // 完整 argv 上审批卡片：审批人看得见到底要跑什么，服务端也据此识别内联 shell。
      // 密钥永远不在 argv 里——它只由本进程注入子进程环境。
      command_argv: invocation.command,
      items: invocation.items.map((item) => ({ name: item.itemName, bindings: item.bindings })),
      client_public_key_jwk: clientKeys.publicKeyJwk,
      ...(config.clientId ? { client_id: config.clientId } : {}),
      ...(Object.keys(execContext).length > 0 ? { exec_context: execContext } : {}),
    };

    // 这一行在请求发出**之前**打印，而此时还不知道服务端会不会命中已有授权。
    // 所以措辞必须对两种结果都成立——写死「正在等待审批」会在静默复用时
    // 把人白白支使到手机上去看一条根本没发出的通知。
    // P2-9: the broker caps request bodies at 256 KiB; fail locally with a
    // clear message instead of a post-hoc HTTP 413.
    if (JSON.stringify(body).length > MAX_REQUEST_BODY_BYTES) {
      throw new Error("请求体过大（命令 argv 或条目过多）；请缩短命令或拆分请求");
    }

    deps.stderr("正在向 secretary 申请密钥（无有效授权时会推 Telegram 审批）…");
    let interrupted = false;
    const operationAbort = new AbortController();
    const removeInterruptHandler = deps.onInterrupt?.(() => {
      interrupted = true;
      operationAbort.abort();
    }) ?? (() => {});
    let result: unknown;
    try {
      result = await brokerJson(deps, config.token, new URL(`${config.url}/v1/requests`), {
        method: "POST",
        body,
        // Headers must arrive quickly; the body wait is this client's own
        // bounded window, NOT the broker's (ADR-0006). Outwaiting the broker
        // would mean outwaiting the agent harness that spawned us, and a
        // harness-killed command reports nothing at all.
        timeoutMs: HEADER_TIMEOUT_MS,
        bodyTimeoutMsFromResponse: () => APPROVAL_WAIT_MS,
        signal: operationAbort.signal,
        // Fail closed, never resend: the request may already have reached the
        // broker (an identical resend would be idempotent server-side via
        // request_id, but this client deliberately does not retry).
        onNetworkError: (error) => {
          if (interrupted) return new Error("已中断等待审批");
          const message = error instanceof Error ? error.message : String(error);
          if (error instanceof Error && error.name === "TimeoutError") {
            // Not a failure: we stopped waiting, the Request did not stop
            // existing. Approving mints the Grant, so the re-run is a fast path.
            return Object.assign(
              new Error(
                `Owner 尚未批准这次申请（request_id=${requestId}）。审批卡片已推送，仍然有效。\n` +
                `未取得任何密钥。等本人批准后重跑同一条命令即可——命中授权会秒过，不要重新提交申请。`,
              ),
              { exitCode: EXIT_PENDING_APPROVAL },
            );
          }
          // Deliberately not called a timeout: it means the opposite of one.
          // The Request may well have been approved and the Grant already
          // minted; re-running is how you find out, and it is cheap.
          return new Error(
            `无法确认本次审批结果（request_id=${requestId}）：与 secretary 的连接中断，可能已经批准。\n` +
            `直接重跑同一条命令即可——若已获授权会走 fast path 秒过：${message}`,
          );
        },
      });
    } finally {
      removeInterruptHandler();
    }
    // A long-polled 200 can carry an in-band {error} (vault outage, unknown
    // item, encryption failure) — surface the real cause, never misreport it
    // as an approval denial.
    if (result && typeof result === "object" && !Array.isArray(result) &&
      typeof (result as { error?: unknown }).error === "string") {
      throw new Error(`secretary 服务端错误：${String((result as { error: string }).error).slice(0, 500)}`);
    }
    const approved = await validateApprovalResult(
      result, allBindings, deps.now(), clientKeys.privateKey, requestId,
    );
    // Say which path this was: an agent that never sees the difference cannot
    // learn that "no Telegram card appeared" is a normal, common outcome.
    // A permanent Grant has no date to show; say so instead of printing "0".
    const validUntil = approved.ttl === "permanent" ? "永久" : approved.expires_at;
    deps.stderr(approved.grant_reused
      ? `本次命中已有授权，未打扰 Owner（到期：${validUntil}）。\n`
      : `本次经 Owner 审批通过，授权有效期至 ${validUntil}。\n`);
    return await deps.spawn(
      invocation.command,
      canonicalCwd,
      commandEnvironment(deps.env, approved.credentials, canonicalCwd),
      bufferedStdin,
    );
  } catch (error) {
    deps.stderr(error instanceof Error ? error.message : String(error));
    return exitCodeFor(error);
  }
}

/** "Not answered yet" is not a failure and must not look like one. */
function exitCodeFor(error: unknown): number {
  const code = (error as { exitCode?: unknown })?.exitCode;
  return typeof code === "number" ? code : 1;
}

// ---------------------------------------------------------------------------
// Default (real) dependencies.

// Minimal env for /usr/bin/security and git: computed from the real runtime
// identity, never hardcoded to a specific user.
function minimalSecurityEnv(): Record<string, string> {
  const info = (() => {
    try {
      return userInfo();
    } catch {
      return { homedir: "/", username: "unknown" };
    }
  })();
  const home = process.env.HOME || info.homedir;
  const user = process.env.USER || info.username;
  return {
    HOME: home,
    USER: user,
    LOGNAME: process.env.LOGNAME || user,
    PATH: "/usr/bin:/bin:/usr/sbin:/sbin",
    LANG: "C.UTF-8",
  };
}

const darwinKeychain: Keychain = {
  read: async (service, account) => {
    const child = Bun.spawn(["/usr/bin/security", "find-generic-password", "-w", "-s", service, "-a", account], {
      env: minimalSecurityEnv(), stdin: "ignore", stdout: "pipe", stderr: "ignore",
    });
    const output = await new Response(child.stdout).text();
    return await child.exited === 0 ? output.trim() : null;
  },
  write: async (service, account, value) => {
    const child = Bun.spawn([
      "/usr/bin/security", "add-generic-password", "-U", "-s", service, "-a", account,
      "-l", service, "-w",
    ], { env: minimalSecurityEnv(), stdin: "pipe", stdout: "ignore", stderr: "ignore" });
    // `security ... -w` prompts twice when the value is omitted from argv.
    // Supplying both lines over stdin keeps even bootstrap values out of ps output.
    child.stdin.write(`${value}\n${value}\n`);
    child.stdin.end();
    if (await child.exited !== 0) throw new Error("无法写入 macOS Keychain");
  },
  promptWrite: async (service, account) => {
    const child = Bun.spawn([
      "/usr/bin/security", "add-generic-password", "-U", "-s", service, "-a", account,
      "-l", service, "-w",
    ], { env: minimalSecurityEnv(), stdin: "inherit", stdout: "inherit", stderr: "inherit" });
    if (await child.exited !== 0) throw new Error("无法写入 macOS Keychain");
    const verify = Bun.spawn([
      "/usr/bin/security", "find-generic-password", "-w", "-s", service, "-a", account,
    ], { env: minimalSecurityEnv(), stdin: "ignore", stdout: "pipe", stderr: "ignore" });
    const value = (await new Response(verify.stdout).text()).trim();
    if (await verify.exited !== 0 || !value) throw new Error("Keychain 未保存 token，请重新输入并确认两次");
  },
  delete: async (service, account) => {
    const child = Bun.spawn(["/usr/bin/security", "delete-generic-password", "-s", service, "-a", account], {
      env: minimalSecurityEnv(), stdin: "ignore", stdout: "ignore", stderr: "ignore",
    });
    const exit = await child.exited;
    if (exit !== 0 && exit !== 44) throw new Error("无法删除 macOS Keychain 项");
  },
};

async function promptHiddenSecret(): Promise<string> {
  if (!process.stdin.isTTY) throw new Error("auth import 需要交互式终端；token 不接受命令行参数");
  const disableEcho = Bun.spawn(["/bin/stty", "-echo"], {
    stdin: "inherit", stdout: "ignore", stderr: "ignore",
  });
  if (await disableEcho.exited !== 0) throw new Error("无法关闭终端回显，拒绝读取 token");

  let echoDisabled = true;
  let restoringEcho = false;
  const restoreEcho = async (): Promise<void> => {
    if (!echoDisabled || restoringEcho) return;
    restoringEcho = true;
    const enableEcho = Bun.spawn(["/bin/stty", "echo"], {
      stdin: "inherit", stdout: "ignore", stderr: "ignore",
    });
    await enableEcho.exited;
    echoDisabled = false;
  };
  const interrupt = (signal: "SIGINT" | "SIGTERM"): void => {
    void restoreEcho().finally(() => {
      process.off("SIGINT", onInterrupt);
      process.off("SIGTERM", onTerminate);
      process.kill(process.pid, signal);
    });
  };
  const onInterrupt = (): void => interrupt("SIGINT");
  const onTerminate = (): void => interrupt("SIGTERM");
  process.once("SIGINT", onInterrupt);
  process.once("SIGTERM", onTerminate);
  const input = createInterface({ input: process.stdin, output: process.stderr, terminal: false });
  try {
    process.stderr.write("请输入 secretary token：");
    const first = await input.question("");
    process.stderr.write("\n请再次输入 secretary token：");
    const second = await input.question("");
    process.stderr.write("\n");
    if (first !== second) throw new Error("两次输入的 token 不一致，未保存");
    if (!first) throw new Error("secretary token 不能为空");
    return first;
  } finally {
    input.close();
    process.off("SIGINT", onInterrupt);
    process.off("SIGTERM", onTerminate);
    await restoreEcho();
  }
}

const KEYCHAIN_UNAVAILABLE = "当前平台没有 secretary 配置存储；请使用支持的平台或 SECRETARY_* 环境变量";
const unavailableKeychain: Keychain = {
  read: async () => null,
  write: async () => { throw new Error(KEYCHAIN_UNAVAILABLE); },
  promptWrite: async () => { throw new Error(KEYCHAIN_UNAVAILABLE); },
  delete: async () => { throw new Error(KEYCHAIN_UNAVAILABLE); },
};

export const defaultKeychain: Keychain = process.platform === "darwin"
  ? darwinKeychain
  : process.platform === "linux" ? createLinuxConfigStore() : unavailableKeychain;

export const defaultDeps: ClientDeps = {
  env: process.env,
  fetch,
  keychain: defaultKeychain,
  platform: process.platform === "darwin" || process.platform === "linux" ? process.platform : "unsupported",
  realpath,
  stat,
  now: Date.now,
  randomUUID: () => crypto.randomUUID(),
  hostname,
  username: () => userInfo().username,
  gitRemote: (cwd) => {
    const result = Bun.spawnSync(["/usr/bin/git", "-C", cwd, "remote", "get-url", "origin"], {
      env: minimalSecurityEnv(), stdout: "pipe", stderr: "ignore",
    });
    return result.exitCode === 0 ? result.stdout.toString().trim() : undefined;
  },
  gitInfo: collectDefaultGitInfo,
  parentProcess: detectDefaultParentProcess,
  stdinIsTTY: () => Boolean(process.stdin.isTTY),
  readStdinBytes: readStdinBytesLimited,
  readFileBytes: async (path) => new Uint8Array(await readFile(path)),
  spawn: async (argv, cwd, env, stdinData) => {
    if (stdinData !== undefined) {
      const child = Bun.spawn(argv, { cwd, env, stdin: "pipe", stdout: "inherit", stderr: "inherit" });
      child.stdin.write(stdinData);
      child.stdin.end();
      return await child.exited;
    }
    const child = Bun.spawn(argv, { cwd, env, stdin: "inherit", stdout: "inherit", stderr: "inherit" });
    return await child.exited;
  },
  stdout: (message) => process.stdout.write(message),
  stderr: (message) => process.stderr.write(`${message}\n`),
  readStdin: () => Bun.stdin.text(),
  promptSecret: promptHiddenSecret,
  onInterrupt: (handler) => {
    process.once("SIGINT", handler);
    process.once("SIGTERM", handler);
    return () => {
      process.off("SIGINT", handler);
      process.off("SIGTERM", handler);
    };
  },
};

if (import.meta.main) process.exit(await main(process.argv.slice(2)));
