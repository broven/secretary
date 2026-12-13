import { describe, expect, test } from "bun:test";
import { loadConfig, parseAllowedUserIds, parseListenAddr, parsePublicBaseUrl, readSecretEnv } from "../src/config.ts";

const BASE_ENV = {
  VAULT_URL: "https://vault.example.com",
  BW_CLIENTID: "user.abc",
  BW_CLIENTSECRET: "secret",
  BW_EMAIL: "svc@example.com",
  BW_PASSWORD: "master",
  TELEGRAM_BOT_TOKEN: "123:token",
  TELEGRAM_CHAT_ID: "42",
  TELEGRAM_ALLOWED_USER_IDS: "42, 43",
};

describe("readSecretEnv", () => {
  test("reads the plain env value verbatim — secrets may contain whitespace", () => {
    expect(readSecretEnv({ TOKEN: "  value with spaces " }, "TOKEN")).toBe("  value with spaces ");
    expect(readSecretEnv({ TOKEN: "value\n" }, "TOKEN")).toBe("value\n");
  });

  test("_FILE variant strips exactly one trailing newline", () => {
    const files: Record<string, string> = {
      "/one": "from-file\n",
      "/crlf": "from-file\r\n",
      "/two": "from-file\n\n",
      "/spaces": " padded ",
      "/none": "from-file",
    };
    const read = (path: string) => files[path];
    expect(readSecretEnv({ TOKEN_FILE: "/one" }, "TOKEN", read)).toBe("from-file");
    expect(readSecretEnv({ TOKEN_FILE: "/crlf" }, "TOKEN", read)).toBe("from-file");
    expect(readSecretEnv({ TOKEN_FILE: "/two" }, "TOKEN", read)).toBe("from-file\n");
    expect(readSecretEnv({ TOKEN_FILE: "/spaces" }, "TOKEN", read)).toBe(" padded ");
    expect(readSecretEnv({ TOKEN_FILE: "/none" }, "TOKEN", read)).toBe("from-file");
  });

  test("rejects both plain and _FILE set at once", () => {
    expect(() => readSecretEnv({ TOKEN: "a", TOKEN_FILE: "/x" }, "TOKEN", () => "b"))
      .toThrow("exactly one");
  });

  test("surfaces unreadable _FILE paths", () => {
    expect(() => readSecretEnv({ TOKEN_FILE: "/missing" }, "TOKEN", () => {
      throw new Error("ENOENT");
    })).toThrow("TOKEN_FILE");
  });

  test("missing env resolves to empty string", () => {
    expect(readSecretEnv({}, "TOKEN")).toBe("");
  });
});

describe("loadConfig", () => {
  test("loads a full telegram config with defaults", () => {
    const config = loadConfig(BASE_ENV);
    expect(config.vault_url).toBe("https://vault.example.com");
    expect(config.telegram_allowed_user_ids).toEqual([42, 43]);
    expect(config.approval_timeout_s).toBe(1500);
    expect(config.sync_max_age_s).toBe(60);
    expect(config.approval_cards).toBe(5);
    expect(config.entry_ttl_s).toBe(1800);
    expect(config.db_path).toBe("/data/secretary.sqlite");
    expect(config.listen_addr).toEqual({ hostname: "0.0.0.0", port: 8787 });
    expect(config.dev_auto_approve).toBe(false);
  });

  test("vault placement is both ids or none: half a placement cannot be applied", () => {
    // Neither set is a legitimate single-account deployment, not an error.
    expect(loadConfig(BASE_ENV).vault_placement).toBeNull();
    expect(loadConfig({ ...BASE_ENV, VAULT_ORG_ID: "", VAULT_COLLECTION_ID: " " }).vault_placement)
      .toBeNull();

    const org = "deda80ce-2610-4efc-9ed3-3d5044ab01a6";
    const collection = "ae29d923-31af-41b3-ab2b-77025f626aca";
    expect(loadConfig({ ...BASE_ENV, VAULT_ORG_ID: org, VAULT_COLLECTION_ID: collection }).vault_placement)
      .toEqual({ organization_id: org, collection_id: collection });

    // One without the other would have to guess, and guessing wrong files new
    // Items where nobody looks.
    expect(() => loadConfig({ ...BASE_ENV, VAULT_ORG_ID: org })).toThrow("together");
    expect(() => loadConfig({ ...BASE_ENV, VAULT_COLLECTION_ID: collection })).toThrow("together");
    expect(() => loadConfig({ ...BASE_ENV, VAULT_ORG_ID: "not-a-uuid", VAULT_COLLECTION_ID: collection }))
      .toThrow("VAULT_ORG_ID");
  });

  test("ENTRY_TTL_S is bounded: a long-lived entry link is a long-lived capability", () => {
    expect(loadConfig({ ...BASE_ENV, ENTRY_TTL_S: "120" }).entry_ttl_s).toBe(120);
    expect(() => loadConfig({ ...BASE_ENV, ENTRY_TTL_S: "1" })).toThrow("ENTRY_TTL_S");
    expect(() => loadConfig({ ...BASE_ENV, ENTRY_TTL_S: "99999" })).toThrow("ENTRY_TTL_S");
  });

  test("requires telegram settings unless dev auto approve is on", () => {
    const { TELEGRAM_BOT_TOKEN: _token, ...withoutToken } = BASE_ENV;
    expect(() => loadConfig(withoutToken)).toThrow("TELEGRAM_BOT_TOKEN");
    const config = loadConfig({ ...withoutToken, SECRETARY_DEV_AUTO_APPROVE: "1" });
    expect(config.dev_auto_approve).toBe(true);
  });

  test("dev auto approve refuses NODE_ENV=production", () => {
    expect(() => loadConfig({
      ...BASE_ENV,
      TELEGRAM_BOT_TOKEN: "",
      SECRETARY_DEV_AUTO_APPROVE: "1",
      NODE_ENV: "production",
    })).toThrow("TELEGRAM_BOT_TOKEN");
  });

  test("webhook approver mode skips telegram settings and validates webhook url/secret", () => {
    const {
      TELEGRAM_BOT_TOKEN: _tok,
      TELEGRAM_CHAT_ID: _chat,
      TELEGRAM_ALLOWED_USER_IDS: _ids,
      ...noTelegram
    } = BASE_ENV;
    const validSecret = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4";

    expect(() => loadConfig({ ...noTelegram, APPROVER_MODE: "unknown" })).toThrow("APPROVER_MODE");
    expect(() => loadConfig({ ...noTelegram, APPROVER_MODE: "webhook" })).toThrow("APPROVER_WEBHOOK_URL");
    expect(() => loadConfig({
      ...noTelegram,
      APPROVER_MODE: "webhook",
      APPROVER_WEBHOOK_URL: "ftp://bad.example/hook",
      APPROVER_WEBHOOK_SECRET: validSecret,
    })).toThrow("APPROVER_WEBHOOK_URL");
    expect(() => loadConfig({
      ...noTelegram,
      APPROVER_MODE: "webhook",
      APPROVER_WEBHOOK_URL: "http://127.0.0.1:8646/webhook",
      APPROVER_WEBHOOK_SECRET: "too-short",
    })).toThrow("openssl rand -hex 32");

    const cfg = loadConfig({
      ...noTelegram,
      APPROVER_MODE: "webhook",
      APPROVER_WEBHOOK_URL: "http://127.0.0.1:8646/webhook",
      APPROVER_WEBHOOK_SECRET: validSecret,
      // Even a dangling TELEGRAM_BOT_TOKEN_FILE is ignored in webhook mode.
      TELEGRAM_BOT_TOKEN_FILE: "/nonexistent/telegram_bot_token",
    });
    expect(cfg.approver_mode).toBe("webhook");
    expect(cfg.approver_webhook_url).toBe("http://127.0.0.1:8646/webhook");
    expect(cfg.approver_webhook_secret).toBe(validSecret);
    expect(cfg.telegram_bot_token).toBe("");
  });

  test("the Repo Grants page is off by default and its public base URL is validated", () => {
    const base = loadConfig(BASE_ENV);
    expect(base.grant_page_token).toBe("");
    expect(base.public_base_url).toBe("");

    // Secrets keep their whitespace verbatim, exactly like the other _FILE envs.
    const longToken = "0123456789abcdef0123456789abcdef";
    expect(loadConfig({ ...BASE_ENV, GRANT_PAGE_TOKEN: ` ${longToken} ` }).grant_page_token)
      .toBe(` ${longToken} `);
    // A short fixed token is a guessable password; fail fast with the fix.
    expect(() => loadConfig({ ...BASE_ENV, GRANT_PAGE_TOKEN: "short" }))
      .toThrow("openssl rand -hex 32");

    // The page is mounted at the root, so only an origin can be linked.
    expect(parsePublicBaseUrl("https://infra.tailaa7c2.ts.net:8787/")).toBe("https://infra.tailaa7c2.ts.net:8787");
    expect(parsePublicBaseUrl("  ")).toBe("");
    expect(() => parsePublicBaseUrl("http://127.0.0.1:8787/base/")).toThrow("origin only");
    expect(() => parsePublicBaseUrl("ftp://x")).toThrow("PUBLIC_BASE_URL");
    expect(() => parsePublicBaseUrl("https://u:p@x.example")).toThrow("PUBLIC_BASE_URL");
    expect(() => parsePublicBaseUrl("https://x.example/?q=1")).toThrow("PUBLIC_BASE_URL");
    expect(() => parsePublicBaseUrl("not a url")).toThrow("PUBLIC_BASE_URL");
  });

  test("vault url must be bare http(s)", () => {
    expect(() => loadConfig({ ...BASE_ENV, VAULT_URL: "ftp://x" })).toThrow("VAULT_URL");
    expect(() => loadConfig({ ...BASE_ENV, VAULT_URL: "https://u:p@x.example" })).toThrow("VAULT_URL");
    expect(loadConfig({ ...BASE_ENV, VAULT_URL: "http://vaultwarden" }).vault_url).toBe("http://vaultwarden");
  });

  test("approval timeout bounds", () => {
    expect(loadConfig({ ...BASE_ENV, APPROVAL_TIMEOUT_S: "60" }).approval_timeout_s).toBe(60);
    expect(() => loadConfig({ ...BASE_ENV, APPROVAL_TIMEOUT_S: "0" })).toThrow("APPROVAL_TIMEOUT_S");
    expect(() => loadConfig({ ...BASE_ENV, APPROVAL_TIMEOUT_S: "3601" })).toThrow("APPROVAL_TIMEOUT_S");
  });

  test("approval card count bounds", () => {
    expect(loadConfig({ ...BASE_ENV, APPROVAL_CARDS: "1" }).approval_cards).toBe(1);
    expect(() => loadConfig({ ...BASE_ENV, APPROVAL_CARDS: "0" })).toThrow("APPROVAL_CARDS");
    expect(() => loadConfig({ ...BASE_ENV, APPROVAL_CARDS: "21" })).toThrow("APPROVAL_CARDS");
  });
});

describe("listen addr / allowed ids", () => {
  test("parses host:port with defaults", () => {
    expect(parseListenAddr("")).toEqual({ hostname: "0.0.0.0", port: 8787 });
    expect(parseListenAddr("127.0.0.1:9000")).toEqual({ hostname: "127.0.0.1", port: 9000 });
    expect(() => parseListenAddr("host:notaport")).toThrow();
  });

  test("parses and dedupes user ids", () => {
    expect(parseAllowedUserIds("1,2, 2 ,3")).toEqual([1, 2, 3]);
    expect(parseAllowedUserIds("")).toEqual([]);
    expect(() => parseAllowedUserIds("1,abc")).toThrow();
  });
});
