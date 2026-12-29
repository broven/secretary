// SQLite persistence for ephemeral capability-mounted environments.
// Stores lifecycle metadata, granted capability windows, and command audit
// logs. Never persists vault plaintext, issued tokens, or SSH certificates.

import type { Database } from "bun:sqlite";
import type {
  CapabilitySpec,
  EnvAuditRecord,
  EnvCapGrantRecord,
  EnvCapStatus,
  EnvRecord,
  EnvStatus,
  EnvView,
} from "./types.ts";

type EnvRow = {
  env_id: string;
  client_id: string;
  client_name: string;
  repo: string;
  host: string;
  user: string;
  agent: string | null;
  pod_name: string;
  daemon_token: string | null;
  ssh_public_key: string | null;
  status: EnvStatus;
  reason: string;
  decided_by: string | null;
  created_at: number;
  approved_at: number | null;
  expires_at: number | null;
  last_activity_at: number;
  closed_at: number | null;
  close_reason: string | null;
};

type CapRow = {
  id: number;
  env_id: string;
  cap_name: string;
  cap_kind: CapabilitySpec["kind"];
  status: EnvCapStatus;
  granted_at: number;
  expires_at: number;
  revoked_at: number | null;
  decided_by: string | null;
};

function iso(ms: number): string {
  return new Date(ms).toISOString();
}

function rowToEnv(row: EnvRow): EnvRecord {
  return {
    env_id: row.env_id,
    client_id: row.client_id,
    client_name: row.client_name,
    repo: row.repo,
    host: row.host,
    user: row.user,
    agent: row.agent ?? undefined,
    pod_name: row.pod_name,
    daemon_token: row.daemon_token ?? undefined,
    ssh_public_key: row.ssh_public_key ?? undefined,
    status: row.status,
    reason: row.reason,
    decided_by: row.decided_by ?? undefined,
    created_at: iso(row.created_at),
    approved_at: row.approved_at !== null ? iso(row.approved_at) : undefined,
    expires_at: row.expires_at !== null ? iso(row.expires_at) : undefined,
    last_activity_at: iso(row.last_activity_at),
    closed_at: row.closed_at !== null ? iso(row.closed_at) : undefined,
    close_reason: row.close_reason ?? undefined,
  };
}

function rowToCap(row: CapRow): EnvCapGrantRecord {
  return {
    id: row.id,
    env_id: row.env_id,
    cap_name: row.cap_name,
    cap_kind: row.cap_kind,
    status: row.status,
    granted_at: iso(row.granted_at),
    expires_at: iso(row.expires_at),
    revoked_at: row.revoked_at !== null ? iso(row.revoked_at) : undefined,
    decided_by: row.decided_by ?? undefined,
  };
}

export class EnvStore {
  private readonly db: Database;
  private readonly now: () => number;

  constructor(db: Database, now: () => number = Date.now) {
    this.db = db;
    this.now = now;
    this.migrate();
  }

  private migrate(): void {
    this.db.run(`
      CREATE TABLE IF NOT EXISTS ephemeral_envs (
        env_id TEXT PRIMARY KEY,
        client_id TEXT NOT NULL,
        client_name TEXT NOT NULL,
        repo TEXT NOT NULL,
        host TEXT NOT NULL,
        user TEXT NOT NULL,
        agent TEXT,
        pod_name TEXT NOT NULL,
        daemon_token TEXT,
        ssh_public_key TEXT,
        status TEXT NOT NULL,
        reason TEXT NOT NULL,
        decided_by TEXT,
        created_at INTEGER NOT NULL,
        approved_at INTEGER,
        expires_at INTEGER,
        last_activity_at INTEGER NOT NULL,
        closed_at INTEGER,
        close_reason TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_ephemeral_envs_status ON ephemeral_envs (status);
      CREATE INDEX IF NOT EXISTS idx_ephemeral_envs_client ON ephemeral_envs (client_id, created_at);

      CREATE TABLE IF NOT EXISTS ephemeral_env_caps (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        env_id TEXT NOT NULL,
        cap_name TEXT NOT NULL,
        cap_kind TEXT NOT NULL,
        status TEXT NOT NULL,
        granted_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        revoked_at INTEGER,
        decided_by TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_ephemeral_env_caps_env ON ephemeral_env_caps (env_id, status);

      CREATE TABLE IF NOT EXISTS ephemeral_env_audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        env_id TEXT NOT NULL,
        client_id TEXT NOT NULL,
        command_json TEXT NOT NULL,
        cwd TEXT,
        exit_code INTEGER NOT NULL,
        duration_ms INTEGER NOT NULL,
        created_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_ephemeral_env_audit_env ON ephemeral_env_audit (env_id, created_at);
    `);
  }

  createPending(input: {
    env_id: string;
    client_id: string;
    client_name: string;
    repo: string;
    host: string;
    user: string;
    agent?: string;
    pod_name: string;
    reason: string;
  }): EnvRecord {
    const ts = this.now();
    this.db.run(
      `INSERT INTO ephemeral_envs (
        env_id, client_id, client_name, repo, host, user, agent,
        pod_name, status, reason, created_at, last_activity_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)`,
      [
        input.env_id,
        input.client_id,
        input.client_name,
        input.repo,
        input.host,
        input.user,
        input.agent ?? null,
        input.pod_name,
        input.reason,
        ts,
        ts,
      ],
    );
    return this.get(input.env_id)!;
  }

  markProvisioning(envId: string, daemonToken: string, expiresAtMs: number, decidedBy?: string): void {
    const ts = this.now();
    this.db.run(
      `UPDATE ephemeral_envs
       SET status = 'provisioning', daemon_token = ?, approved_at = ?, expires_at = ?,
           decided_by = ?, last_activity_at = ?
       WHERE env_id = ?`,
      [daemonToken, ts, expiresAtMs, decidedBy ?? null, ts, envId],
    );
  }

  markRunning(envId: string, sshPublicKey: string): void {
    const ts = this.now();
    this.db.run(
      `UPDATE ephemeral_envs
       SET status = 'running', ssh_public_key = ?, last_activity_at = ?
       WHERE env_id = ?`,
      [sshPublicKey, ts, envId],
    );
  }

  extendExpiry(envId: string, candidateExpiresAtMs: number): void {
    this.db.run(
      `UPDATE ephemeral_envs
       SET expires_at = CASE WHEN expires_at IS NULL OR expires_at < ? THEN ? ELSE expires_at END
       WHERE env_id = ?`,
      [candidateExpiresAtMs, candidateExpiresAtMs, envId],
    );
  }

  touchActivity(envId: string): void {
    this.db.run(`UPDATE ephemeral_envs SET last_activity_at = ? WHERE env_id = ?`, [this.now(), envId]);
  }

  markTerminal(envId: string, status: "closed" | "failed" | "denied", reason: string): void {
    const ts = this.now();
    this.db.run(
      `UPDATE ephemeral_envs
       SET status = ?, daemon_token = NULL, closed_at = ?, close_reason = ?
       WHERE env_id = ?`,
      [status, ts, reason, envId],
    );
    this.db.run(
      `UPDATE ephemeral_env_caps
       SET status = CASE WHEN status = 'active' THEN 'revoked' ELSE status END,
           revoked_at = COALESCE(revoked_at, ?)
       WHERE env_id = ?`,
      [ts, envId],
    );
  }

  get(envId: string): EnvRecord | null {
    const row = this.db
      .query<EnvRow, [string]>(`SELECT * FROM ephemeral_envs WHERE env_id = ?`)
      .get(envId);
    return row ? rowToEnv(row) : null;
  }

  listForClient(clientId: string, limit = 20): EnvRecord[] {
    const rows = this.db
      .query<EnvRow, [string, number]>(
        `SELECT * FROM ephemeral_envs WHERE client_id = ? ORDER BY created_at DESC LIMIT ?`,
      )
      .all(clientId, limit);
    return rows.map(rowToEnv);
  }

  listLive(): EnvRecord[] {
    const rows = this.db
      .query<EnvRow, []>(
        `SELECT * FROM ephemeral_envs WHERE status IN ('provisioning', 'running') ORDER BY created_at DESC`,
      )
      .all();
    return rows.map(rowToEnv);
  }

  upsertCapGrant(input: {
    env_id: string;
    cap_name: string;
    cap_kind: CapabilitySpec["kind"];
    expires_at_ms: number;
    decided_by?: string;
  }): EnvCapGrantRecord {
    const ts = this.now();
    // Mark any prior active row for the same (env_id, cap_name) superseded so
    // there is at most one active grant row per capability per env.
    this.db.run(
      `UPDATE ephemeral_env_caps
       SET status = 'expired', revoked_at = ?
       WHERE env_id = ? AND cap_name = ? AND status = 'active'`,
      [ts, input.env_id, input.cap_name],
    );
    this.db.run(
      `INSERT INTO ephemeral_env_caps (env_id, cap_name, cap_kind, status, granted_at, expires_at, decided_by)
       VALUES (?, ?, ?, 'active', ?, ?, ?)`,
      [input.env_id, input.cap_name, input.cap_kind, ts, input.expires_at_ms, input.decided_by ?? null],
    );
    const row = this.db
      .query<CapRow, [string, string]>(
        `SELECT * FROM ephemeral_env_caps WHERE env_id = ? AND cap_name = ? AND status = 'active' ORDER BY id DESC LIMIT 1`,
      )
      .get(input.env_id, input.cap_name);
    return rowToCap(row!);
  }

  listCaps(envId: string, onlyActive = false): EnvCapGrantRecord[] {
    const rows = onlyActive
      ? this.db
          .query<CapRow, [string]>(
            `SELECT * FROM ephemeral_env_caps WHERE env_id = ? AND status = 'active' ORDER BY id ASC`,
          )
          .all(envId)
      : this.db
          .query<CapRow, [string]>(
            `SELECT * FROM ephemeral_env_caps WHERE env_id = ? ORDER BY id ASC`,
          )
          .all(envId);
    return rows.map(rowToCap);
  }

  markCapEnded(envId: string, capName: string, status: "revoked" | "expired"): number {
    const result = this.db.run(
      `UPDATE ephemeral_env_caps
       SET status = ?, revoked_at = ?
       WHERE env_id = ? AND cap_name = ? AND status = 'active'`,
      [status, this.now(), envId, capName],
    );
    return result.changes;
  }

  findExpiredActiveCaps(nowMs: number = this.now()): EnvCapGrantRecord[] {
    const rows = this.db
      .query<CapRow, [number]>(
        `SELECT c.* FROM ephemeral_env_caps c
         JOIN ephemeral_envs e ON e.env_id = c.env_id
         WHERE c.status = 'active' AND e.status = 'running' AND c.expires_at <= ?`,
      )
      .all(nowMs);
    return rows.map(rowToCap);
  }

  recordAudit(input: {
    env_id: string;
    client_id: string;
    command: string[];
    cwd?: string;
    exit_code: number;
    duration_ms: number;
  }): void {
    this.db.run(
      `INSERT INTO ephemeral_env_audit (env_id, client_id, command_json, cwd, exit_code, duration_ms, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [
        input.env_id,
        input.client_id,
        JSON.stringify(input.command),
        input.cwd ?? null,
        input.exit_code,
        input.duration_ms,
        this.now(),
      ],
    );
  }

  listAudit(envId: string, limit = 50): EnvAuditRecord[] {
    const rows = this.db
      .query<
        {
          id: number;
          env_id: string;
          client_id: string;
          command_json: string;
          cwd: string | null;
          exit_code: number;
          duration_ms: number;
          created_at: number;
        },
        [string, number]
      >(
        `SELECT * FROM ephemeral_env_audit WHERE env_id = ? ORDER BY id DESC LIMIT ?`,
      )
      .all(envId, limit);
    return rows.map((r) => ({
      id: r.id,
      env_id: r.env_id,
      client_id: r.client_id,
      command: JSON.parse(r.command_json) as string[],
      cwd: r.cwd ?? undefined,
      exit_code: r.exit_code,
      duration_ms: r.duration_ms,
      created_at: iso(r.created_at),
    }));
  }

  toView(env: EnvRecord): EnvView {
    const caps = this.listCaps(env.env_id, false);
    return {
      env_id: env.env_id,
      status: env.status,
      client_name: env.client_name,
      repo: env.repo,
      pod_name: env.pod_name,
      reason: env.reason,
      created_at: env.created_at,
      approved_at: env.approved_at,
      expires_at: env.expires_at,
      last_activity_at: env.last_activity_at,
      closed_at: env.closed_at,
      close_reason: env.close_reason,
      capabilities: caps.map((c) => ({
        name: c.cap_name,
        kind: c.cap_kind,
        status: c.status,
        granted_at: c.granted_at,
        expires_at: c.expires_at,
      })),
    };
  }
}
