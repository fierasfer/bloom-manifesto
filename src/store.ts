import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
  createHmac,
} from "node:crypto";
import { PGlite } from "@electric-sql/pglite";
import pg from "pg";

export class Notice extends Error {}
export function requireThat(ok: unknown, message: string): asserts ok {
  if (!ok) throw new Notice(message);
}

const schema = `
CREATE SCHEMA IF NOT EXISTS bloom;
REVOKE ALL ON SCHEMA bloom FROM PUBLIC;
CREATE TABLE IF NOT EXISTS bloom.settings(g text primary key, channel text not null, role text not null, reports text not null, last_no integer not null default 0);
CREATE TABLE IF NOT EXISTS bloom.posts(g text,n integer,channel text not null,msg text, secret text, expires timestamptz not null default now()+interval '30 days', primary key(g,n));
CREATE TABLE IF NOT EXISTS bloom.limits(bucket text primary key,until_at timestamptz not null);
CREATE TABLE IF NOT EXISTS bloom.audit(id bigint generated always as identity primary key,g text not null,n integer not null,moderator text not null,reason text not null,at timestamptz not null default now());
CREATE INDEX IF NOT EXISTS bloom_audit_history ON bloom.audit (g,id DESC);
CREATE OR REPLACE FUNCTION bloom.immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'Audit history is append-only'; END $$;
DROP TRIGGER IF EXISTS protect_audit ON bloom.audit;
CREATE TRIGGER protect_audit BEFORE UPDATE OR DELETE OR TRUNCATE ON bloom.audit FOR EACH STATEMENT EXECUTE FUNCTION bloom.immutable();
`;
export async function connect(url?: string, dir = "./data") {
  if (url) {
    const pool = new pg.Pool({
      connectionString: url,
      max: 4,
      connectionTimeoutMillis: 8000,
    });
    pool.on("error", () => console.error("Database connection interrupted"));
    await pool.query(schema);
    return {
      query: async (sql: string, p: unknown[]) =>
        (await pool.query(sql, p)).rows,
      close: () => pool.end(),
    };
  }
  const db = new PGlite(dir);
  await db.exec(schema);
  return {
    query: async (sql: string, p: unknown[]) => (await db.query(sql, p)).rows,
    close: () => db.close(),
  };
}
type DB = Awaited<ReturnType<typeof connect>>;
type Post = { channel: string; msg: string | null; live: boolean };
type Setup = { channel: string; role: string; reports: string };
export const reasons = [
  "Harassment",
  "Threat or safety concern",
  "Private information",
  "Spam or abuse",
];
export function store(db: DB, key: Buffer) {
  requireThat(key.length === 32, "Expected a random 32-byte encryption key");
  const q = async <T>(sql: string, ...params: unknown[]): Promise<T[]> =>
    (await db.query(sql, params)) as T[];
  const one = async <T>(sql: string, ...p: unknown[]) =>
    (await q<T>(sql, ...p))[0] as T | undefined;
  async function config(g: string) {
    const cfg = await one<Setup>(
      "select channel,role,reports from bloom.settings where g=$1",
      g,
    );
    requireThat(cfg, "Ask an administrator to run /setup first.");
    return cfg;
  }
  async function post(g: string, n: number) {
    const row = await one<Post>(
      "select channel,msg,secret is not null and expires>now() as live from bloom.posts where g=$1 and n=$2 and msg is not null",
      g,
      n,
    );
    requireThat(
      row,
      "Check the confession number. Deleted posts are unavailable.",
    );
    return row;
  }
  async function limit(
    g: string,
    user: string,
    action: "report" | "publish" | "check",
  ) {
    const bucket = createHmac("sha256", key)
      .update(`limit:${g}:${user}:${action}`)
      .digest("hex");
    const ok = await one(
      `insert into bloom.limits values($1,now()+interval '1 second' * $2::integer)
on conflict(bucket) do update set until_at=excluded.until_at where bloom.limits.until_at<=now() returning 1`,
      bucket,
      action === "publish" ? 60 : 30,
    );
    requireThat(
      ok,
      `Please wait ${action === "publish" ? 60 : 30} seconds between attempts.`,
    );
  }
  return {
    config,
    post,
    limit,
    setup: (g: string, c: Setup) =>
      q(
        `insert into bloom.settings(g,channel,role,reports) values($1,$2,$3,$4)
on conflict(g) do update set channel=$2,role=$3,reports=$4`,
        g,
        c.channel,
        c.role,
        c.reports,
      ),
    async publish(
      g: string,
      user: string,
      channel: string,
      send: (n: number) => Promise<string>,
      rollback?: (id: string) => Promise<void>,
    ) {
      await limit(g, user, "publish");
      const row = await one<{ n: number }>(
        "update bloom.settings set last_no=last_no+1 where g=$1 and channel=$2 returning last_no as n",
        g,
        channel,
      );
      requireThat(row, "Setup changed. Run /confess again.");
      const { n } = row;
      const iv = randomBytes(12);
      const c = createCipheriv("aes-256-gcm", key, iv);
      c.setAAD(Buffer.from(`${g}:${n}:${channel}`));
      const secret = Buffer.concat([
        iv,
        c.update(user),
        c.final(),
        c.getAuthTag(),
      ]).toString("base64");
      await q(
        "insert into bloom.posts(g,n,channel,secret) values($1,$2,$3,$4)",
        g,
        n,
        channel,
        secret,
      );
      let msg: string | undefined;
      try {
        msg = await send(n);
        requireThat(msg, "Discord did not confirm publication.");
        const saved = await one(
          "update bloom.posts set msg=$3 where g=$1 and n=$2 and msg is null returning n",
          g,
          n,
          msg,
        );
        requireThat(saved, "Could not record the post.");
        return n;
      } catch (err) {
        try {
          if (msg && rollback) await rollback(msg);
        } finally {
          await q("delete from bloom.posts where g=$1 and n=$2", g, n);
        }
        throw err;
      }
    },
    async reveal(
      g: string,
      n: number,
      mod: string,
      reason: string,
      authorize: (
        role: string,
        channel: string,
        receipt?: string,
      ) => Promise<void>,
      announce: (channel: string, id: string) => Promise<string>,
    ) {
      requireThat(reasons.includes(reason), "Choose a valid reason.");
      const { channel, live } = await post(g, n);
      requireThat(live, "The identity has expired or was removed.");
      const { role } = await config(g);
      await authorize(role, channel);
      await limit(g, mod, "check");
      const audit = await one<{ id: string }>(
        "insert into bloom.audit(g,n,moderator,reason) values($1,$2,$3,$4) returning id::text",
        g,
        n,
        mod,
        reason,
      );
      requireThat(
        audit,
        "Could not write the audit entry. No identity was shown.",
      );
      // No ciphertext lookup or decryption until Discord acknowledges the public post.
      const receipt = await announce(channel, audit.id);
      requireThat(
        receipt,
        "Access denied. Discord did not confirm the public notice. Check Send Messages in the original feed.",
      );
      await authorize((await config(g)).role, channel, receipt);
      const row = await one<{ secret: string }>(
        "select secret from bloom.posts where g=$1 and n=$2 and secret is not null and expires>now() and msg is not null and exists (select 1 from bloom.settings where g=$1 and role=$3)",
        g,
        n,
        role,
      );
      requireThat(row, "The identity is no longer available.");
      const data = Buffer.from(row.secret, "base64");
      const d = createDecipheriv("aes-256-gcm", key, data.subarray(0, 12));
      d.setAAD(Buffer.from(`${g}:${n}:${channel}`));
      d.setAuthTag(data.subarray(-16));
      return Buffer.concat([
        d.update(data.subarray(12, -16)),
        d.final(),
      ]).toString();
    },
    audit: (g: string, before?: string) =>
      q<{
        audit_id: string;
        n: number;
        moderator: string;
        reason: string;
        ts: string;
      }>(
        "select id::text as audit_id,n,moderator,reason,floor(extract(epoch from at))::text as ts from bloom.audit where g=$1 and ($2::bigint is null or id<$2) order by id desc limit 10",
        g,
        before ?? null,
      ),
    async eraseIdentity(g: string, n: number) {
      const result = await one(
        "update bloom.posts set secret=null where g=$1 and n=$2 and msg is not null returning n",
        g,
        n,
      );
      requireThat(result, "Confession unavailable.");
    },
    redact: (g: string, n: number) =>
      q(
        "update bloom.posts set secret=null,msg=null where g=$1 and n=$2",
        g,
        n,
      ),
    async clean() {
      await q(
        "update bloom.posts set secret=null where secret is not null and expires<=now()",
      );
      await q(
        "delete from bloom.posts where msg is null and expires<now()+interval '29 days'",
      );
      await q("delete from bloom.limits where until_at<=now()");
    },
  };
}
