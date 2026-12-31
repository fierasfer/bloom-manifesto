import { before, after, test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { connect, store, reasons } from "../src/store.ts";
import { commands, modal } from "../src/commands.ts";
let db: Awaited<ReturnType<typeof connect>>, app: ReturnType<typeof store>;
const cfg = { channel: "feed", role: "mods", reports: "inbox" };
const allow = async () => {};
const sent = async () => "receipt";
const author = "123456789012345678";
const reason = reasons[0];
async function seed(g: string) {
  await app.setup(g, cfg);
  return app.publish(g, author, "feed", sent);
}
before(async () => {
  db = await connect(undefined, "memory://");
  app = store(db, randomBytes(32));
});
after(async () => await db.close());
test("registers seven server commands and a bounded text field", () => {
  assert.equal(commands.length, 7);
  assert.equal(modal("123").toJSON().custom_id, "confess:123");
});
test("server numbering and access are independent", async () => {
  assert.equal(await seed("a"), 1);
  assert.equal(await seed("b"), 1);
  await assert.rejects(app.post("c", 1));
  assert.equal(await app.publish("a", "different", "feed", sent), 2);
});
test("public notice goes to original feed and precedes secret lookup", async () => {
  const n = await seed("switch");
  await app.setup("switch", { ...cfg, channel: "new" });
  const events: string[] = [];
  const query = db.query;
  db.query = async (sql, p) => {
    if (sql.startsWith("select secret from")) events.push("read");
    return query(sql, p);
  };
  try {
    const result = await app.reveal(
      "switch",
      n,
      "mod",
      reason,
      async (role) => {
        assert.equal(role, "mods");
        events.push("authorized");
      },
      async (id) => {
        assert.equal(id, "feed");
        assert.equal((await app.audit("switch"))[0].moderator, "mod");
        events.push("announced");
        return "ok";
      },
    );
    assert.equal(result, author);
    assert.deepEqual(events, ["authorized", "announced", "authorized", "read"]);
    await assert.rejects(
      app.reveal("switch", n, "mod", reason, allow, sent),
      /wait/,
    );
  } finally {
    db.query = query;
  }
});
test("failed or empty notification never reads identity", async () => {
  await seed("failed");
  const query = db.query;
  let reads = 0;
  db.query = async (sql, p) => {
    if (sql.startsWith("select secret from")) reads++;
    return query(sql, p);
  };
  try {
    await assert.rejects(
      app.reveal("failed", 1, "m", reason, allow, async () => {
        throw Error("Discord offline");
      }),
      /offline/,
    );
    await assert.rejects(
      app.reveal("failed", 1, "m2", reason, allow, async () => ""),
      /Access denied/,
    );
    assert.equal(reads, 0);
    assert.equal((await app.audit("failed")).length, 2);
  } finally {
    db.query = query;
  }
});
test("revocation before or during a check denies access", async () => {
  await seed("roles");
  let allowed = false;
  const check = async () => {
    if (!allowed) throw Error("forbidden");
  };
  await assert.rejects(
    app.reveal("roles", 1, "m", reason, check, sent),
    /forbidden/,
  );
  assert.equal((await app.audit("roles")).length, 0);
  allowed = true;
  await assert.rejects(
    app.reveal("roles", 1, "m", reason, check, async () => {
      allowed = false;
      return "ok";
    }),
    /forbidden/,
  );
});
test("expired identity is inaccessible before cleanup and erased after it", async () => {
  await seed("expire");
  await db.query("update bloom.posts set expires=now() where g='expire'", []);
  await assert.rejects(
    app.reveal("expire", 1, "m", reason, allow, sent),
    /expired/,
  );
  await app.clean();
  assert.equal(
    (await db.query("select secret from bloom.posts where g='expire'", []))[0]
      .secret,
    null,
  );
});
test("ciphertext is bound to its server and post", async () => {
  await seed("cipher");
  const [{ secret }] = await db.query(
    "select secret from bloom.posts where g='cipher'",
    [],
  );
  assert.ok(!secret.includes(author));
  await seed("target");
  await db.query("update bloom.posts set secret=$1 where g='target'", [secret]);
  await assert.rejects(
    app.reveal("target", 1, "m", reason, allow, sent),
    /authenticat/i,
  );
});
test("audit history resists modification and deletion", async () => {
  await seed("immutable");
  await app.reveal("immutable", 1, "m", reason, allow, sent);
  for (const sql of [
    "update bloom.audit set reason='x'",
    "delete from bloom.audit",
    "truncate bloom.audit",
  ])
    await assert.rejects(db.query(sql, []), /append-only/);
});
test("redaction removes access, failed publication leaves no identity", async () => {
  await seed("remove");
  await app.redact("remove", 1);
  await assert.rejects(app.post("remove", 1));
  await assert.rejects(
    app.publish("remove", "other", "feed", async () => {
      throw Error("offline");
    }),
  );
  assert.equal(
    (
      await db.query(
        "select * from bloom.posts where g='remove' and secret is not null",
        [],
      )
    ).length,
    0,
  );
});
test("concurrent duplicate submission is rate limited", async () => {
  await app.setup("race", cfg);
  const outcomes = await Promise.allSettled(
    [1, 2].map(() => app.publish("race", author, "feed", sent)),
  );
  assert.equal(outcomes.filter((x) => x.status === "fulfilled").length, 1);
});
