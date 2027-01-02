import { Miniflare } from "miniflare";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign, randomBytes } from "node:crypto";
import { setTimeout as wait } from "node:timers/promises";
import { fileURLToPath } from "node:url";
const root = fileURLToPath(new URL(".", import.meta.url));
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const verify_key = publicKey
  .export({ type: "spki", format: "der" })
  .subarray(-32)
  .toString("hex");
const env = {
  DISCORD_TOKEN: "mock",
  DISCORD_CLIENT_SECRET: "mock-secret",
  IDENTITY_KEY: randomBytes(32).toString("hex"),
  APPLICATION_ID: "bot",
  GUILD_ID: "guild",
  INTERACTIONS_URL: "https://bloom.test/interactions",
};
const logs = [];
let reply,
  notice,
  posted,
  missing = false,
  hidden = false,
  commands = [],
  seq = 0,
  report,
  dm,
  revoked = false,
  postSeq = 0;
const publicThreads = new Map();
const replyBodies = [];
const liveMessages = new Map();
let panelSeq = 0;
let approvalChannel;
async function discord(req) {
  const path = new URL(req.url).pathname.slice("/api/v10".length);
  if (path === "/oauth2/token") return Response.json({access_token:"mock-oauth"});
  if (path === "/users/@me") return Response.json({id:"dashadmin",username:"Dash Admin"});
  if (path === "/users/@me/guilds") return Response.json([{id:"guild",name:"Test Server",permissions:"32"},{id:"outsider",name:"Other",permissions:"0"}]);
  const body = req.method === "DELETE" ? {} : req.body ? await req.json() : {};
  if (path.startsWith("/webhooks/")) {
    reply = body;
    return Response.json({});
  }
  if (path === "/applications/@me" && req.method === "PATCH")
    return Response.json(body);
  if (path === "/applications/@me")
    return Response.json({ id: "bot", verify_key });
  if (path.endsWith("/commands")) {
    if (req.method === "PUT") commands = body;
    return Response.json(commands);
  }
  if (path === "/guilds/guild/channels") {
    if(req.method==="POST") {
      approvalChannel={...body,id:"approval",guild_id:"guild"};
      return Response.json(approvalChannel);
    }
    return Response.json([{id:"feed",type:0,name:"feed"},{id:"feed2",type:0,name:"feed2"},{id:"inbox",type:0,name:"logs"},...(approvalChannel?[approvalChannel]:[])]);
  }
  if (path === "/channels/approval") return Response.json(approvalChannel);
  if (path === "/channels/approval/messages" && req.method==="POST") {
    const id="approval"+ ++postSeq;
    const m={...body,id,channel_id:"approval",author:{id:"bot"}};
    liveMessages.set(path+"/"+id,m);
    return Response.json(m);
  }
  if (path === "/guilds/guild") return Response.json({ owner_id: "owner" });
  if (path.endsWith("/roles"))
    return Response.json([
      { id: "guild", permissions: "84992" },
      { id: "mods", permissions: "0" },
      { id: "admins", permissions: "32", name:"Admins" },
    ]);
  if (path.startsWith("/guilds/guild/members/")) {
    let id = path.split("/").pop();
    return Response.json({
      user: { id },
      roles: id === "bot" || revoked ? [] : id === "dashadmin" ? ["mods","admins"] : ["mods"],
    });
  }
  if (path === "/users/@me/channels") return Response.json({ id: "dm" });
  if (path === "/channels/dm/messages") {
    dm = body;
    return Response.json({});
  }
  if (path === "/channels/feed" || path === "/channels/feed2")
    return Response.json({
      type: 0,
      guild_id: "guild",
      permission_overwrites: hidden
        ? [{ id: "member", deny: "1024", allow: "0" }]
        : [],
    });
  if (path === "/channels/inbox")
    return Response.json({
      type: 0,
      guild_id: "guild",
      permission_overwrites: ["guild", "bot", "mods"].map((id) => ({
        id,
        deny: id === "guild" ? "1024" : "0",
        allow: id === "guild" ? "0" : "1024",
      })),
    });
  if (path === "/channels/inbox/messages") {
    logs.push(body.content);
    report = body;
    return Response.json({});
  }
  if (path.endsWith("/threads") && req.method === "POST") {
    const [, , parent, , id] = path.split("/");
    const t = {
      id,
      type: 11,
      guild_id: "guild",
      parent_id: parent,
      thread_metadata: { locked: false },
    };
    publicThreads.set(id, t);
    return Response.json(t);
  }
  if (publicThreads.has(path.split("/")[2]) && path.split("/").length === 3)
    return Response.json(publicThreads.get(path.split("/")[2]));
  if (publicThreads.has(path.split("/")[2]) && path.endsWith("/messages")) {
    const id = path.split("/")[2];
    if (body.flags === 32768) {
      replyBodies.push(body);
      return Response.json({ id: "reply" + ++postSeq });
    }
    notice = {
      author: { id: "bot" },
      id: "notice",
      channel_id: id,
      content: body.content,
    };
    return Response.json(notice);
  }
  if (
    /^\/channels\/[^/]+\/messages\/[^/]+$/.test(path) &&
    !path.endsWith("/messages/notice")
  ) {
    if (req.method === "DELETE") {
      liveMessages.delete(path);
      return new Response(null, { status: 204 });
    }
    const m = liveMessages.get(path);
    if (!m) return Response.json({ code: 10008 }, { status: 404 });
    if (req.method === "PATCH") {
      Object.assign(m, body);
      return Response.json(m);
    }
    return Response.json(m);
  }
  if (
    path === "/channels/feed/messages" ||
    path === "/channels/feed2/messages"
  ) {
    if (req.method === "GET")
      return Response.json(
        [...liveMessages.entries()]
          .filter(([k]) => k.startsWith(path + "/"))
          .reverse()
          .map(([, m]) => m),
      );

    if (
      body.flags === 32768 &&
      body.components?.at(-1)?.components?.[0]?.custom_id === "compose"
    ) {
      const id = "panel" + ++panelSeq;
      const m = {
        ...body,
        id,
        author: { id: "bot" },
        channel_id: path.split("/")[2],
      };
      liveMessages.set(path + "/" + id, m);
      return Response.json(m);
    }
    if (body.flags === 32768) posted = body;
    else
      notice = {
        author: { id: "bot" },
        id: "notice",
        channel_id: path.split("/")[2],
        content: body.content,
      };
    if (body.flags === 32768) {
      const id = ++postSeq === 1 ? "original" : "original" + postSeq;
      const m = {
        ...body,
        id,
        author: { id: "bot" },
        channel_id: path.split("/")[2],
      };
      liveMessages.set(path + "/" + id, m);
      return Response.json(m);
    }
    return Response.json(notice);
  }
  if (path.endsWith("/messages/notice") && !missing)
    return Response.json(notice);
  if (req.method === "DELETE") return new Response(null, { status: 204 });
  return Response.json({ code: 10008 }, { status: 404 });
}
test("Cloudflare runtime with D1 and simulated Discord", async (t) => {
  const mf = new Miniflare({
    workers: [
      {
        name: "bloom",
        modulesRoot: root,
        modules: [
          {
            type: "ESModule",
            path: root + "test-entry.mjs",
            contents:
              "import w from './index.mjs'; export default {fetch:(r,e,c)=>new URL(r.url).pathname==='/cron'?w.scheduled(null,e).then(()=>new Response('ok')):w.fetch(r,e,c)}",
          },
          ...["index.mjs", "forms.mjs", "dashboard.mjs"].map((name) => ({
            type: "ESModule",
            path: root + name,
          })),
        ],
        compatibilityDate: "2025-12-01",
        bindings: env,
        d1Databases: ["DB"],
        outboundService: discord,
      },
    ],
  });
  t.after(() => mf.dispose());
  const db = await mf.getD1Database("DB");
  const migration = readFileSync(root + "upgrade-v5.sql", "utf8")
    .split("\n")
    .filter((line) => line.trim() && !line.startsWith("--"))
    .join("\n")
    .trim();
  const schema = readFileSync(root + "schema.sql", "utf8").trim();
  await db.exec(
    schema
      .slice(0, schema.indexOf("CREATE TABLE IF NOT EXISTS extra_feeds"))
      .trim(),
  );
  await db
    .prepare(
      "INSERT INTO settings(g,feed,role,seq) VALUES('legacy','old','owner',77)",
    )
    .run();
  await db.exec(migration);
  await db.exec(migration);
  const v6 = readFileSync(root + "upgrade-v6.sql", "utf8")
    .split("\n")
    .filter((l) => l.trim() && !l.startsWith("--"))
    .join("\n")
    .trim();
  await db.exec(v6);
  await db.exec(v6);
  const v8=readFileSync(root+"upgrade-v8.sql","utf8").split("\n").filter(l=>l.trim()&&!l.startsWith("--")).join("\n");
  await db.exec(v8); await db.exec(v8);
  assert.equal(
    (await db.prepare("SELECT seq FROM settings WHERE g='legacy'").first()).seq,
    77,
  );
  const base = "https://bloom.test";
  const cron = async () =>
    assert.equal(await (await mf.dispatchFetch(base + "/cron")).text(), "ok");
  await cron();
  assert.equal(commands.length, 24);
  async function signed(payload, age = 0) {
    const timestamp = String(Math.floor(Date.now() / 1000) - age);
    const body = JSON.stringify(payload);
    return mf.dispatchFetch(base + "/interactions", {
      method: "POST",
      body,
      headers: {
        "x-signature-timestamp": timestamp,
        "x-signature-ed25519": sign(
          null,
          Buffer.from(timestamp + body),
          privateKey,
        ).toString("hex"),
      },
    });
  }
  async function run(
    name,
    options = {},
    user = "mod",
    custom = {},
    id = String(++seq),
  ) {
    const i = {
      id,
      type: 2,
      token: "dummy",
      application_id: "bot",
      guild_id: "guild",
      member: {
        user: { id: user },
        permissions: "32",
        roles: user === "author" ? [] : ["mods"],
      },
      data: {
        name,
        options: Object.entries(options).map(([name, value]) => ({
          name,
          value,
        })),
      },
      ...custom,
    };
    reply = null;
    const result = await (await signed(i)).json();
    if (result.type !== 5) return result.data;
    assert.equal(result.data.flags, 64);
    for (let j = 0; !reply && j < 150; j++) await wait(10);
    assert.ok(reply, "missing private reply");
    return reply;
  }
  const opts = { number: 1, reason: "Harassment" };
  const confirm = async (user = "mod") => {
    const prompt = await run("reveal", opts, user);
    return {
      type: 3,
      data: { custom_id: prompt.components[0].components[0].custom_id },
    };
  };
  await t.test(
    "bad signature and expired requests rejected, valid ping accepted",
    async () => {
      assert.equal(
        (
          await mf.dispatchFetch(base + "/interactions", {
            method: "POST",
            body: "{}",
          })
        ).status,
        401,
      );
      assert.equal((await signed({ type: 1 }, 600)).status, 401);
      assert.deepEqual(await (await signed({ type: 1 })).json(), { type: 1 });
    },
  );
  await t.test(
    "setup, modal submission, replay protection, encrypted author",
    async () => {
      assert.match(
        (
          await run("setup", {
            feed: "feed",
            logs: "inbox",
            moderators: "mods",
          })
        ).content,
        /Ready in/,
      );
      const modal = await run("confess", {}, "author");
      const submit = {
        type: 5,
        data: {
          custom_id: modal.custom_id,
          components: [{ type: 18, component: { value: "Test text" } }],
        },
      };
      assert.match(
        (await run("", {}, "author", submit, "submit")).content,
        /Posted/,
      );
      assert.match(
        (await run("", {}, "author", submit, "submit")).content,
        /Already/,
      );
      assert.ok(!JSON.stringify(posted).includes("author"));
      const row = await db.prepare("select * from posts").first();
      assert.ok(row.secret && !row.secret.includes("author"));
    },
  );
  await t.test(
    "expanded post buttons open private confession and report forms",
    async () => {
      const buttons = posted.components[0].components.at(-1).components;
      assert.deepEqual(
        buttons.map((b) => b.label),
        ["Report", "Reply"],
      );
      assert.equal(
        posted.components[0].components[0].content,
        "### Confession #1",
      );
      assert.equal(posted.components[0].components[2].content, "## Test text");
      const click = (b) =>
        run("", {}, "reader", {
          type: 3,
          message: { author: { id: "bot" }, id: "original" },
          channel_id: "feed",
          data: b,
        });
      const panel = await db
        .prepare(
          "SELECT msg FROM confess_panels WHERE g='guild' AND feed='feed'",
        )
        .first();
      const panelClick = await run("", {}, "reader", {
        type: 3,
        message: { author: { id: "bot" }, id: panel.msg },
        channel_id: "feed",
        data: { custom_id: "compose" },
      });
      assert.equal(panelClick.custom_id, "confess:feed");
      assert.match(
        (await click({ custom_id: "compose" })).content,
        /current Confess panel/,
      );
      const prompt = await click(buttons[0]);
      assert.equal(prompt.title, "Report #1");
      const submit = (id) =>
        run("", {}, "reader", {
          type: 5,
          channel_id: "feed",
          data: {
            custom_id: id,
            components: [{ component: { values: ["Harassment"] } }],
          },
        });
      assert.match((await submit("flag:1:wrong")).content, /no longer matches/);
      assert.match((await submit(prompt.custom_id)).content, /delivered/);
      assert.match(report.content, /Reported #1/);
      assert.ok(!report.content.includes("reader"));
    },
  );
  await t.test("anonymous reporting, privacy and role gate", async () => {
    assert.match((await run("report", opts, "author")).content, /delivered/);
    assert.ok(!JSON.stringify(report).includes("author"));
    assert.match((await run("privacy")).content, /30 days/);
    assert.match(
      (await run("reveal", opts, "author")).content,
      /role required/,
    );
  });
  await t.test("one-channel setup and owner-only review", async () => {
    assert.deepEqual(
      commands
        .find((c) => c.name === "setup")
        .options.filter((o) => o.required)
        .map((o) => o.name),
      ["feed"],
    );
    assert.match(
      (await run("setup", { feed: "feed" }, "owner")).content,
      /owner only/,
    );
    assert.match((await run("report", opts, "visitor")).content, /privately/);
    assert.match(
      (await run("reports", {}, "visitor")).content,
      /owner required/,
    );
    const result = await run("reports", {}, "owner");
    assert.match(result.content, /Harassment/);
    assert.ok(!result.content.includes("visitor"));
    assert.match((await run("reveal", opts, "mod")).content, /owner required/);
    const ticket = await confirm("owner");
    assert.match((await run("", {}, "owner", ticket)).content, /author/);
    await run("setup", { feed: "feed", moderators: "mods", logs: "inbox" });
    dm = null;
  });
  await t.test(
    "confirmation binding, deleted notice and hidden channel deny access",
    async () => {
      const request = await confirm();
      assert.match((await run("", {}, "other", request)).content, /expired/);
      missing = true;
      assert.match((await run("", {}, "mod", request)).content, /failed/);
      missing = false;
      assert.match((await run("", {}, "mod", request)).content, /expired/);
      hidden = true;
      assert.match(
        (await run("", {}, "other", await confirm("other"))).content,
        /visible/,
      );
      hidden = false;
    },
  );
  await t.test(
    "verified public notice, private identity, DM, audit and redaction",
    async () => {
      const request = await confirm("second");
      const response = await run("", {}, "second", request);
      assert.ok(logs.some((x) => x.includes("requested an ID check")));
      assert.ok(!report.content.includes("author"));
      assert.match(notice.content, /second.*checked confession #1/);
      assert.ok(!notice.content.includes("author"));
      assert.match(response.content, /author/);
      for (let j = 0; !dm && j < 60; j++) await wait(10);
      assert.ok(dm);
      assert.ok(
        logs.some(
          (x) => x.includes("second") && x.includes("revealed confession #1"),
        ),
      );
      assert.ok(
        !logs.some(
          (x) => x.includes("author") || x.includes("<@mod> revealed"),
        ),
      );
      assert.match((await run("audit")).content, /Revealed/);
      assert.match((await run("audit")).content, /second/);
      assert.match((await run("redact", { number: 1 })).content, /Removed/);
      assert.equal(
        (await db.prepare("select secret from posts").first()).secret,
        null,
      );
      assert.match(report.content, /redaction/);
      await assert.rejects(db.prepare("delete from audit").run());
      await cron();
    },
  );
  await t.test(
    "multi-feed, category & styling, shared sequence and spam defenses",
    async () => {
      assert.match(
        (await run("feeds", { action: "add", channel: "feed2" })).content,
        /Added/,
      );
      assert.match((await run("feeds", { action: "list" })).content, /feed2/);
      assert.match(
        (await run("categories", { values: "School | Hockey" })).content,
        /School · Hockey/,
      );
      assert.match(
        (
          await run("appearance", {
            color: "#ABCDEF",
            title: "Secret",
            style: "plain",
          })
        ).content,
        /ABCDEF/,
      );
      const modal = await run("confess", { channel: "feed2" }, "newauthor");
      assert.equal(modal.custom_id, "confess:feed2");
      assert.deepEqual(
        modal.components[0].component.options.map((o) => o.label),
        ["School", "Hockey"],
      );
      const submit = (text, category = "Hockey") => ({
        type: 5,
        data: {
          custom_id: modal.custom_id,
          components: [
            { component: { custom_id: "category", values: [category] } },
            { component: { custom_id: "body", value: text } },
          ],
        },
      });
      assert.match(
        (await run("", {}, "newauthor", submit("@everyone hello"))).content,
        /mentions/,
      );
      assert.match(
        (await run("", {}, "newauthor", submit("hello", "Invalid"))).content,
        /Categories changed/,
      );
      assert.match(
        (await run("", {}, "newauthor", submit("Safe message"))).content,
        /Posted #2/,
      );
      assert.equal(posted.components[0].accent_color, 0xabcdef);
      assert.match(
        posted.components[0].components[0].content,
        /Secret #2 · Hockey/,
      );
      assert.equal(posted.components[0].components[2].content, "Safe message");
      assert.deepEqual(posted.allowed_mentions.parse, []);
      assert.match(
        (await run("", {}, "newauthor", submit("another"))).content,
        /Please wait/,
      );
      const second = await db
        .prepare("SELECT feed,msg FROM posts WHERE g='guild' AND n=2")
        .first();
      assert.equal(second.feed, "feed2");
      // Simulate the cooldown elapsing while the ten-minute keyed duplicate marker remains.
      await db
        .prepare(
          "UPDATE transient SET expires=0 WHERE k NOT LIKE 'duplicate:%' AND k NOT LIKE 'interaction:%'",
        )
        .run();
      assert.match(
        (await run("", {}, "newauthor", submit("Safe message"))).content,
        /duplicates/,
      );

      await cron();
      assert.equal(
        (await db.prepare("SELECT seq FROM settings WHERE g='guild'").first())
          .seq,
        2,
      );
    },
  );
  await t.test(
    "anonymous thread replies, independent reports and configurable reasons",
    async () => {
      const root = await db
        .prepare("SELECT msg FROM posts WHERE g='guild' AND n=2")
        .first();
      const modal = await run("", {}, "replyauthor", {
        type: 3,
        message: { id: root.msg, author: { id: "bot" } },
        channel_id: "feed2",
        data: { custom_id: "reply:2" },
      });
      assert.equal(modal.custom_id, "reply:2");
      assert.match(
        (
          await run("", {}, "replyauthor", {
            type: 5,
            data: {
              custom_id: modal.custom_id,
              components: [
                { component: { custom_id: "body", value: "A helpful reply" } },
              ],
            },
          })
        ).content,
        /Posted #3/,
      );
      const replyPost = await db
        .prepare(
          "SELECT p.feed,p.msg,d.root_n FROM posts p JOIN post_details d ON p.g=d.g AND p.n=d.n WHERE p.g='guild' AND p.n=3",
        )
        .first();
      assert.equal(replyPost.feed, root.msg);
      assert.equal(replyPost.root_n, 2);
      assert.ok(!JSON.stringify(replyBodies).includes("replyauthor"));
      assert.deepEqual(replyBodies[0].allowed_mentions.parse, []);
      assert.match(
        (await run("report", { number: 3, reason: "Harassment" }, "reporter"))
          .content,
        /privately/,
      );
      assert.match((await run("reports")).content, /Post #3/);
      const id = (
        await db
          .prepare("SELECT id FROM reports WHERE g='guild' AND n=3")
          .first()
      ).id;
      assert.match(
        (await run("resolve", { report: id, outcome: "Dismissed" }, "author"))
          .content,
        /role required/,
      );
      assert.match(
        (await run("resolve", { report: id, outcome: "Dismissed" })).content,
        /resolved/,
      );
      assert.match(
        (await run("reports", { status: "resolved" })).content,
        /Dismissed/,
      );
      assert.match(
        (await run("resolve", { report: id, outcome: "Dismissed" })).content,
        /already resolved/,
      );
      assert.match(
        (
          await run("reveal-reasons", {
            values: "Safety review | Rule violation",
          })
        ).content,
        /Safety review/,
      );
      const opts = { number: 3, reason: "Safety review" };
      const ac = await (
        await signed({
          id: "autocomplete",
          type: 4,
          application_id: "bot",
          guild_id: "guild",
          member: { user: { id: "mod" }, roles: ["mods"] },
          data: {
            name: "reveal",
            options: [{ name: "reason", value: "safety", focused: true }],
          },
        })
      ).json();
      assert.deepEqual(ac, {
        type: 8,
        data: { choices: [{ name: "Safety review", value: "Safety review" }] },
      });

      assert.match(
        (await run("reveal", { number: 3, reason: "Harassment" })).content,
        /configured reason/,
      );
      let prompt = await run("reveal", opts);
      const click = {
        type: 3,
        data: { custom_id: prompt.components[0].components[0].custom_id },
      };
      revoked = true;
      assert.match((await run("", {}, "mod", click)).content, /access changed/);
      revoked = false;
      prompt = await run("reveal", opts, "freshmod");
      const result = await run("", {}, "freshmod", {
        type: 3,
        data: { custom_id: prompt.components[0].components[0].custom_id },
      });
      assert.match(result.content, /replyauthor/);
      assert.match(notice.content, /checked reply #3.*Receipt/);
      assert.match((await run("audit")).content, /Verified/);
      await assert.rejects(
        db.prepare("UPDATE audit_seals SET receipt='bad'").run(),
      );
      assert.match(
        (await run("feeds", { action: "remove", channel: "feed2" })).content,
        /Removed/,
      );
      assert.match(
        (await run("confess", { channel: "feed2" })).content,
        /configured confession feed/,
      );
    },
  );
  await t.test(
    "five-second posting cooldown is scoped to each channel or thread",
    async () => {
      assert.match(
        (await run("feeds", { action: "add", channel: "feed2" })).content,
        /Added/,
      );
      const author = "channel-limit-author";
      const submit = (custom_id, value) => ({
        type: 5,
        data: {
          custom_id,
          components: [
            { component: { custom_id: "category", values: ["Hockey"] } },
            { component: { custom_id: "body", value } },
          ],
        },
      });
      assert.match(
        (
          await run(
            "",
            {},
            author,
            submit("confess:feed", "First distinct post"),
          )
        ).content,
        /Posted/,
      );
      assert.match(
        (
          await run(
            "",
            {},
            author,
            submit("confess:feed", "Second distinct post"),
          )
        ).content,
        /Please wait [1-5]s.*this channel/,
      );
      assert.match(
        (
          await run(
            "",
            {},
            author,
            submit("confess:feed2", "Different feed post"),
          )
        ).content,
        /Posted/,
      );
      assert.match(
        (await run("", {}, author, submit("reply:2", "Different thread reply")))
          .content,
        /Posted/,
      );
      assert.match(
        (await run("", {}, author, submit("reply:2", "Rapid follow-up reply")))
          .content,
        /Please wait [1-5]s.*this channel/,
      );
      assert.match(
        (
          await run(
            "",
            {},
            "different-author",
            submit("confess:feed", "Other member posts freely"),
          )
        ).content,
        /Posted/,
      );
    },
  );
  await t.test("private tutorial pages and in-place navigation", async () => {
    const first = await run("tutorial", {}, "reader");
    assert.match(first.content, /Better Confessions · Members/);
    assert.match(first.content, /self-delete/);
    assert.match(first.content, /30 days/);
    assert.equal(first.components[0].components.length, 3);
    const setup = await run("tutorial", { topic: "setup" }, "reader");
    assert.match(setup.content, /Create Public Threads/);
    const response = await (
      await signed({
        id: "tutorial-button",
        type: 3,
        application_id: "bot",
        guild_id: "guild",
        member: { user: { id: "reader" }, roles: [] },
        message: { author: { id: "bot" } },
        data: { custom_id: "tutorial:moderators" },
      })
    ).json();
    assert.equal(response.type, 7);
    assert.match(response.data.content, /Better Confessions · Moderators/);
    assert.match(response.data.content, /public notice/);
  });
  await t.test("word filter and one persistent panel per feed", async () => {
    const old = (
      await db
        .prepare(
          "SELECT msg FROM confess_panels WHERE g='guild' AND feed='feed'",
        )
        .first()
    ).msg;
    assert.match(
      (await run("panel", { channel: "feed" })).content,
      /Refreshed/,
    );
    const next = (
      await db
        .prepare(
          "SELECT msg FROM confess_panels WHERE g='guild' AND feed='feed'",
        )
        .first()
    ).msg;
    assert.notEqual(old, next);
    const newPanel = liveMessages.get("/channels/feed/messages/" + next);
    assert.equal(newPanel.components[0].content, "## Confess anonymously");
    assert.equal(newPanel.components[1].components.length, 1);
    assert.equal(newPanel.components[1].components[0].label, "Confess");

    assert.ok(!liveMessages.has("/channels/feed/messages/" + old));
    assert.equal(
      [...liveMessages.keys()].filter((k) =>
        k.startsWith("/channels/feed/messages/panel"),
      ).length,
      1,
    );
    assert.match(
      (await run("word-filter", { values: "spamword | private address" }))
        .content,
      /spamword/,
    );
    const submit = (value, custom_id = "confess:feed") => ({
      type: 5,
      data: {
        custom_id,
        components: [
          { component: { custom_id: "category", values: ["Hockey"] } },
          { component: { custom_id: "body", value } },
        ],
      },
    });
    assert.match(
      (await run("", {}, "filter-user", submit("SPAMWORD!"))).content,
      /blocked/,
    );
    assert.match(
      (await run("", {}, "filter-user", submit("private-address", "reply:2")))
        .content,
      /blocked/,
    );
    assert.match(
      (await run("", {}, "filter-user", submit("spamwording is allowed")))
        .content,
      /Posted/,
    );
    const latest = (
      await db
        .prepare(
          "SELECT msg FROM confess_panels WHERE g='guild' AND feed='feed'",
        )
        .first()
    ).msg;
    assert.notEqual(next, latest);
    // A v6 panel without the heading is automatically replaced on maintenance.
    const oldPanel = liveMessages.get("/channels/feed/messages/" + latest);
    oldPanel.components.shift();
    await cron();
    const upgraded = (
      await db
        .prepare(
          "SELECT msg FROM confess_panels WHERE g='guild' AND feed='feed'",
        )
        .first()
    ).msg;
    assert.notEqual(upgraded, latest);
    assert.equal(
      liveMessages.get("/channels/feed/messages/" + upgraded).components[0]
        .content,
      "## Confess anonymously",
    );

    // Simulate an interrupted panel send: the bot can recover its existing single panel.
    await db
      .prepare(
        "UPDATE confess_panels SET msg=NULL WHERE g='guild' AND feed='feed'",
      )
      .run();
    const legacy = await db
      .prepare(
        "SELECT n,msg FROM posts WHERE g='guild' AND feed='feed' AND msg IS NOT NULL ORDER BY n DESC LIMIT 1",
      )
      .first();
    const legacyPath = "/channels/feed/messages/" + legacy.msg;
    liveMessages
      .get(legacyPath)
      .components[0].components.at(-1)
      .components.unshift({
        type: 2,
        style: 1,
        label: "Confess",
        custom_id: "compose",
      });
    await db
      .prepare("DELETE FROM clean_controls WHERE g='guild' AND n=?")
      .bind(legacy.n)
      .run();
    await cron();
    assert.equal(
      (
        await db
          .prepare(
            "SELECT msg FROM confess_panels WHERE g='guild' AND feed='feed'",
          )
          .first()
      ).msg,
      upgraded,
    );
    assert.ok(
      !liveMessages
        .get(legacyPath)
        .components[0].components.at(-1)
        .components.some((c) => c.custom_id === "compose"),
    );

    assert.equal(
      [...liveMessages.keys()].filter((k) =>
        k.startsWith("/channels/feed/messages/panel"),
      ).length,
      1,
    );
  });
  await t.test(
    "author-only private self-deletion with confirmation",
    async () => {
      const post = await db
        .prepare(
          "SELECT n,msg FROM posts WHERE g='guild' AND feed='feed' AND msg IS NOT NULL ORDER BY n DESC LIMIT 1",
        )
        .first();
      assert.match(
        (await run("self-delete", { number: post.n }, "intruder")).content,
        /only delete your own/,
      );
      const prompt = await run(
        "self-delete",
        { number: post.n },
        "filter-user",
      );
      const custom_id = prompt.components[0].components[0].custom_id;
      assert.match(
        (await run("", {}, "intruder", { type: 3, data: { custom_id } }))
          .content,
        /belongs to another/,
      );
      assert.match(
        (await run("", {}, "filter-user", { type: 3, data: { custom_id } }))
          .content,
        /Deleted your post/,
      );
      const row = await db
        .prepare("SELECT msg,secret FROM posts WHERE g='guild' AND n=?")
        .bind(post.n)
        .first();
      assert.equal(row.msg, null);
      assert.equal(row.secret, null);
      assert.ok(!liveMessages.has("/channels/feed/messages/" + post.msg));
      assert.match(
        (await run("", {}, "filter-user", { type: 3, data: { custom_id } }))
          .content,
        /expired/,
      );
    },
  );
  await t.test(
    "anonymous polls: filter, private revoting, counts and closure",
    async () => {
      const modal = await run(
        "poll",
        { channel: "feed", hours: 1 },
        "poll-author",
      );
      assert.equal(modal.custom_id, "poll:feed:1");
      const submit = (question, choices) => ({
        type: 5,
        data: {
          custom_id: modal.custom_id,
          components: [
            { component: { custom_id: "category", values: ["Hockey"] } },
            { component: { custom_id: "question", value: question } },
            { component: { custom_id: "choices", value: choices } },
          ],
        },
      });
      assert.match(
        (
          await run(
            "",
            {},
            "poll-author",
            submit("Question?", "Nice\nspamword"),
          )
        ).content,
        /blocked/,
      );
      assert.match(
        (await run("", {}, "poll-author", submit("Question?", "Same\nSAME")))
          .content,
        /distinct/,
      );
      assert.match(
        (
          await run(
            "",
            {},
            "poll-author",
            submit("Best season?", "Winter\nSummer"),
          )
        ).content,
        /Posted/,
      );
      const poll = await db
        .prepare(
          "SELECT p.n,p.msg,q.expires FROM posts p JOIN polls q ON p.g=q.g AND p.n=q.n WHERE p.g='guild'",
        )
        .first();
      assert.ok(poll.expires > Math.floor(Date.now() / 1000));
      assert.ok(!JSON.stringify(posted).includes("poll-author"));
      function click(action, user, values = [], channel_id = "feed") {
        return run("", {}, user, {
          type: 3,
          message: { id: poll.msg, author: { id: "bot" } },
          channel_id,
          data: { custom_id: action + ":" + poll.n, values },
        });
      }
      assert.match(
        (await click("pollvote", "voter1", ["0"], "feed2")).content,
        /no longer available/,
      );
      assert.match(
        (await click("pollvote", "voter1", ["0"])).content,
        /recorded privately/,
      );
      assert.match(
        (await click("pollvote", "voter1", ["1"])).content,
        /recorded privately/,
      );
      assert.match(
        (await click("pollvote", "voter2", ["1"])).content,
        /recorded privately/,
      );
      assert.match(
        (await click("pollresults", "reader")).content,
        /Summer · 2/,
      );
      const votes = (
        await db
          .prepare(
            "SELECT voter,choice FROM poll_votes WHERE g='guild' AND n=?",
          )
          .bind(poll.n)
          .all()
      ).results;
      assert.equal(votes.length, 2);
      assert.ok(votes.every((v) => /^[a-f0-9]{64}$/.test(v.voter)));
      await db
        .prepare(
          "UPDATE polls SET expires=unixepoch()-1 WHERE g='guild' AND n=?",
        )
        .bind(poll.n)
        .run();
      assert.match(
        (await click("pollvote", "voter3", ["0"])).content,
        /closed/,
      );
      await cron();
      assert.equal(
        (
          await db
            .prepare(
              "SELECT COUNT(*) AS total FROM poll_votes WHERE g='guild' AND n=?",
            )
            .bind(poll.n)
            .first()
        ).total,
        0,
      );
      assert.match(
        (await click("pollresults", "reader")).content,
        /Summer · 2/,
      );
      const confirm = await run(
        "self-delete",
        { number: poll.n },
        "poll-author",
      );
      assert.match(
        (
          await run("", {}, "poll-author", {
            type: 3,
            data: { custom_id: confirm.components[0].components[0].custom_id },
          })
        ).content,
        /Deleted/,
      );
      assert.match(
        (await click("pollresults", "reader")).content,
        /no longer available/,
      );
    },
  );
  const v8Submit=(value,feed="feed")=>({type:5,data:{custom_id:"confess:"+feed,components:[{component:{custom_id:"category",values:["Hockey"]}},{component:{custom_id:"body",value}}]}});
  const latest=()=>db.prepare("SELECT n,msg,feed FROM posts WHERE g='guild' AND msg IS NOT NULL ORDER BY n DESC LIMIT 1").first();
  const editSubmit=(n,value)=>({type:5,data:{custom_id:"edit:"+n,components:[{component:{custom_id:"body",value}}]}});
  await t.test("author edits and anonymous reactions preserve the post number",async()=>{
    await db.exec("DELETE FROM server_limits");
    assert.match((await run("",{},"new-author",v8Submit("Original v8 text"))).content,/Posted/);
    const row=await latest();
    assert.match((await run("edit",{number:row.n},"intruder")).content,/only edit your own/);
    const modal=await run("edit",{number:row.n},"new-author");
    assert.equal(modal.components[0].component.value,"Original v8 text");
    await db.exec("DELETE FROM transient WHERE length(k)=64");
    const edited=await run("",{},"new-author",editSubmit(row.n,"Updated v8 body"));
    assert.match(edited.content,/Edited post/);
    let msg=liveMessages.get("/channels/"+row.feed+"/messages/"+row.msg);
    assert.match(msg.components[0].components[0].content,/edited/);
    assert.match(msg.components[0].components[2].content,/Updated v8 body/);
    for(const user of ["reactor-one","reactor-two"])
      assert.match((await run("react",{number:row.n,reaction:"heart"},user)).content,/recorded/);
    msg=liveMessages.get("/channels/"+row.feed+"/messages/"+row.msg);
    assert.match(JSON.stringify(msg),/❤️ 2/);
    const voters=(await db.prepare("SELECT voter FROM post_reactions WHERE g='guild' AND n=?").bind(row.n).all()).results;
    assert.equal(voters.length,2);
    assert.ok(voters.every(v=>/^[a-f0-9]{64}$/.test(v.voter)));
    assert.ok(!JSON.stringify(msg).includes("reactor-one"));
    assert.equal((await latest()).n,row.n);
  });
  await t.test("optional private approval queue requires live moderator access",async()=>{
    assert.match((await run("approval")).content,/off/);
    assert.match((await run("approval",{enabled:true})).content,/enabled/);
    const before=(await latest()).n;
    assert.match((await run("",{},"queued-author",v8Submit("Queued private text"))).content,/Submitted privately/);
    assert.equal((await latest()).n,before);
    const queue=await db.prepare("SELECT * FROM approval_queue WHERE g='guild' AND state='pending'").first();
    assert.ok(queue.payload && !queue.payload.includes("queued-author")&&!queue.payload.includes("Queued private text"));
    const msg=liveMessages.get("/channels/approval/messages/"+queue.msg);
    assert.ok(!JSON.stringify(msg).includes("queued-author"));
    const click={type:3,data:{custom_id:"approve:"+queue.id},channel_id:"approval",message:{id:queue.msg,author:{id:"bot"}}};
    assert.match((await run("",{},"author",click)).content,/Moderator role required/);
    assert.match((await run("",{},"mod",click)).content,/Approved and posted/);
    assert.equal((await latest()).n,before+1);
    assert.equal((await db.prepare("SELECT payload FROM approval_queue WHERE id=?").bind(queue.id).first()).payload,null);
    assert.match((await run("approval",{enabled:false})).content,/disabled/);
  });
  await t.test("server cap is shared across users and feeds; per-channel overrides",async()=>{
    await db.exec("DELETE FROM server_limits");
    assert.match((await run("rate-limit",{seconds:8,"per-minute":2})).content,/8s.*2 submissions/);
    assert.match((await run("rate-limit",{seconds:12,channel:"feed"})).content,/12s/);
    assert.match((await run("",{},"cap-one",v8Submit("Cap one text"))).content,/Posted/);
    assert.match((await run("",{},"cap-two",v8Submit("Cap two text","feed2"))).content,/Posted/);
    assert.match((await run("",{},"cap-three",v8Submit("Cap three text"))).content,/server has reached/);
    assert.match((await run("rate-limit",{channel:"feed","reset-channel":true})).content,/8s/);
    await db.exec("DELETE FROM server_limits");
  });
  await t.test("OAuth dashboard: single-use state, CSRF, server isolation, live revoked permissions",async()=>{
    const login=await mf.dispatchFetch(base+"/oauth/login",{redirect:"manual"});
    assert.equal(login.status,303);
    const state=new URL(login.headers.get("location")).searchParams.get("state");
    const cookie="bbc_oauth="+state;
    const callback=await mf.dispatchFetch(base+"/oauth/callback?code=mock&state="+state,{headers:{cookie},redirect:"manual"});
    assert.equal(callback.status,303);
    const session=callback.headers.get("set-cookie").match(/bbc_session=([a-f0-9]{64})/)[0];
    assert.equal((await mf.dispatchFetch(base+"/oauth/callback?code=mock&state="+state,{headers:{cookie},redirect:"manual"})).status,200);
    const dash=await mf.dispatchFetch(base+"/dashboard?guild=guild",{headers:{cookie:session}});
    assert.equal(dash.status,200);
    const html=await dash.text();
    assert.match(html,/Test Server/);
    assert.match(html,/Rate limits/);
    const csrf=html.match(/name="csrf" value="([a-f0-9]{64})"/)[1];
    const post=(extra={})=>mf.dispatchFetch(base+"/dashboard",{method:"POST",headers:{cookie:session,origin:base,"content-type":"application/x-www-form-urlencoded"},body:new URLSearchParams({csrf,guild:"guild",action:"rates",seconds:"9","per-minute":"30",...extra}),redirect:"manual"});
    assert.equal((await post({csrf:"wrong"})).status,403);
    assert.equal((await post({guild:"outsider"})).status,403);
    assert.equal((await post()).status,200);
    assert.deepEqual(await db.prepare("SELECT seconds,per_minute FROM rate_config WHERE g='guild'").first(),{seconds:9,per_minute:30});
    revoked=true;
    assert.equal((await post()).status,403);
    assert.equal((await mf.dispatchFetch(base+"/dashboard?guild=guild",{headers:{cookie:session}})).status,403);
    revoked=false;
  });
});

import { validate } from "./index.mjs";
test("logs errors distinguish public access, extra roles and member overrides", () => {
  const roles = [
    { id: "g", permissions: "84992" },
    { id: "mods", permissions: "0" },
  ];
  const me = { roles: [], user: { id: "bot" } };
  const run = (over) =>
    validate(
      { type: 0, id: "123", guild_id: "g", permission_overwrites: over },
      "g",
      roles,
      me,
      "mods",
    );
  assert.throws(
    () => run([]),
    /Logs <#123>.*\n.*Deny .*View Channel.*@everyone/,
  );
  const allow = (id, type = 0) => ({ id, type, allow: "1024", deny: "0" });
  const closed = [{ id: "g", deny: "1024", allow: "0" }, allow("bot", 1)];
  assert.throws(() => run(closed), /Allow .*View Channel.*<@&mods>/);
  const valid = [...closed, allow("mods")];
  run(valid);
  assert.throws(() => run([...valid, allow("extra")]), /grant for <@&extra>/);
  assert.throws(() => run([...valid, allow("user", 1)]), /grant for <@user>/);
});

import { confessionCard } from "./index.mjs";
test("long and multiline posts keep their full text and spacing", () => {
  for (const body of ["a".repeat(1800), "first\nsecond"]) {
    const card = confessionCard(12, body);
    assert.equal(card.components[0].type, 17);
    assert.equal(card.components[0].components[2].content, body);
    assert.equal(
      card.components[0].components[4].components[0].custom_id,
      "report:12",
    );
  }
});
