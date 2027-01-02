import { commands, form, reasons, outcomes } from "./forms.mjs";
const enc = new TextEncoder(),
  text = (s) => enc.encode(s);
const hex = (b) =>
  Array.from(new Uint8Array(b), (n) => n.toString(16).padStart(2, "0")).join(
    "",
  );
const bytes = (s) => Uint8Array.from(s.match(/../g), (v) => parseInt(v, 16));
const privacy =
  "Confessions and replies are public. The bot encrypts your ID for 30 days or until redaction. Moderators must announce a check in the original public channel or thread before receiving your ID. /audit lists attempts. Server managers configure moderator access; operators with keys and data can access IDs. Discord, backups and screenshots can retain data. Avoid identifying details.";
class Notice extends Error {}
function explain(err) {
  if (err instanceof Notice) return err.message;
  const where = err.channel ? " in <#" + err.channel + ">" : "";
  if (err.code === 10008)
    return "Notice verification failed. Discord could not find the public message. No ID was shown. Run /reveal again.";
  if (err.code === 10003)
    return (
      "Discord cannot find the channel" +
      where +
      ". Ask a manager to select an existing channel in /setup."
    );
  if (err.status === 403)
    return (
      "Discord blocked the bot" +
      where +
      ". Check View Channel, Read Message History, Send Messages and Embed Links. For replies, also allow Create Public Threads and Send Messages in Threads."
    );
  if (err.status === 401)
    return "Discord rejected the bot token. Ask the operator to update DISCORD_TOKEN in Cloudflare.";
  if (err.status === 429)
    return "Discord is rate limiting requests. Wait a minute, then retry.";
  if (err.status)
    return (
      "Discord returned HTTP " +
      err.status +
      (err.code ? " (code " + err.code + ")" : "") +
      where +
      ". Check whether the action completed before retrying."
    );
  if (err.name === "OperationError")
    return "The stored author ID could not be decrypted. Ask the operator to check the original encryption key.";
  if (err.message?.includes("D1_ERROR"))
    return "The database request failed. Check the feed before retrying to avoid duplicate posts.";
  return "The bot could not finish this request. Check the feed and /audit before retrying. If it repeats, tell the operator which command failed.";
}
function check(ok, msg = "Access denied.") {
  if (!ok) throw new Notice(msg);
}
const sql = (e, s, ...p) => e.DB.prepare(s).bind(...p);
const one = (e, s, ...p) => sql(e, s, ...p).first();
const mute = { parse: [], users: [], roles: [], replied_user: false };
async function api(e, path, method = "GET", data, webhook = false) {
  const r = await fetch("https://discord.com/api/v10" + path, {
    method,
    headers: {
      "Content-Type": "application/json",
      ...(webhook ? {} : { Authorization: "Bot " + e.DISCORD_TOKEN }),
    },
    body: data ? JSON.stringify(data) : undefined,
    redirect: "manual",
  });
  if (!r.ok) {
    const err = new Error("Discord request failed");
    err.status = r.status;
    err.channel = path.match(/^\/channels\/(\d+)/)?.[1];
    err.code = (await r.json().catch(() => ({}))).code;
    throw err;
  }
  return r.status === 204 ? null : r.json();
}
export async function maintain(e) {
  await e.DB.batch([
    sql(e, "DELETE FROM reports WHERE expires<=unixepoch()"),
    sql(e, "DELETE FROM transient WHERE expires<=unixepoch()"),
    sql(
      e,
      "UPDATE posts SET secret=NULL WHERE secret IS NOT NULL AND expires<=unixepoch()",
    ),
  ]);
  if (!e.DISCORD_TOKEN || !e.IDENTITY_KEY || !e.GUILD_ID) return;
  const key = e.GUILD_ID + ":5";
  const state = await one(e, "SELECT * FROM app WHERE app=?", e.APPLICATION_ID);
  if (state?.registered === key) return;
  const app = await api(e, "/applications/@me");
  check(
    app.id === e.APPLICATION_ID && /^[a-f0-9]{64}$/i.test(app.verify_key),
    "Verify that DISCORD_TOKEN belongs to APPLICATION_ID and the application has a public key.",
  );
  await sql(
    e,
    "INSERT INTO app(app,public_key) VALUES(?,?) ON CONFLICT(app) DO UPDATE SET public_key=excluded.public_key",
    app.id,
    app.verify_key,
  ).run();
  const base =
    "/applications/" + app.id + "/guilds/" + e.GUILD_ID + "/commands";
  // Only replace the test server set when dedicated to Better Confessions. Do not bulk-delete unrelated commands.
  const current = await api(e, base);
  const names = new Set(commands.map((c) => c.name));
  check(
    current.every((c) => c.type === 1 && names.has(c.name)),
    "Unrelated commands present. Registration paused.",
  );
  const url = e.INTERACTIONS_URL;
  check(
    url &&
      new URL(url).protocol === "https:" &&
      (!app.interactions_endpoint_url || app.interactions_endpoint_url === url),
    "Set INTERACTIONS_URL to an HTTPS URL and clear any conflicting endpoint in Discord General Information.",
  );
  if (app.interactions_endpoint_url !== url) {
    const updated = await api(e, "/applications/@me", "PATCH", {
      interactions_endpoint_url: url,
    });
    check(
      updated.interactions_endpoint_url === url,
      "Discord did not save INTERACTIONS_URL. Verify the endpoint in General Information.",
    );
  }
  const result = await api(e, base, "PUT", commands);
  check(
    result.length === commands.length,
    "Discord returned an incomplete command list. Review the server command registration.",
  );
  await sql(e, "UPDATE app SET registered=? WHERE app=?", key, app.id).run();
}
async function verify(req, e, body) {
  const ts = req.headers.get("x-signature-timestamp"),
    sig = req.headers.get("x-signature-ed25519");
  if (
    !/^\d{10}$/.test(ts) ||
    Math.abs(Date.now() / 1000 - Number(ts)) > 300 ||
    !/^[a-f0-9]{128}$/i.test(sig)
  )
    return false;
  const row = await one(
    e,
    "SELECT public_key FROM app WHERE app=?",
    e.APPLICATION_ID,
  );
  if (!row) return false;
  const key = await crypto.subtle.importKey(
    "raw",
    bytes(row.public_key),
    "Ed25519",
    false,
    ["verify"],
  );
  return crypto.subtle.verify("Ed25519", key, bytes(sig), text(ts + body));
}
async function derive(e, purpose) {
  const base = await crypto.subtle.importKey(
    "raw",
    bytes(e.IDENTITY_KEY),
    "HKDF",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: text(e.APPLICATION_ID),
      info: text(purpose),
    },
    base,
    purpose === "identity"
      ? { name: "AES-GCM", length: 256 }
      : { name: "HMAC", hash: "SHA-256", length: 256 },
    false,
    purpose === "identity" ? ["encrypt", "decrypt"] : ["sign"],
  );
}
async function crypt(e, aad, value, open = false) {
  const key = await derive(e, "identity");
  const iv = open
    ? bytes(value.slice(0, 24))
    : crypto.getRandomValues(new Uint8Array(12));
  const opts = { name: "AES-GCM", iv, additionalData: text(aad) };
  if (open)
    return new TextDecoder().decode(
      await crypto.subtle.decrypt(opts, key, bytes(value.slice(24))),
    );
  return hex(iv) + hex(await crypto.subtle.encrypt(opts, key, text(value)));
}
async function reserve(e, k, ttl, v = "") {
  return one(
    e,
    "INSERT INTO transient VALUES(?,?,unixepoch()+?) ON CONFLICT(k) DO UPDATE SET expires=excluded.expires,v=excluded.v WHERE transient.expires<=unixepoch() RETURNING k",
    k,
    v,
    ttl,
  );
}
async function cooldown(e, g, user, action, channelId) {
  const publishing = action === "publish";
  if (publishing)
    check(channelId, "Could not identify the confession channel.");
  const k = hex(
    await crypto.subtle.sign(
      "HMAC",
      await derive(e, "limits"),
      text(
        (publishing ? [g, user, action, channelId] : [g, user, action]).join(
          ":",
        ),
      ),
    ),
  );
  if (!(await reserve(e, k, publishing ? 5 : 30))) {
    const row = await one(
      e,
      "SELECT expires-unixepoch() AS seconds FROM transient WHERE k=?",
      k,
    );
    throw new Notice(
      "Please wait " +
        Math.max(1, row?.seconds ?? 1) +
        "s before " +
        {
          publish: "posting another confession or reply in this channel.",
          report: "sending another report.",
          check: "checking another identity.",
        }[action],
    );
  }
}
const V = 1024n,
  H = 65536n,
  BOT = V | H | 2048n | 16384n;
export function validate(ch, g, roles, me, inboxRole) {
  check(
    ch.type === 0 && ch.guild_id === g && me.roles,
    "Select a text channel in this server.",
  );
  const everyone = roles.find((r) => r.id === g),
    over = ch.permission_overwrites;
  check(
    everyone && Array.isArray(over),
    "Could not read channel permissions. Ask a manager to check the bot’s channel access.",
  );
  const filter = (bits, os) =>
    (bits & ~os.reduce((m, o) => m | BigInt(o.deny), 0n)) |
    os.reduce((m, o) => m | BigInt(o.allow), 0n);
  function perms(ids, uid) {
    let bits = roles
      .filter((r) => r.id === g || ids.includes(r.id))
      .reduce((m, r) => m | BigInt(r.permissions), 0n);
    if (bits & 8n) return ~0n;
    bits = filter(
      bits,
      over.filter((o) => o.id === g),
    );
    bits = filter(
      bits,
      over.filter((o) => ids.includes(o.id)),
    );
    return filter(
      bits,
      over.filter((o) => o.id === uid),
    );
  }
  const channelName = (inboxRole ? "Logs" : "Feed") + " <#" + ch.id + ">";
  const problems = [];
  const names = (bits) =>
    [
      [V, "View Channel"],
      [H, "Read Message History"],
      [2048n, "Send Messages"],
      [16384n, "Embed Links"],
    ]
      .filter(([bit]) => bits & bit)
      .map(([, name]) => name)
      .join(", ");
  const target = (o) =>
    o.type === 0 || roles.some((r) => r.id === o.id)
      ? "<@&" + o.id + ">"
      : "<@" + o.id + ">";
  const missing = BOT & ~perms(me.roles, me.user.id);
  if (missing)
    problems.push("Better Confessions needs **" + names(missing) + "**.");
  if (!inboxRole) {
    const need = (V | H) & ~perms([]);
    if (need) problems.push("Allow **" + names(need) + "** for @everyone.");
    for (const o of over) {
      const denied = BigInt(o.deny) & (V | H);
      if (o.id !== g && denied)
        problems.push(
          "Remove the **" + names(denied) + "** denial for " + target(o) + ".",
        );
    }
  } else {
    if (perms([]) & V)
      problems.push(
        "Deny **View Channel** for @everyone. The logs channel is public.",
      );
    const role = roles.find((r) => r.id === inboxRole);
    if (inboxRole !== "owner") {
      if (!role || role.managed || role.id === g)
        problems.push("Select a valid moderators role in /setup.");
      else {
        const need = (V | H) & ~perms([role.id]);
        if (need)
          problems.push(
            "Allow **" + names(need) + "** for <@&" + role.id + ">.",
          );
      }
    }
    const allowed = [
      g,
      me.user.id,
      role?.id,
      ...roles.filter((r) => r.tags?.bot_id === me.user.id).map((r) => r.id),
    ];
    for (const o of over)
      if (!allowed.includes(o.id) && BigInt(o.allow) & V)
        problems.push(
          "Remove the explicit **View Channel** grant for " +
            target(o) +
            "." +
            (inboxRole === "owner"
              ? " To allow a moderator role, select it in /setup."
              : ""),
        );
  }
  if (problems.length)
    throw new Notice(
      channelName +
        (inboxRole ? "" : " must be visible to all members") +
        " — Edit Channel → Permissions\n• " +
        problems.slice(0, 8).join("\n• ") +
        (problems.length > 8
          ? "\nFix these first, then retry for the remaining " +
            (problems.length - 8) +
            "."
          : "\nSave changes and retry."),
    );
}
async function channel(e, g, id, inboxRole) {
  const [ch, roles, me] = await Promise.all([
    api(e, "/channels/" + id),
    api(e, "/guilds/" + g + "/roles"),
    api(e, "/guilds/" + g + "/members/" + e.APPLICATION_ID),
  ]);
  validate({ ...ch, id }, g, roles, me, inboxRole);
}
const messages = (id) => "/channels/" + id + "/messages";
const send = (e, id, data) =>
  api(e, messages(id), "POST", { allowed_mentions: mute, ...data });
const privateData = (content) => ({ content, allowed_mentions: mute });
async function settings(e, g) {
  const cfg = await one(e, "SELECT * FROM settings WHERE g=?", g);
  check(cfg, "Ask a server manager to run /setup first.");
  return cfg;
}
const DEFAULT_PREFS = {
  color: 0x9899ce,
  title: "Confession",
  style: "classic",
  categories: "[]",
  reveal_reasons: null,
};
async function prefs(e, g) {
  const p = {
    ...DEFAULT_PREFS,
    ...(await one(e, "SELECT * FROM preferences WHERE g=?", g)),
  };
  return {
    ...p,
    categories: JSON.parse(p.categories),
    reasons: p.reveal_reasons === null ? reasons : JSON.parse(p.reveal_reasons),
  };
}
async function updatePrefs(e, g, key, value) {
  check(
    ["color", "title", "style", "categories", "reveal_reasons"].includes(key),
  );
  await sql(
    e,
    "INSERT INTO preferences(g," +
      key +
      ") VALUES(?,?) ON CONFLICT(g) DO UPDATE SET " +
      key +
      "=excluded." +
      key,
    g,
    value,
  ).run();
}
const cleanLabel = (s, max) =>
  typeof s === "string" &&
  s.trim().length > 0 &&
  s.trim().length <= max &&
  /^[\p{L}\p{N} .,'’!?()&–-]+$/u.test(s.trim());
const parseLabels = (s, max) => {
  const list = s.split("|").map((v) => v.trim());
  check(
    list.length <= 10 &&
      list.every((v) => cleanLabel(v, max)) &&
      new Set(list.map((v) => v.toLowerCase())).size === list.length,
    "Enter up to 10 unique plain-text labels separated by |.",
  );
  return list;
};
const feeds = async (e, g, cfg) => [
  cfg.feed,
  ...(
    await sql(
      e,
      "SELECT feed FROM extra_feeds WHERE g=? AND feed<>? ORDER BY feed",
      g,
      cfg.feed,
    ).all()
  ).results.map((r) => r.feed),
];
const isFeed = async (e, g, cfg, id) =>
  id === cfg.feed ||
  !!(await one(e, "SELECT feed FROM extra_feeds WHERE g=? AND feed=?", g, id));
const requireManager = (i) =>
  check(
    (BigInt(i.member.permissions || "0") & 40n) !== 0n,
    "Only members with Manage Server can change configuration.",
  );
const modalValue = (d, id) =>
  (d.components || []).find((c) => c.component?.custom_id === id)?.component
    ?.value;
const modalSelect = (d, id) =>
  (d.components || []).find((c) => c.component?.custom_id === id)?.component
    ?.values?.[0];
const safeBody = (body) => {
  check(typeof body === "string" && body.trim(), "Your message is empty.");
  check(
    body.length <= 1800,
    "Shorten your message to 1,800 characters or fewer.",
  );
  const normalized = body
    .normalize("NFKC")
    .replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g, "");
  check(
    !/(https?:|www\.|discord(?:app)?\.(?:gg|com\/invite))/i.test(normalized),
    "Remove web links and Discord invites before submitting.",
  );
  check(
    !/(<\s*[@#]|@\s*(?:everyone|here)\b)/i.test(normalized),
    "Remove user, role, channel and mass mentions before submitting.",
  );
  check(
    !/(.)\1{39}/u.test(normalized),
    "Remove long repeated characters before submitting.",
  );
  return body.trim();
};
async function dedupe(e, g, u, body) {
  const key = hex(
    await crypto.subtle.sign(
      "HMAC",
      await derive(e, "duplicate"),
      text(
        JSON.stringify([
          g,
          u,
          body.normalize("NFKC").toLowerCase().replace(/\s+/g, " ").trim(),
        ]),
      ),
    ),
  );
  check(
    await reserve(e, "duplicate:" + key, 600),
    "This message duplicates a recent submission. Wait ten minutes or write something different.",
  );
}
const postQuery =
  "SELECT p.*,d.root_n,d.category FROM posts p LEFT JOIN post_details d ON p.g=d.g AND p.n=d.n WHERE p.g=? AND p.n=? AND p.msg IS NOT NULL";
const getPost = (e, g, n) => one(e, postQuery, g, n);
async function rootPost(e, g, post) {
  return post.root_n
    ? await one(e, "SELECT * FROM posts WHERE g=? AND n=?", g, post.root_n)
    : post;
}
async function checkPostChannel(e, g, post, writing = false) {
  const root = await rootPost(e, g, post);
  check(root, "Original confession not found.");
  await channel(e, g, root.feed);
  if (post.root_n) {
    const t = await api(e, "/channels/" + post.feed);
    check(
      t.type === 11 && t.guild_id === g && t.parent_id === root.feed,
      "The original public thread is unavailable.",
    );
    if (writing)
      check(
        !t.thread_metadata?.locked,
        "This thread was locked by moderators.",
      );
  }
  return root;
}
async function replyThread(e, g, root) {
  check(root.msg, "The original confession was removed.");
  await channel(e, g, root.feed);
  let thread;
  try {
    thread = await api(e, "/channels/" + root.msg);
  } catch (err) {
    if (err.code !== 10003 && err.status !== 404) throw err;
    try {
      thread = await api(
        e,
        messages(root.feed) + "/" + root.msg + "/threads",
        "POST",
        { name: "Confession #" + root.n, auto_archive_duration: 1440 },
      );
    } catch (err) {
      if (err.code !== 160004) throw err;
      thread = await api(e, "/channels/" + root.msg);
    }
  }
  check(
    thread.type === 11 &&
      thread.guild_id === g &&
      thread.parent_id === root.feed &&
      thread.id === root.msg,
    "Could not verify the public confession thread.",
  );
  check(!thread.thread_metadata?.locked, "This confession thread is locked.");
  return thread.id;
}
function composeModal(feed, p, root = null) {
  const modal = {
    ...form,
    custom_id: root === null ? "confess:" + feed : "reply:" + root,
    title: root === null ? "Confess" : "Anonymous reply",
    components: structuredClone(form.components),
  };
  if (root !== null) modal.components[0].label = "Your reply";
  if (root === null && p.categories.length)
    modal.components.unshift({
      type: 18,
      label: "Category",
      component: {
        type: 3,
        custom_id: "category",
        required: true,
        min_values: 1,
        max_values: 1,
        options: p.categories.map((value) => ({ label: value, value })),
      },
    });
  return modal;
}
export function confessionCard(
  n,
  body,
  p = DEFAULT_PREFS,
  root = null,
  category = null,
) {
  const content =
    p.style !== "plain" && body.length <= 160 && !body.includes("\n")
      ? "## " + body
      : body;
  const title =
    root === null
      ? p.title + " #" + n
      : "Reply #" + n + " · Confession #" + root;
  return {
    flags: 32768,
    components: [
      {
        type: 17,
        accent_color: p.color,
        components: [
          {
            type: 10,
            content: "### " + title + (category ? " · " + category : ""),
          },
          { type: 14, divider: true, spacing: 1 },
          { type: 10, content },
          { type: 14, divider: false, spacing: 2 },
          {
            type: 1,
            components: [
              { type: 2, style: 1, label: "Confess", custom_id: "compose" },
              { type: 2, style: 2, label: "Report", custom_id: "report:" + n },
              { type: 2, style: 2, label: "Reply", custom_id: "reply:" + n },
            ],
          },
        ],
      },
    ],
  };
}
async function seal(e, a) {
  return hex(
    await crypto.subtle.sign(
      "HMAC",
      await derive(e, "audit-v5"),
      text(JSON.stringify([a.id, a.g, a.n, a.mod, a.reason, a.ts])),
    ),
  );
}
export async function handle(e, i) {
  const g = i.guild_id,
    u = i.member.user.id,
    d = i.data;
  const options = Object.fromEntries(
    (d.options || []).map((x) => [x.name, x.value]),
  );
  const reportForm =
    i.type === 5 && /^flag:[0-9]+:[0-9A-Za-z]+$/.test(d.custom_id);
  const replyForm = i.type === 5 && /^reply:[0-9]+$/.test(d.custom_id);
  const cmd = reportForm
    ? "report"
    : i.type === 5
      ? "submit"
      : i.type === 3
        ? "confirm"
        : d.name;
  if (cmd === "privacy") return privateData(privacy);
  if (cmd === "setup") {
    requireManager(i);
    const { feed, logs: reports = null, moderators = "owner" } = options;
    check(
      feed !== reports &&
        (!reports ||
          !(await one(
            e,
            "SELECT feed FROM extra_feeds WHERE g=? AND feed=?",
            g,
            reports,
          ))),
      "Choose a separate private logs channel.",
    );
    await channel(e, g, feed);
    if (moderators !== "owner") {
      const roles = await api(e, "/guilds/" + g + "/roles");
      check(
        roles.some((r) => r.id === moderators && !r.managed && r.id !== g),
        "Select a custom moderator role instead of @everyone or a bot role. Leave moderators blank for owner-only access.",
      );
    }
    if (reports) await channel(e, g, reports, moderators);
    await sql(
      e,
      "INSERT INTO settings(g,feed,inbox,role) VALUES(?,?,?,?) ON CONFLICT(g) DO UPDATE SET feed=excluded.feed,inbox=excluded.inbox,role=excluded.role",
      g,
      feed,
      reports,
      moderators,
    ).run();
    await sql(e, "DELETE FROM extra_feeds WHERE g=? AND feed=?", g, feed).run();
    return privateData(
      `Ready in <#${feed}>. Access: ${moderators === "owner" ? "server owner only" : "<@&" + moderators + ">"}. ${reports ? "Logs <#" + reports + ">" : "Private reports via /reports"}.`,
    );
  }
  if (cmd === "audit") {
    const cursor = options.before ?? "9223372036854775807";
    check(
      /^[1-9]\d{0,18}$/.test(cursor) && BigInt(cursor) <= 9223372036854775807n,
      "For before, enter the number after Audit # without the # sign.",
    );
    const { results } = await sql(
      e,
      "SELECT audit.*,audit_seals.receipt,EXISTS(SELECT 1 FROM delivered WHERE audit_id=audit.id) AS completed FROM audit LEFT JOIN audit_seals ON audit_seals.id=audit.id WHERE g=? AND audit.id<CAST(? AS INTEGER) ORDER BY audit.id DESC LIMIT 8",
      g,
      cursor,
    ).all();
    return privateData(
      results.length
        ? "Logged attempts, including failures. Use /audit before for older checks. Unsealed entries may predate receipts.\n" +
            (
              await Promise.all(
                results.map(
                  async (a) =>
                    `Audit #${a.id} · <t:${a.ts}:R> · <@${a.mod}> · #${a.n} · ${a.reason} · ${a.completed ? "Revealed" : "Requested"} · ${a.receipt ? (a.receipt === (await seal(e, a)) ? "Verified " + a.receipt.slice(0, 12) : "INVALID RECEIPT") : "Unsealed"}`,
                ),
              )
            ).join("\n")
        : "No logged checks in this range.",
    );
  }
  const cfg = await settings(e, g);
  if (["feeds", "appearance", "categories", "reveal-reasons"].includes(cmd)) {
    requireManager(i);
    if (cmd === "feeds") {
      const { action, channel: id } = options;
      if (action === "list")
        return privateData(
          "Confession feeds: " +
            (await feeds(e, g, cfg)).map((id) => "<#" + id + ">").join(", "),
        );
      check(id, "Select a channel.");
      check(id !== cfg.feed, "Use /setup to change the primary feed.");
      if (action === "remove") {
        await sql(
          e,
          "DELETE FROM extra_feeds WHERE g=? AND feed=?",
          g,
          id,
        ).run();
        return privateData("Removed <#" + id + "> from confession feeds.");
      }
      check(
        action === "add" && id !== cfg.inbox,
        "Choose a public channel separate from logs.",
      );
      await channel(e, g, id);
      check(
        (await feeds(e, g, cfg)).length < 10 || (await isFeed(e, g, cfg, id)),
        "Maximum ten confession feeds.",
      );
      const added = await one(
        e,
        "INSERT OR IGNORE INTO extra_feeds(g,feed) SELECT ?,? WHERE EXISTS(SELECT 1 FROM settings WHERE g=? AND feed<>? AND (inbox IS NULL OR inbox<>?)) AND (SELECT COUNT(*) FROM extra_feeds WHERE g=?)<9 RETURNING feed",
        g,
        id,
        g,
        id,
        id,
        g,
      );
      check(
        added || (await isFeed(e, g, await settings(e, g), id)),
        "Feed limit reached or configuration changed.",
      );
      return privateData("Added <#" + id + "> as a confession feed.");
    }
    if (cmd === "appearance") {
      const { color, title, style } = options;
      if (color !== undefined)
        check(/^#?[0-9a-f]{6}$/i.test(color), "Use a six-digit hex color.");
      if (title !== undefined)
        check(
          cleanLabel(title, 24),
          "Use a plain-text heading up to 24 characters.",
        );
      if (style !== undefined)
        check(["classic", "plain"].includes(style), "Choose Classic or Plain.");
      if (color !== undefined)
        await updatePrefs(e, g, "color", parseInt(color.replace(/^#/, ""), 16));
      if (title !== undefined) await updatePrefs(e, g, "title", title.trim());
      if (style !== undefined) await updatePrefs(e, g, "style", style);
      const p = await prefs(e, g);
      return privateData(
        "Appearance: " +
          p.title +
          " · #" +
          p.color.toString(16).padStart(6, "0").toUpperCase() +
          " · " +
          p.style +
          ". Applies to new posts.",
      );
    }
    const values = options.values;
    if (cmd === "categories") {
      if (values !== undefined)
        await updatePrefs(
          e,
          g,
          "categories",
          JSON.stringify(
            values.trim().toLowerCase() === "off"
              ? []
              : parseLabels(values, 40),
          ),
        );
      return privateData(
        "Categories: " + ((await prefs(e, g)).categories.join(" · ") || "Off"),
      );
    }
    if (values !== undefined)
      await updatePrefs(
        e,
        g,
        "reveal_reasons",
        values.trim().toLowerCase() === "default"
          ? null
          : JSON.stringify(parseLabels(values, 60)),
      );
    return privateData(
      "Reveal reasons: " + (await prefs(e, g)).reasons.join(" · "),
    );
  }
  if (cmd === "submit") {
    const p = await prefs(e, g);
    let feed,
      root = null,
      category = null;
    const body = safeBody(
      modalValue(d, "body") ??
        d.components?.find((x) => typeof x.component?.value === "string")
          ?.component?.value,
    );
    if (replyForm) {
      const target = await getPost(e, g, Number(d.custom_id.split(":")[1]));
      check(target, "This confession or reply is no longer available.");
      root = await rootPost(e, g, target);
      check(root?.msg, "The original confession was removed.");
      check(
        await isFeed(e, g, cfg, root.feed),
        "This confession feed is no longer enabled.",
      );
      await checkPostChannel(e, g, target, true);
    } else {
      check(/^confess:[0-9A-Za-z]+$/.test(d.custom_id), "Reopen /confess.");
      feed = d.custom_id.split(":")[1];
      check(
        await isFeed(e, g, cfg, feed),
        "This feed is no longer enabled. Reopen /confess.",
      );
      await channel(e, g, feed);
      category = modalSelect(d, "category") ?? null;
      check(
        p.categories.length
          ? p.categories.includes(category)
          : category === null,
        "Categories changed. Reopen /confess and choose a valid category.",
      );
    }
    // A public thread has the same ID as its root message, so the
    // cooldown is scoped to the actual destination even before thread creation.
    await cooldown(e, g, u, "publish", root?.msg ?? feed);
    await dedupe(e, g, u, body);
    if (root) feed = await replyThread(e, g, root);
    // Atomic server-wide counter: IDs persist, including gaps after failed sends.
    const row = await one(
      e,
      "UPDATE settings SET seq=seq+1 WHERE g=? AND (feed=? OR EXISTS(SELECT 1 FROM extra_feeds WHERE g=? AND feed=?)) AND seq<2147483647 RETURNING seq",
      g,
      root?.feed ?? feed,
      g,
      root?.feed ?? feed,
    );
    check(
      row,
      "The feed changed or the number limit was reached. Reopen /confess.",
    );
    const n = row.seq;
    const secret = await crypt(e, `${g}:${n}:${feed}`, u);
    const msg = await send(
      e,
      feed,
      confessionCard(n, body, p, root?.n ?? null, category),
    );
    try {
      await e.DB.batch([
        sql(
          e,
          "INSERT INTO posts(g,n,feed,msg,secret,expires) VALUES(?,?,?,?,?,unixepoch()+2592000)",
          g,
          n,
          feed,
          msg.id,
          secret,
        ),
        sql(
          e,
          "INSERT INTO post_details(g,n,root_n,category) VALUES(?,?,?,?)",
          g,
          n,
          root?.n ?? null,
          category,
        ),
      ]);
    } catch (err) {
      await api(e, messages(feed) + "/" + msg.id, "DELETE").catch(() => {});
      throw err;
    }
    return privateData(`Posted #${n} in <#${feed}>.`);
  }
  async function authorize() {
    if (cfg.role === "owner") {
      const server = await api(e, "/guilds/" + g);
      check(
        server.owner_id === u,
        "Server owner required. No moderator role is configured. A manager can select one with /setup.",
      );
    } else {
      check(
        cfg.role !== g &&
          Array.isArray(i.member.roles) &&
          i.member.roles.includes(cfg.role),
        "Moderator role required. You need <@&" +
          cfg.role +
          "> to use this command.",
      );
      const member = await api(e, "/guilds/" + g + "/members/" + u);
      check(
        Array.isArray(member.roles) && member.roles.includes(cfg.role),
        "Your moderator access changed during this request. Check your role and restart the command.",
      );
    }
    check(
      (await settings(e, g)).role === cfg.role,
      "Your moderator access changed during this request. Check your role and restart the command.",
    );
  }
  if (cmd === "reports") {
    await authorize();
    const before = options.before ?? "9223372036854775807";
    check(
      /^[1-9]\d{0,18}$/.test(before) && BigInt(before) <= 9223372036854775807n,
      "Enter the report ID without #.",
    );
    const status = options.status ?? "open";
    check(
      ["open", "resolved", "all"].includes(status),
      "Choose Open, Resolved or All.",
    );
    const { results } = await sql(
      e,
      "SELECT r.id,r.n,r.reason,p.feed,p.msg,x.outcome,x.moderator FROM reports r JOIN posts p ON p.g=r.g AND p.n=r.n LEFT JOIN report_resolutions x ON x.g=r.g AND x.id=r.id WHERE r.g=? AND r.id<CAST(? AS INTEGER) AND r.expires>unixepoch() AND (?='all' OR (?='open' AND x.id IS NULL) OR (?='resolved' AND x.id IS NOT NULL)) ORDER BY r.id DESC LIMIT 8",
      g,
      before,
      status,
      status,
      status,
    ).all();
    return privateData(
      results.length
        ? results
            .map(
              (r) =>
                `Report #${r.id} · ${r.reason} · ${r.msg ? `[Post #${r.n}](https://discord.com/channels/${g}/${r.feed}/${r.msg})` : `Post #${r.n} (removed)`} · ${r.outcome ? `${r.outcome} by <@${r.moderator}>` : "Open"}`,
            )
            .join("\n")
        : "No " + status + " reports.",
    );
  }
  if (cmd === "resolve") {
    await authorize();
    const id = options.report,
      outcome = options.outcome;
    check(
      Number.isSafeInteger(id) && outcomes.includes(outcome),
      "Select a valid report and outcome.",
    );
    const report = await one(
      e,
      "SELECT id,n FROM reports WHERE g=? AND id=? AND expires>unixepoch()",
      g,
      id,
    );
    check(report, "No recent report with that ID.");
    // 'Post removed' records a verified redaction, not an unverified assertion.
    if (outcome === "Post removed")
      check(
        !(await getPost(e, g, report.n)),
        "Run /redact on the reported post first.",
      );
    await authorize();
    const row = await one(
      e,
      "INSERT OR IGNORE INTO report_resolutions(id,g,moderator,outcome) SELECT ?,?,?,? WHERE EXISTS(SELECT 1 FROM settings WHERE g=? AND role=?) RETURNING id",
      id,
      g,
      u,
      outcome,
      g,
      cfg.role,
    );
    check(row, "Report already resolved or moderator configuration changed.");
    if (cfg.inbox)
      try {
        await channel(e, g, cfg.inbox, cfg.role);
        await send(e, cfg.inbox, {
          content: `Report #${id} resolved by <@${u}> · ${outcome}`,
        });
      } catch {}
    return privateData(`Report #${id} resolved: ${outcome}.`);
  }
  let { number: n, reason } = options;
  if (reportForm) {
    n = Number(d.custom_id.split(":")[1]);
    reason = d.components[0]?.component?.values?.[0];
  }
  if (cmd === "confirm") {
    const ticket = await one(
      e,
      "DELETE FROM transient WHERE k=? AND expires>unixepoch() RETURNING v",
      "confirm:" + g + ":" + u + ":" + d.custom_id,
    );
    check(
      ticket,
      "Confirmation expired, already used or belongs to another moderator. Run /reveal and confirm within 60 seconds.",
    );
    const pending = JSON.parse(ticket.v);
    check(
      pending.role === cfg.role,
      "The moderator role changed. Start a new /reveal request.",
    );
    n = pending.n;
    reason = pending.reason;
  }
  check(
    Number.isSafeInteger(n) && n > 0,
    "Enter the confession number without #.",
  );
  const post = await one(
    e,
    postQuery.replace(
      "p.*,",
      "p.feed,p.msg,p.n,p.secret IS NOT NULL AND p.expires>unixepoch() AS live,",
    ),
    g,
    n,
  );
  check(
    post,
    "No active confession #" +
      n +
      " in this server. Check the number or whether the post was redacted.",
  );
  const { feed, msg } = post;
  async function log(content, required = false) {
    if (!cfg.inbox) return true;
    try {
      await channel(e, g, cfg.inbox, cfg.role);
      await send(e, cfg.inbox, { content, flags: 4 });
      return true;
    } catch (err) {
      if (required)
        throw new Notice(
          "Reveal stopped before disclosing the ID. " + explain(err),
        );
      return false;
    }
  }
  if (cmd === "report") {
    if (reportForm)
      check(
        msg === d.custom_id.split(":")[2] && feed === i.channel_id,
        "This button no longer matches the original post. Use /report with its confession number.",
      );
    check(reasons.includes(reason), "Choose a report reason from the menu.");
    await cooldown(e, g, u, "report");
    const reportKey = hex(
      await crypto.subtle.sign(
        "HMAC",
        await derive(e, "report-dedup"),
        text(JSON.stringify([g, u, n])),
      ),
    );
    check(
      await reserve(e, "report:" + reportKey, 86400),
      "You already reported this post in the last day.",
    );
    const record = await one(
      e,
      "INSERT INTO reports(g,n,reason,expires) VALUES(?,?,?,unixepoch()+2592000) RETURNING id",
      g,
      n,
      reason,
    );
    await log(
      `Report #${record.id} · Reported #${n} · ${reason}\nhttps://discord.com/channels/${g}/${feed}/${msg}`,
    );
    return privateData("Report delivered privately to the moderator queue.");
  }
  await authorize();
  if (cmd === "redact") {
    await authorize();
    const erased = await one(
      e,
      "UPDATE posts SET secret=NULL WHERE g=? AND n=? AND EXISTS(SELECT 1 FROM settings WHERE g=? AND role=?) RETURNING n",
      g,
      n,
      g,
      cfg.role,
    );
    check(erased, "Moderator configuration changed.");
    await log(`<@${u}> requested redaction of #${n} · Identity erased`);
    try {
      await api(e, messages(feed) + "/" + msg, "DELETE");
    } catch (err) {
      if (![10003, 10008].includes(err.code))
        return privateData(
          "The ID was erased, but Discord could not delete the post. Restore the bot’s channel access and retry /redact.",
        );
    }
    await sql(e, "UPDATE posts SET msg=NULL WHERE g=? AND n=?", g, n).run();
    return privateData("Removed the post and its stored identity.");
  }
  check(
    post.live,
    "This ID expired after 30 days or was erased. It cannot be revealed.",
  );
  check(
    (await prefs(e, g)).reasons.includes(reason),
    "Choose a configured reason from the /reveal menu.",
  );
  if (cmd === "reveal") {
    const id = crypto.randomUUID();
    await reserve(
      e,
      "confirm:" + g + ":" + u + ":" + id,
      60,
      JSON.stringify({ n, reason, role: cfg.role }),
    );
    return {
      ...privateData(
        `Your name and reason (${reason}) will be posted in <#${feed}> before checking #${n}. Confirm within 60 seconds or dismiss.`,
      ),
      components: [
        {
          type: 1,
          components: [
            {
              type: 2,
              style: 4,
              label: "Post notice and reveal",
              custom_id: id,
            },
          ],
        },
      ],
    };
  }
  check(
    cmd === "confirm",
    "This control is no longer active. Run /reveal again.",
  );
  await checkPostChannel(e, g, post);
  await cooldown(e, g, u, "check");
  const audit = await one(
    e,
    "INSERT INTO audit(g,n,mod,reason) VALUES(?,?,?,?) RETURNING *",
    g,
    n,
    u,
    reason,
  );
  check(audit, "Could not record this check in /audit. No identity was shown.");
  const receipt = await seal(e, audit);
  await sql(
    e,
    "INSERT INTO audit_seals(id,receipt) VALUES(?,?)",
    audit.id,
    receipt,
  ).run();
  const content = `<@${u}> checked ${post.root_n ? "reply" : "confession"} #${n} · ${reason} · Audit #${audit.id} · Receipt ${receipt.slice(0, 12)}`;
  await log(
    `<@${u}> requested an ID check on #${n} · ${reason} · Audit #${audit.id}`,
    true,
  );
  const notice = await send(e, feed, {
    content,
    allowed_mentions: mute,
  });
  check(
    notice.id && notice.channel_id === feed,
    "Discord did not confirm the notice in the original feed. No identity was shown.",
  );
  await authorize();
  await checkPostChannel(e, g, post);
  const verified = await api(e, messages(feed) + "/" + notice.id);
  check(
    verified.id === notice.id &&
      verified.author.id === e.APPLICATION_ID &&
      verified.channel_id === feed &&
      verified.content === content,
    "Notice verification failed. The public message changed or was removed. No identity was shown.",
  );
  const row = await one(
    e,
    "SELECT secret FROM posts WHERE g=? AND n=? AND feed=? AND msg=? AND secret IS NOT NULL AND expires>unixepoch() AND EXISTS(SELECT 1 FROM settings WHERE g=? AND role=?)",
    g,
    n,
    feed,
    msg,
    g,
    cfg.role,
  );
  check(
    row,
    "The identity expired, was redacted or permissions changed during the check. No ID was shown.",
  );
  const author = await crypt(e, `${g}:${n}:${feed}`, row.secret, true);
  return {
    ...privateData(
      `Confession #${n} was submitted by <@${author}> (${author}). Keep this private.`,
    ),
    onDelivered: async () => {
      await Promise.allSettled([
        sql(e, "INSERT INTO delivered(audit_id) VALUES(?)", audit.id).run(),
        log(
          `<@${u}> revealed confession #${n} · ${reason} · Audit #${audit.id}`,
        ),
      ]);
    },
    dm: {
      author,
      content: `<@${u}> checked your confession #${n} in server ${g}. Reason: ${reason}.`,
    },
  };
}

async function finish(e, i) {
  const path =
    "/webhooks/" + e.APPLICATION_ID + "/" + i.token + "/messages/@original";
  let answer;
  try {
    answer = await handle(e, i);
  } catch (err) {
    answer = privateData(explain(err));
  }
  const { dm, onDelivered, ...reply } = answer;
  // A deferred interaction can only be edited once Discord has accepted the acknowledgement.
  for (let attempt = 0; ; attempt++) {
    try {
      await api(e, path, "PATCH", reply, true);
      break;
    } catch (err) {
      if (attempt >= 3 || ![10015, 10008].includes(err.code)) throw err;
      await new Promise((r) => setTimeout(r, 150 * (attempt + 1)));
    }
  }
  if (onDelivered) await onDelivered();
  if (dm) {
    try {
      const inbox = await api(e, "/users/@me/channels", "POST", {
        recipient_id: dm.author,
      });
      await send(e, inbox.id, { content: dm.content });
    } catch {}
  }
}
export default {
  async scheduled(_, e) {
    try {
      await maintain(e);
    } catch (err) {
      console.error(
        "Maintenance failed",
        err instanceof Notice
          ? err.message
          : (err.code ?? "Check bindings and permissions"),
      );
      throw new Error("Better Confessions maintenance failed");
    }
  },
  async fetch(req, e, ctx) {
    const path = new URL(req.url).pathname;
    if (path === "/" && req.method === "GET")
      return new Response(
        "Bloom's Better Confessions · Discord interactions service\nUse /privacy in Discord for details.",
        { headers: { "content-type": "text/plain;charset=utf-8" } },
      );
    if (path !== "/interactions" || req.method !== "POST")
      return new Response("Not found", { status: 404 });
    const raw = await req.text();
    if (raw.length > 262144 || !(await verify(req, e, raw)))
      return new Response("Unauthorized", { status: 401 });
    const i = JSON.parse(raw);
    if (i.type === 1 && !i.application_id) return Response.json({ type: 1 });
    if (i.application_id !== e.APPLICATION_ID)
      return new Response("Unauthorized", { status: 401 });
    if (i.type === 1) return Response.json({ type: 1 });
    const reply = (s) =>
      Response.json({ type: 4, data: { ...privateData(s), flags: 64 } });
    if (!i.guild_id || !i.member || !i.id || ![2, 3, 4, 5].includes(i.type))
      return reply("Use Better Confessions in a server.");
    if (!e.DISCORD_TOKEN || !/^[a-f0-9]{64}$/i.test(e.IDENTITY_KEY || ""))
      return reply(
        "The bot token or encryption key is missing or invalid. Ask the operator to check Cloudflare secrets.",
      );
    const button = i.type === 3 && i.message?.author?.id === e.APPLICATION_ID;
    if (button && /^report:[0-9]+$/.test(i.data.custom_id)) {
      const n = i.data.custom_id.split(":")[1];
      return Response.json({
        type: 9,
        data: {
          title: "Report #" + n,
          custom_id: "flag:" + n + ":" + i.message.id,
          components: [
            {
              type: 18,
              label: "Reason",
              component: {
                type: 3,
                custom_id: "reason",
                required: true,
                min_values: 1,
                max_values: 1,
                options: reasons.map((value) => ({ label: value, value })),
              },
            },
          ],
        },
      });
    }
    try {
      if (i.type === 4) {
        const focused = i.data.options?.find((o) => o.focused);
        const p = await prefs(e, i.guild_id);
        const values =
          i.data.name === "reveal" && focused?.name === "reason"
            ? p.reasons.filter((v) =>
                v
                  .toLowerCase()
                  .includes(String(focused.value ?? "").toLowerCase()),
              )
            : [];
        return Response.json({
          type: 8,
          data: { choices: values.map((value) => ({ name: value, value })) },
        });
      }
      const g = i.guild_id;
      if (
        (i.type === 2 && i.data.name === "confess") ||
        (button && i.data.custom_id === "compose")
      ) {
        const cfg = await settings(e, g);
        const selected = i.data.options?.find(
          (o) => o.name === "channel",
        )?.value;
        let feed = selected ?? i.channel_id;
        if (!selected && !(await isFeed(e, g, cfg, feed ?? ""))) {
          const parent = feed
            ? await one(
                e,
                "SELECT feed FROM posts WHERE g=? AND msg=? AND EXISTS(SELECT 1 FROM post_details d WHERE d.g=posts.g AND d.root_n=posts.n)",
                g,
                feed,
              )
            : null;
          feed =
            parent && (await isFeed(e, g, cfg, parent.feed))
              ? parent.feed
              : cfg.feed;
        }
        check(
          await isFeed(e, g, cfg, feed),
          "Select a configured confession feed.",
        );
        return Response.json({
          type: 9,
          data: composeModal(feed, await prefs(e, g)),
        });
      }
      if (
        (i.type === 2 && i.data.name === "reply") ||
        (button && /^reply:[0-9]+$/.test(i.data.custom_id))
      ) {
        const n = button
          ? Number(i.data.custom_id.split(":")[1])
          : i.data.options?.find((o) => o.name === "number")?.value;
        const post = await getPost(e, g, n);
        check(post, "This confession or reply is no longer available.");
        if (button)
          check(
            post.msg === i.message.id && post.feed === i.channel_id,
            "This button no longer matches the original post.",
          );
        return Response.json({
          type: 9,
          data: composeModal(post.feed, await prefs(e, g), n),
        });
      }
      if (!(await reserve(e, "interaction:" + i.id, 660)))
        return reply(
          "Already processed. Check the original response before starting a new command.",
        );
    } catch (err) {
      return reply(explain(err));
    }
    ctx.waitUntil(
      finish(e, i).catch(() =>
        console.error("Could not finish an interaction."),
      ),
    );
    return Response.json({ type: 5, data: { flags: 64 } });
  },
};
