import { dashboard } from "./dashboard.mjs";
import { commands, form, reasons, outcomes } from "./forms.mjs";
const enc = new TextEncoder(),
  text = (s) => enc.encode(s);
const hex = (b) =>
  Array.from(new Uint8Array(b), (n) => n.toString(16).padStart(2, "0")).join(
    "",
  );
const bytes = (s) => Uint8Array.from(s.match(/../g), (v) => parseInt(v, 16));
const privacy =
  "Confessions, replies and polls are public after publication. If approval is enabled, moderators see submissions privately before publishing; pending author IDs are encrypted. Anonymous reactions use keyed member identifiers and show only aggregate counts. /edit is available for your own confession or reply during the 30-day author-link period. /self-delete lets authors remove their own posts while their identity link remains verifiable (30 days). Polls use keyed voter identifiers, not public voter names; voters can change their vote until closing, when only totals remain. The bot encrypts your ID for 30 days or until redaction. Moderators must announce a check in the original public channel or thread before receiving your ID. /audit lists attempts. Server managers configure moderator access; operators with keys and data can access IDs. Discord, backups and screenshots can retain data. Avoid identifying details.";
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
  await closePolls(e);
  await closeReactions(e);
  await cleanApproval(e);
  await e.DB.batch([
    sql(e, "DELETE FROM server_limits WHERE expires<=unixepoch()"),
    sql(e, "DELETE FROM dash_sessions WHERE expires<=unixepoch()"),
  ]);
  await sql(
    e,
    "DELETE FROM self_delete_claims WHERE expires<=unixepoch()",
  ).run();
  if (!e.DISCORD_TOKEN || !e.IDENTITY_KEY || !e.GUILD_ID) return;
  await maintainPanels(e);
  const key = e.GUILD_ID + ":8";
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
  // Make the same commands available to newly installed servers, while
  // retaining the fast guild-specific registration for the test server.
  const globalPath = "/applications/" + app.id + "/commands";
  const currentGlobal = await api(e, globalPath);
  check(currentGlobal.every(c => c.type === 1 && names.has(c.name)), "Unrelated global commands present. Global registration paused.");
  const globalResult = await api(e, globalPath, "PUT", commands.map(c => ({...c, integration_types:[0], contexts:[0]})));
  check(globalResult.length === commands.length, "Discord returned an incomplete global command list.");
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
async function cooldown(e, g, user, action, channelId, overrideId = channelId) {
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
  const duration = publishing
    ? await channelCooldown(e, g, overrideId, await rateConfig(e, g))
    : action === "react"
      ? 2
      : 30;
  if (!(await reserve(e, k, duration))) {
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
          react: "changing another reaction.",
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
              { type: 2, style: 2, label: "Report", custom_id: "report:" + n },
              { type: 2, style: 2, label: "Reply", custom_id: "reply:" + n },
            ],
          },
        ],
      },
    ],
  };
}
const normalizedWords = (value) =>
  value
    .normalize("NFKC")
    .toLowerCase()
    .replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g, "")
    .replace(/[^\p{L}\p{N}]+/gu, " ")
    .trim()
    .replace(/\s+/g, " ");
function filterInput(value) {
  const raw = String(value).trim(),
    words =
      raw.toLowerCase() === "off"
        ? []
        : [...new Set(raw.split("|").map(normalizedWords))];
  check(
    words.length <= 50 && words.every((w) => w.length > 0 && w.length <= 40),
    "Enter up to 50 words or phrases (40 characters per entry) separated by |, or off.",
  );
  return words;
}
async function filterWords(e, g, parts) {
  const row = await one(e, "SELECT words FROM word_filters WHERE g=?", g);
  const blocked = JSON.parse(row?.words ?? "[]");
  for (const part of parts) {
    const body = " " + normalizedWords(part) + " ";
    check(
      !blocked.some((word) => body.includes(" " + word + " ")),
      "Your submission contains a word or phrase blocked by this server. Please revise it.",
    );
  }
}
const unknownMessage = (err) =>
  [10003, 10008].includes(err.code) || err.status === 404;
async function removeDiscordPost(e, feed, msg) {
  try {
    await api(e, messages(feed) + "/" + msg, "DELETE");
  } catch (err) {
    if (!unknownMessage(err)) throw err;
  }
}
async function removePostData(e, g, n) {
  await e.DB.batch([
    sql(e, "UPDATE posts SET msg=NULL,secret=NULL WHERE g=? AND n=?", g, n),
    sql(e, "DELETE FROM self_delete_claims WHERE g=? AND n=?", g, n),
    sql(e, "DELETE FROM poll_votes WHERE g=? AND n=?", g, n),
    sql(e, "DELETE FROM polls WHERE g=? AND n=?", g, n),
    sql(e, "DELETE FROM post_reactions WHERE g=? AND n=?", g, n),
  ]);
}
async function tagFor(e, purpose, values) {
  return hex(
    await crypto.subtle.sign(
      "HMAC",
      await derive(e, purpose),
      text(JSON.stringify(values)),
    ),
  );
}
async function rateConfig(e, g) {
  const row = await one(
    e,
    "SELECT seconds,per_minute FROM rate_config WHERE g=?",
    g,
  );
  return row ?? { seconds: 5, per_minute: 20 };
}
async function channelCooldown(e, g, id, base) {
  const override = await one(
    e,
    "SELECT seconds FROM channel_rates WHERE g=? AND channel=?",
    g,
    id,
  );
  return override?.seconds ?? base.seconds;
}
async function serverCap(e, g, bucket, cap, window = 60) {
  const row = await one(
    e,
    "INSERT INTO server_limits(g,bucket,used,expires) VALUES(?,?,1,unixepoch()+?) ON CONFLICT(g,bucket) DO UPDATE SET used=CASE WHEN expires<=unixepoch() THEN 1 ELSE used+1 END,expires=CASE WHEN expires<=unixepoch() THEN excluded.expires ELSE expires END WHERE expires<=unixepoch() OR used<? RETURNING used",
    g,
    bucket,
    window,
    cap,
  );
  check(
    row,
    "This server has reached its " +
      (bucket === "publish" ? "submission" : "activity") +
      " limit. Please try again in a minute.",
  );
}
async function setRates(e, g, cfg, options) {
  const {
    seconds,
    channel: id,
    ["per-minute"]: perMinute,
    ["reset-channel"]: reset,
  } = options;
  if (id)
    check(await isFeed(e, g, cfg, id), "Choose a configured confession feed.");
  if (seconds !== undefined)
    check(
      Number.isInteger(seconds) && seconds >= 1 && seconds <= 600,
      "Choose a cooldown from 1 to 600 seconds.",
    );
  if (perMinute !== undefined)
    check(
      Number.isInteger(perMinute) && perMinute >= 1 && perMinute <= 120,
      "Choose 1 to 120 submissions per minute.",
    );
  if (reset) check(id, "Select a channel to reset its override.");
  if (id && reset)
    await sql(
      e,
      "DELETE FROM channel_rates WHERE g=? AND channel=?",
      g,
      id,
    ).run();
  else if (id && seconds !== undefined)
    await sql(
      e,
      "INSERT INTO channel_rates(g,channel,seconds) VALUES(?,?,?) ON CONFLICT(g,channel) DO UPDATE SET seconds=excluded.seconds",
      g,
      id,
      seconds,
    ).run();
  if ((!id && seconds !== undefined) || perMinute !== undefined) {
    const old = await rateConfig(e, g);
    await sql(
      e,
      "INSERT INTO rate_config(g,seconds,per_minute) VALUES(?,?,?) ON CONFLICT(g) DO UPDATE SET seconds=excluded.seconds,per_minute=excluded.per_minute",
      g,
      id ? old.seconds : (seconds ?? old.seconds),
      perMinute ?? old.per_minute,
    ).run();
  }
  const config = await rateConfig(e, g);
  const { results } = await sql(
    e,
    "SELECT channel,seconds FROM channel_rates WHERE g=? ORDER BY channel",
    g,
  ).all();
  return privateData(
    "Default: " +
      config.seconds +
      "s per member per destination channel. Server cap: " +
      config.per_minute +
      " submissions/minute." +
      (results.length
        ? "\nOverrides: " +
          results
            .map((r) => "<#" + r.channel + "> " + r.seconds + "s")
            .join(", ")
        : ""),
  );
}
const approvalConfig = (e, g) =>
  one(e, "SELECT enabled,channel FROM approval_config WHERE g=?", g);
async function setApproval(e, g, cfg, enabled, selected) {
  const prev = await approvalConfig(e, g);
  if (enabled === undefined && !selected)
    return privateData(
      prev?.enabled
        ? "Approval is enabled in <#" + prev.channel + ">."
        : "Approval is off.",
    );
  const on = enabled ?? !!prev?.enabled;
  let id = selected ?? prev?.channel ?? null;
  if (on && !id) {
    try {
      const overwrites = [
        { id: g, type: 0, deny: String(V), allow: "0" },
        { id: e.APPLICATION_ID, type: 1, deny: "0", allow: String(BOT) },
      ];
      if (cfg.role !== "owner")
        overwrites.push({
          id: cfg.role,
          type: 0,
          deny: "0",
          allow: String(V | H | 2048n),
        });
      const c = await api(e, "/guilds/" + g + "/channels", "POST", {
        name: "confession-approvals",
        type: 0,
        permission_overwrites: overwrites,
      });
      check(c?.id, "Discord did not create an approval channel.");
      id = c.id;
    } catch (err) {
      if (err.status === 403)
        throw new Notice(
          "BBC needs Manage Channels to create the approval channel. Alternatively create a private text channel and select it in /approval.",
        );
      throw err;
    }
  }
  if (id && (on || selected)) {
    check(
      id !== cfg.inbox && !(await isFeed(e, g, cfg, id)),
      "Use a separate private approval channel, not a confession feed or logs.",
    );
    await channel(e, g, id, cfg.role);
  }
  check(!on || id, "Select a private approval channel.");
  if (prev?.channel && id !== prev.channel) {
    const outstanding = await one(
      e,
      "SELECT 1 AS pending FROM approval_queue WHERE g=? AND state IN ('pending','processing') AND expires>unixepoch() LIMIT 1",
      g,
    );
    check(
      !outstanding,
      "Resolve or let existing approval requests expire before switching approval channels.",
    );
  }
  await sql(
    e,
    "INSERT INTO approval_config(g,enabled,channel) VALUES(?,?,?) ON CONFLICT(g) DO UPDATE SET enabled=excluded.enabled,channel=excluded.channel",
    g,
    on ? 1 : 0,
    id,
  ).run();
  return privateData(
    on
      ? "Approval enabled in <#" + id + ">. New posts and edits require review."
      : "Approval disabled. Existing requests remain queued for review; they are not published automatically.",
  );
}
async function moderator(e, g, u, cfg, roles) {
  if (cfg.role === "owner") {
    const server = await api(e, "/guilds/" + g);
    check(
      server.owner_id === u,
      "Server owner required. No moderator role is configured.",
    );
  } else {
    check(
      cfg.role !== g && Array.isArray(roles) && roles.includes(cfg.role),
      "Moderator role required. You need <@&" + cfg.role + ">.",
    );
    const member = await api(e, "/guilds/" + g + "/members/" + u);
    check(
      Array.isArray(member.roles) && member.roles.includes(cfg.role),
      "Your moderator access changed during this request. Restart the command.",
    );
  }
  check(
    (await settings(e, g)).role === cfg.role,
    "Your moderator access changed during this request. Restart the command.",
  );
}
async function ownedPost(e, g, u, n) {
  check(Number.isSafeInteger(n) && n > 0, "Enter your post number.");
  const p = await getPost(e, g, n);
  check(
    p?.secret && p.expires > Math.floor(Date.now() / 1000),
    "You can only edit your own post during its 30-day author-link period.",
  );
  const author = await crypt(e, g + ":" + n + ":" + p.feed, p.secret, true);
  check(
    author === u,
    "You can only edit your own post during its 30-day author-link period.",
  );
  check(
    !(await one(e, "SELECT 1 AS poll FROM polls WHERE g=? AND n=?", g, n)),
    "Poll questions and choices cannot be edited after posting.",
  );
  return p;
}
const reactionOptions = { heart: "❤️", like: "👍", support: "🤝" };
function reactionMenu(n) {
  return {
    type: 1,
    components: [
      {
        type: 3,
        custom_id: "react:" + n,
        placeholder: "React anonymously",
        min_values: 1,
        max_values: 1,
        options: [
          { label: "Heart", value: "heart", emoji: { name: "❤️" } },
          { label: "Like", value: "like", emoji: { name: "👍" } },
          { label: "Support", value: "support", emoji: { name: "🤝" } },
          { label: "Remove my reaction", value: "remove" },
        ],
      },
    ],
  };
}
function postComponents(msg, n) {
  check(
    msg?.author?.id && msg.components?.[0]?.type === 17,
    "This post no longer matches a supported confession card.",
  );
  const list = structuredClone(msg.components);
  const card = list[0].components;
  check(
    card[0]?.type === 10 &&
      card[0].content?.includes("#" + n) &&
      card[2]?.type === 10,
    "Could not verify the original post card.",
  );
  return { list, card };
}
async function leasePost(e, g, n, fn) {
  const key = "post-lock:" + g + ":" + n,
    token = crypto.randomUUID();
  check(
    await reserve(e, key, 60, token),
    "Someone is updating this post. Try again in a moment.",
  );
  try {
    return await fn();
  } finally {
    await sql(e, "DELETE FROM transient WHERE k=? AND v=?", key, token).run();
  }
}
async function editPost(e, g, u, n, body) {
  return leasePost(e, g, n, async () => {
    const p = await ownedPost(e, g, u, n);
    await checkPostChannel(e, g, p, true);
    await filterWords(e, g, [body]);
    const msg = await api(e, messages(p.feed) + "/" + p.msg);
    check(
      msg.author?.id === e.APPLICATION_ID,
      "The original message is not owned by Better Confessions.",
    );
    const { list, card } = postComponents(msg, n),
      pref = await prefs(e, g);
    card[2].content =
      pref.style !== "plain" && body.length <= 160 && !body.includes("\n")
        ? "## " + body
        : body;
    if (!card[0].content.endsWith(" · edited")) card[0].content += " · edited";
    await ownedPost(e, g, u, n);
    await api(e, messages(p.feed) + "/" + p.msg, "PATCH", {
      components: list,
      allowed_mentions: mute,
    });
    return { n, feed: p.feed };
  });
}
async function reactionAction(e, g, u, n, kind, i = null) {
  check(
    Number.isSafeInteger(n) &&
      n > 0 &&
      ["heart", "like", "support", "remove"].includes(kind),
    "Choose a reaction.",
  );
  const p = await getPost(e, g, n);
  check(p, "This post is unavailable.");
  await checkPostChannel(e, g, p);
  if (i)
    check(
      i.message?.author?.id === e.APPLICATION_ID &&
        p.msg === i.message.id &&
        p.feed === i.channel_id,
      "This reaction control no longer matches the original post.",
    );
  check(
    p.expires > Math.floor(Date.now() / 1000),
    "Anonymous reactions are closed on this older post.",
  );
  await cooldown(e, g, u, "react");
  await serverCap(e, g, "reaction", 120);
  return leasePost(e, g, n, async () => {
    const current = await getPost(e, g, n);
    check(current?.msg === p.msg, "This post was removed.");
    const msg = await api(e, messages(p.feed) + "/" + p.msg);
    check(
      msg.author?.id === e.APPLICATION_ID,
      "The original message is not owned by Better Confessions.",
    );
    const { list, card } = postComponents(msg, n),
      voter = await tagFor(e, "reaction-voter", [g, n, u]);
    if (kind === "remove")
      await sql(
        e,
        "DELETE FROM post_reactions WHERE g=? AND n=? AND voter=?",
        g,
        n,
        voter,
      ).run();
    else
      await sql(
        e,
        "INSERT INTO post_reactions(g,n,voter,kind) SELECT ?,?,?,? WHERE EXISTS(SELECT 1 FROM posts WHERE g=? AND n=? AND msg IS NOT NULL AND expires>unixepoch()) ON CONFLICT(g,n,voter) DO UPDATE SET kind=excluded.kind",
        g,
        n,
        voter,
        kind,
        g,
        n,
      ).run();
    const { results } = await sql(
      e,
      "SELECT kind,COUNT(*) AS total FROM post_reactions WHERE g=? AND n=? GROUP BY kind",
      g,
      n,
    ).all();
    const totals = Object.fromEntries(
      Object.keys(reactionOptions).map((k) => [
        k,
        results.find((r) => r.kind === k)?.total ?? 0,
      ]),
    );
    // Keep the select separate from Report/Reply; update a single aggregate text display.
    const marker = "**Anonymous reactions:**";
    const idx = card.findIndex(
      (c) => c.type === 10 && c.content?.startsWith(marker),
    );
    const txt = {
      type: 10,
      content:
        marker +
        " " +
        Object.keys(reactionOptions)
          .map((k) => reactionOptions[k] + " " + totals[k])
          .join("   "),
    };
    if (idx >= 0) card[idx] = txt;
    else card.splice(card.length - 1, 0, txt);
    if (
      !card.some(
        (c) =>
          c.type === 1 &&
          c.components?.some((b) => b.custom_id === "react:" + n),
      )
    )
      card.splice(card.length - 1, 0, reactionMenu(n));
    await api(e, messages(p.feed) + "/" + p.msg, "PATCH", {
      components: list,
      allowed_mentions: mute,
    });
    return privateData(
      kind === "remove"
        ? "Your anonymous reaction was removed."
        : "Your anonymous reaction was recorded.",
    );
  });
}
async function closeReactions(e) {
  // Keep aggregate display on Discord; erase pseudonymous voter keys after 30 days.
  await sql(
    e,
    "DELETE FROM post_reactions WHERE EXISTS(SELECT 1 FROM posts p WHERE p.g=post_reactions.g AND p.n=post_reactions.n AND (p.expires<=unixepoch() OR p.msg IS NULL))",
  ).run();
}
async function publishPost(e, g, u, payload) {
  const { body, category, poll, rootN } = payload;
  const cfg = await settings(e, g),
    pref = await prefs(e, g);
  await filterWords(e, g, poll ? [body, ...poll.choices] : [body]);
  let feed = payload.feed;
  const root = rootN ? await getPost(e, g, rootN) : null;
  if (rootN)
    check(
      root?.msg && root.feed === feed,
      "The original confession was removed.",
    );
  check(
    await isFeed(e, g, cfg, feed),
    "The confession feed is no longer enabled.",
  );
  if (!root) {
    check(
      pref.categories.length
        ? pref.categories.includes(category)
        : category === null,
      "Categories changed. Submit a new confession.",
    );
    await channel(e, g, feed);
  } else feed = await replyThread(e, g, root);
  const row = await one(
    e,
    "UPDATE settings SET seq=seq+1 WHERE g=? AND (feed=? OR EXISTS(SELECT 1 FROM extra_feeds WHERE g=? AND feed=?)) AND seq<2147483647 RETURNING seq",
    g,
    payload.feed,
    g,
    payload.feed,
  );
  check(row, "The feed changed or the number limit was reached.");
  const n = row.seq,
    secret = await crypt(e, `${g}:${n}:${feed}`, u);
  const expires = poll
    ? Math.floor(Date.now() / 1000) + poll.hours * 3600
    : null;
  const card = poll
    ? pollCard(n, body, poll.choices, expires, pref, category)
    : confessionCard(n, body, pref, root?.n ?? null, category);
  // Keep Report/Reply as the final action row and put one anonymous reaction menu above it.
  card.components[0].components.splice(
    card.components[0].components.length - 1,
    0,
    reactionMenu(n),
  );
  const msg = await send(e, feed, card);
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
      sql(e, "INSERT INTO clean_controls(g,n) VALUES(?,?)", g, n),
      ...(poll
        ? [
            sql(
              e,
              "INSERT INTO polls(g,n,question,choices,expires) VALUES(?,?,?,?,?)",
              g,
              n,
              body,
              JSON.stringify(poll.choices),
              expires,
            ),
          ]
        : []),
    ]);
  } catch (err) {
    await removeDiscordPost(e, feed, msg.id).catch(() => {});
    throw err;
  }
  if (!root) await refreshPanel(e, g, feed, true).catch(() => {});
  return { n, feed };
}
function queuedCard(id, payload) {
  const { body, poll, edit, rootN, feed, category } = payload;
  const details =
    (edit
      ? "Edit #" + edit
      : rootN
        ? "Reply to #" + rootN
        : poll
          ? "Poll"
          : "Confession") +
    (category ? " · " + category : "") +
    (feed ? " · <#" + feed + ">" : "");
  return {
    flags: 32768,
    components: [
      {
        type: 17,
        accent_color: 0x9899ce,
        components: [
          { type: 10, content: "### Pending approval · " + details },
          { type: 14, divider: true, spacing: 1 },
          {
            type: 10,
            content:
              body +
              (poll
                ? "\n\n" +
                  poll.choices.map((v, i) => i + 1 + ". " + v).join("\n")
                : ""),
          },
          {
            type: 1,
            components: [
              {
                type: 2,
                style: 3,
                label: "Approve",
                custom_id: "approve:" + id,
              },
              { type: 2, style: 4, label: "Reject", custom_id: "reject:" + id },
            ],
          },
        ],
      },
    ],
  };
}
async function queuePost(e, g, u, cfg, payload) {
  const policy = await approvalConfig(e, g);
  check(
    policy?.enabled && policy.channel,
    "Approval settings changed. Please submit again.",
  );
  const count = await one(
    e,
    "SELECT COUNT(*) AS count FROM approval_queue WHERE g=? AND state IN ('pending','processing') AND expires>unixepoch()",
    g,
  );
  check(
    count.count < 50,
    "The server's approval queue is full. Try again after moderators review it.",
  );
  await channel(e, g, policy.channel, cfg.role);
  const id = crypto.randomUUID();
  const secret = await crypt(
    e,
    "approval:" + g + ":" + id,
    JSON.stringify({ ...payload, author: u }),
  );
  await sql(
    e,
    "INSERT INTO approval_queue(g,id,channel,payload,expires) VALUES(?,?,?,?,unixepoch()+259200)",
    g,
    id,
    policy.channel,
    secret,
  ).run();
  let message;
  try {
    message = await send(e, policy.channel, queuedCard(id, payload));
    check(message?.id, "Discord did not confirm the approval request.");
    await sql(
      e,
      "UPDATE approval_queue SET msg=? WHERE g=? AND id=?",
      message.id,
      g,
      id,
    ).run();
  } catch (err) {
    if (message?.id)
      await removeDiscordPost(e, policy.channel, message.id).catch(() => {});
    await sql(e, "DELETE FROM approval_queue WHERE g=? AND id=?", g, id).run();
    throw err;
  }
  return privateData(
    "Submitted privately for moderator approval. Your identity is not shown in the approval queue.",
  );
}
async function decideApproval(e, g, u, cfg, i) {
  const [action, id] = i.data.custom_id.split(":");
  const row = await one(
    e,
    "SELECT * FROM approval_queue WHERE g=? AND id=? AND state='pending' AND expires>unixepoch()",
    g,
    id,
  );
  check(
    row &&
      row.msg === i.message?.id &&
      row.channel === i.channel_id &&
      i.message?.author?.id === e.APPLICATION_ID,
    "This approval request is no longer pending.",
  );
  await moderator(e, g, u, cfg, i.member.roles);
  await channel(e, g, row.channel, cfg.role);
  const claimed = await one(
    e,
    "UPDATE approval_queue SET state='processing' WHERE g=? AND id=? AND state='pending' AND expires>unixepoch() AND EXISTS(SELECT 1 FROM settings WHERE g=? AND role=?) RETURNING payload",
    g,
    id,
    g,
    cfg.role,
  );
  check(claimed, "Another moderator already reviewed this request.");
  const payload = JSON.parse(
    await crypt(e, "approval:" + g + ":" + id, claimed.payload, true),
  );
  let result = null,
    state = "rejected";
  try {
    if (action === "approve") {
      await moderator(e, g, u, cfg, i.member.roles);
      result = payload.edit
        ? await editPost(e, g, payload.author, payload.edit, payload.body)
        : await publishPost(e, g, payload.author, payload);
      state = "approved";
    }
  } catch (err) {
    // Never automatically replay an uncertain publish; avoid duplicate posts.
    await sql(
      e,
      "UPDATE approval_queue SET state='failed',payload=NULL,expires=unixepoch() WHERE g=? AND id=?",
      g,
      id,
    ).run();
    throw new Notice(
      "Approval did not complete. The author may submit again. " + explain(err),
    );
  }
  await sql(
    e,
    "UPDATE approval_queue SET state=?,payload=NULL,expires=unixepoch() WHERE g=? AND id=?",
    state,
    g,
    id,
  ).run();
  await removeDiscordPost(e, row.channel, row.msg).catch(() => {});
  return {
    ...privateData(
      state === "approved"
        ? "Approved and " +
            (payload.edit ? "edited" : "posted") +
            " #" +
            result.n +
            "."
        : "Rejected. The submission was not published.",
    ),
    dm: {
      author: payload.author,
      content:
        state === "approved"
          ? "Your submission was approved: post #" +
            result.n +
            " in server " +
            g +
            "."
          : "Your submission in server " + g + " was rejected by a moderator.",
    },
  };
}
async function cleanApproval(e) {
  await sql(
    e,
    "UPDATE approval_queue SET state='expired',payload=NULL WHERE expires<=unixepoch() AND payload IS NOT NULL",
  ).run();
  const { results } = await sql(
    e,
    "SELECT g,id,channel,msg FROM approval_queue WHERE expires<=unixepoch() ORDER BY expires LIMIT 3",
  ).all();
  for (const r of results)
    try {
      if (r.msg) await removeDiscordPost(e, r.channel, r.msg);
      await sql(
        e,
        "DELETE FROM approval_queue WHERE g=? AND id=?",
        r.g,
        r.id,
      ).run();
    } catch {}
}

const PANEL_HEADING = "## Confess anonymously";
function panelCard() {
  return {
    flags: 32768,
    components: [
      { type: 10, content: PANEL_HEADING },
      {
        type: 1,
        components: [
          { type: 2, style: 1, label: "Confess", custom_id: "compose" },
        ],
      },
    ],
  };
}
// Recognize both the previous single-button panel and the new headed layout.
const isPanel = (e, m) =>
  m?.author?.id === e.APPLICATION_ID &&
  (m.components?.length === 1 ||
    (m.components?.length === 2 &&
      m.components[0].type === 10 &&
      m.components[0].content === PANEL_HEADING)) &&
  m.components.at(-1).type === 1 &&
  m.components.at(-1).components?.length === 1 &&
  m.components.at(-1).components[0].custom_id === "compose";
const isCurrentPanel = (e, m) => isPanel(e, m) && m.components.length === 2;
// One leased update per feed. Delete the previous panel before sending its replacement.
async function refreshPanel(e, g, feed, force = false, remove = false) {
  if (force)
    await sql(
      e,
      "INSERT INTO confess_panels(g,feed,dirty) VALUES(?,?,1) ON CONFLICT(g,feed) DO UPDATE SET dirty=1",
      g,
      feed,
    ).run();
  const key = "panel-lock:" + g + ":" + feed,
    token = crypto.randomUUID();
  if (!(await reserve(e, key, 90, token))) return false;
  try {
    let row = await one(
      e,
      "SELECT msg,dirty FROM confess_panels WHERE g=? AND feed=?",
      g,
      feed,
    );
    const cfg = await one(e, "SELECT * FROM settings WHERE g=?", g);
    const enabled = cfg && (await isFeed(e, g, cfg, feed));
    if (remove || !enabled) {
      if (row?.msg) await removeDiscordPost(e, feed, row.msg);
      await sql(
        e,
        "DELETE FROM confess_panels WHERE g=? AND feed=?",
        g,
        feed,
      ).run();
      return true;
    }
    await channel(e, g, feed);
    const move = force || !!row?.dirty;
    // Recover a recently sent but unrecorded panel after an interrupted request.
    if (!row?.msg) {
      const recent = await api(e, messages(feed) + "?limit=100");
      const found = Array.isArray(recent)
        ? recent.filter((m) => isPanel(e, m))
        : [];
      if (found.length) {
        for (const extra of found.slice(1))
          await removeDiscordPost(e, feed, extra.id);
        row = { ...row, msg: found[0].id };
        await sql(
          e,
          "INSERT INTO confess_panels(g,feed,msg,checked) VALUES(?,?,?,unixepoch()) ON CONFLICT(g,feed) DO UPDATE SET msg=excluded.msg,checked=unixepoch()",
          g,
          feed,
          row.msg,
        ).run();
      }
    }
    if (row?.msg && !move) {
      try {
        const m = await api(e, messages(feed) + "/" + row.msg);
        if (isCurrentPanel(e, m)) {
          await sql(
            e,
            "UPDATE confess_panels SET checked=unixepoch() WHERE g=? AND feed=?",
            g,
            feed,
          ).run();
          return true;
        }
      } catch (err) {
        if (!unknownMessage(err)) throw err;
      }
    }
    // A concurrent confession marks dirty again; the scheduled reconciler moves it later.
    await sql(
      e,
      "INSERT INTO confess_panels(g,feed,msg,checked,dirty) VALUES(?,?,?,unixepoch(),0) ON CONFLICT(g,feed) DO UPDATE SET dirty=0,checked=unixepoch()",
      g,
      feed,
      row?.msg ?? null,
    ).run();
    if (row?.msg) await removeDiscordPost(e, feed, row.msg);
    await sql(
      e,
      "UPDATE confess_panels SET msg=NULL WHERE g=? AND feed=?",
      g,
      feed,
    ).run();
    const nonce = crypto.randomUUID().replaceAll("-", "").slice(0, 24);
    const fresh = await send(e, feed, {
      ...panelCard(),
      nonce,
      enforce_nonce: true,
    });
    try {
      check(fresh?.id, "Discord did not return the Confess panel ID.");
      await sql(
        e,
        "UPDATE confess_panels SET msg=?,checked=unixepoch() WHERE g=? AND feed=?",
        fresh.id,
        g,
        feed,
      ).run();
    } catch (err) {
      if (fresh?.id) await removeDiscordPost(e, feed, fresh.id).catch(() => {});
      throw err;
    }
    return true;
  } catch (err) {
    await sql(
      e,
      "UPDATE confess_panels SET dirty=1,checked=unixepoch() WHERE g=? AND feed=?",
      g,
      feed,
    )
      .run()
      .catch(() => {});
    throw err;
  } finally {
    await sql(e, "DELETE FROM transient WHERE k=? AND v=?", key, token).run();
  }
}
async function maintainPanels(e) {
  const g = e.GUILD_ID;
  if (!g) return;
  const cfg = await one(e, "SELECT * FROM settings WHERE g=?", g);
  if (!cfg) return;
  const active = await feeds(e, g, cfg);
  const { results: stored } = await sql(
    e,
    "SELECT feed,msg,checked,dirty FROM confess_panels WHERE g=? ORDER BY dirty DESC,checked",
    g,
  ).all();
  // Reconcile at most two panels each scheduled run to bound Discord API usage.
  const missing = active.filter(
    (id) => !stored.find((r) => r.feed === id && r.msg),
  );
  const stale = stored
    .filter((r) => !active.includes(r.feed))
    .map((r) => r.feed);
  const candidates = [
    ...new Set([
      ...missing,
      ...stale,
      ...stored.filter((r) => active.includes(r.feed)).map((r) => r.feed),
    ]),
  ].slice(0, 2);
  for (const feed of candidates)
    try {
      await refreshPanel(e, g, feed, false, !active.includes(feed));
    } catch {}
  // Gradually remove old per-message Confess controls without changing post content.
  const { results: legacy } = await sql(
    e,
    "SELECT p.n,p.feed,p.msg FROM posts p LEFT JOIN clean_controls c ON c.g=p.g AND c.n=p.n WHERE p.g=? AND p.msg IS NOT NULL AND c.n IS NULL ORDER BY p.n LIMIT 4",
    g,
  ).all();
  for (const p of legacy)
    try {
      let msg;
      try {
        msg = await api(e, messages(p.feed) + "/" + p.msg);
      } catch (err) {
        if (!unknownMessage(err)) throw err;
      }
      if (
        msg?.author?.id === e.APPLICATION_ID &&
        Array.isArray(msg.components)
      ) {
        let changed = false;
        function strip(list) {
          return list.flatMap((c) => {
            if (c.custom_id === "compose") {
              changed = true;
              return [];
            }
            if (Array.isArray(c.components)) {
              const components = strip(c.components);
              if (c.type === 1 && !components.length) return [];
              return [{ ...c, components }];
            }
            return [c];
          });
        }
        const components = strip(msg.components);
        if (changed)
          await api(e, messages(p.feed) + "/" + p.msg, "PATCH", {
            components,
            allowed_mentions: mute,
          });
      }
      await sql(
        e,
        "INSERT OR IGNORE INTO clean_controls(g,n) VALUES(?,?)",
        g,
        p.n,
      ).run();
    } catch {}
}
function pollModal(feed, p, hours) {
  const data = composeModal(feed, p);
  data.title = "Anonymous poll";
  data.custom_id = "poll:" + feed + ":" + hours;
  data.components = data.components.filter(
    (c) => c.component?.custom_id !== "body",
  );
  data.components.push(
    {
      type: 18,
      label: "Question",
      component: {
        type: 4,
        style: 1,
        custom_id: "question",
        required: true,
        max_length: 200,
      },
    },
    {
      type: 18,
      label: "Choices (2–5, one per line)",
      component: {
        type: 4,
        style: 2,
        custom_id: "choices",
        required: true,
        max_length: 410,
        placeholder: "First choice\nSecond choice",
      },
    },
  );
  return data;
}
function pollCard(n, question, choices, expires, p, category) {
  const card = confessionCard(n, question, p, null, category);
  const list = card.components[0].components;
  list[0].content = "### Poll #" + n + (category ? " · " + category : "");
  list[2].content =
    question +
    "\n\n" +
    choices.map((v, i) => i + 1 + ". " + v).join("\n") +
    "\n\nVoting closes <t:" +
    expires +
    ":R>. Votes are private.";
  list.splice(4, 0, {
    type: 1,
    components: [
      {
        type: 3,
        custom_id: "pollvote:" + n,
        placeholder: "Cast or change your vote",
        min_values: 1,
        max_values: 1,
        options: choices.map((label, i) => ({ label, value: String(i) })),
      },
    ],
  });
  list.at(-1).components.unshift({
    type: 2,
    style: 2,
    label: "Results",
    custom_id: "pollresults:" + n,
  });
  return card;
}
async function closePolls(e) {
  // Snapshot aggregate totals, then remove the pseudonymous voter keys.
  await e.DB.batch([
    sql(
      e,
      "UPDATE polls SET final=(SELECT json_group_array(total) FROM (SELECT (SELECT COUNT(*) FROM poll_votes v WHERE v.g=polls.g AND v.n=polls.n AND v.choice=CAST(j.key AS INTEGER)) AS total FROM json_each(polls.choices) j ORDER BY CAST(j.key AS INTEGER))) WHERE final IS NULL AND expires<=unixepoch()",
    ),
    sql(
      e,
      "DELETE FROM poll_votes WHERE EXISTS(SELECT 1 FROM polls p WHERE p.g=poll_votes.g AND p.n=poll_votes.n AND p.final IS NOT NULL)",
    ),
  ]);
}
async function pollAction(e, g, u, i) {
  const [action, id] = i.data.custom_id.split(":");
  const n = Number(id);
  const post = await getPost(e, g, n);
  check(
    post &&
      i.message?.author?.id === e.APPLICATION_ID &&
      post.msg === i.message.id &&
      post.feed === i.channel_id,
    "This poll is no longer available.",
  );
  const p = await one(e, "SELECT * FROM polls WHERE g=? AND n=?", g, n);
  check(p, "This poll is no longer available.");
  const choices = JSON.parse(p.choices);
  if (action === "pollvote") {
    const option = i.data.values?.[0],
      choice = Number(option);
    check(
      typeof option === "string" &&
        /^[0-4]$/.test(option) &&
        choices[choice] !== undefined,
      "Choose one of this poll's options.",
    );
    await serverCap(e, g, "poll-vote", 180);
    const voter = await tagFor(e, "poll-voter", [g, n, u]);
    const result = await one(
      e,
      "INSERT INTO poll_votes(g,n,voter,choice) SELECT ?,?,?,? WHERE EXISTS(SELECT 1 FROM polls q JOIN posts p ON p.g=q.g AND p.n=q.n WHERE q.g=? AND q.n=? AND q.expires>unixepoch() AND q.final IS NULL AND p.msg IS NOT NULL) ON CONFLICT(g,n,voter) DO UPDATE SET choice=excluded.choice RETURNING choice",
      g,
      n,
      voter,
      choice,
      g,
      n,
    );
    check(result, "Voting has closed.");
    return privateData(
      "Your vote was recorded privately. You can change it until the poll closes.",
    );
  }
  check(action === "pollresults");
  const latest = await one(
    e,
    "SELECT expires,COALESCE(final,(SELECT json_group_array(total) FROM (SELECT (SELECT COUNT(*) FROM poll_votes v WHERE v.g=polls.g AND v.n=polls.n AND v.choice=CAST(j.key AS INTEGER)) AS total FROM json_each(choices) j ORDER BY CAST(j.key AS INTEGER)))) AS totals FROM polls WHERE g=? AND n=?",
    g,
    n,
  );
  check(latest, "This poll is no longer available.");
  const counts = JSON.parse(latest.totals);
  const total = counts.reduce((a, b) => a + b, 0);
  return privateData(
    "Poll #" +
      n +
      " · " +
      total +
      " vote" +
      (total === 1 ? "" : "s") +
      "\n" +
      choices
        .map(
          (c, i) =>
            c +
            " · " +
            counts[i] +
            " (" +
            (total ? Math.round((counts[i] * 100) / total) : 0) +
            "%)",
        )
        .join("\n") +
      (latest.expires <= Math.floor(Date.now() / 1000)
        ? "\nVoting closed."
        : "\nCloses <t:" + latest.expires + ":R>."),
  );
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
const tutorialPages = {
  members: [
    "## Better Confessions · Members",
    "**1. Confess** — Click the Confess button in a configured feed, or use `/confess`. Choose a category if prompted and submit privately.",
    "**2. Reply** — Click Reply or use `/reply number:` to reply anonymously in the confession’s public thread.",
    "**3. Poll** — Use `/poll`, enter a question and 2–5 choices (one per line), and choose a duration. Vote using the poll menu; you can change your vote or check Results.",
    "**4. Report** — Click Report or run `/report` to flag a post privately. Do not share anyone’s private information.",
    "**5. Edit or delete** — Use `/edit number:` or `/self-delete number:` for your own message within 30 days. Polls cannot be edited. Anonymous reactions are available from the reaction menu. When approval is enabled, submissions and edits will be reviewed first.",
    "**Privacy:** Posts and threads are public, but your account is not shown to readers. Moderators can check the author for 30 days only after a public identity-check notice. Operators with the keys and database may access stored IDs. Use `/privacy` for details and `/audit` for checks. Avoid sharing identifying details.",
  ].join("\n\n"),
  moderators: [
    "## Better Confessions · Moderators",
    "**Review reports** — `/reports status:open` shows your private queue. Use `/resolve report: outcome:` to close a report.",
    "**Remove harmful posts** — `/redact number:` deletes a post and erases the stored author link. For a Post removed resolution, redact before resolving.",
    "**Check an author** — Use `/reveal number: reason:` only when necessary, then confirm. BBC posts a public notice with your name and reason before revealing the ID privately. The check is logged in `/audit` and the author is notified when possible.",
    "**Approval queue** — If enabled, use Approve or Reject on the private queue card. Author IDs are not shown.",
    "**Remember:** Author links expire after 30 days. Do not share identities or reports outside the moderation team. Access requires the configured moderator role, or the server owner if no role was set.",
  ].join("\n\n"),
  setup: [
    "## Better Confessions · Server setup",
    "**1. Configure** — Run `/setup feed: moderators: logs:`. Choose a public text channel, optional moderator role and separate private logs channel.",
    "**2. Give BBC permissions** — View Channel, Read Message History, Send Messages, Embed Links, Create Public Threads and Send Messages in Threads. Keep your logs channel private.",
    "**3. Manage feeds** — `/feeds action:add channel:` enables another channel (up to 10). Use `/panel` if the single Confess button needs refreshing.",
    "**4. Customize** — `/appearance` changes the post heading/color/style. `/categories values:`, `/word-filter values:` and `/reveal-reasons values:` accept entries separated by |. Use off for categories/filters, default for reveal reasons.",
    "**5. Test** — Try a harmless confession, reply, poll and private report using test accounts. Confirm that a non-moderator cannot check identities. Keep a private logs channel and review reports regularly.",
    "**6. Dashboard** — Use `/dashboard` for Discord sign-in, feed settings, approval and rate limits. `/approval enabled:true` creates an optional private queue; `/rate-limit` configures cooldowns and the server cap. Configuration requires Manage Server or Administrator.",
  ].join("\n\n"),
};
function tutorialPage(topic = "members") {
  check(
    Object.hasOwn(tutorialPages, topic),
    "Choose Members, Moderators or Server setup.",
  );
  return {
    ...privateData(tutorialPages[topic]),
    components: [
      {
        type: 1,
        components: [
          ["members", "Members"],
          ["moderators", "Moderators"],
          ["setup", "Server setup"],
        ].map(([id, label]) => ({
          type: 2,
          style: id === topic ? 1 : 2,
          label,
          custom_id: "tutorial:" + id,
          disabled: id === topic,
        })),
      },
    ],
  };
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
  const pollForm =
    i.type === 5 && /^poll:[0-9A-Za-z]+:[0-9]+$/.test(d.custom_id);
  const cmd = reportForm
    ? "report"
    : i.type === 5
      ? "submit"
      : i.type === 3
        ? "confirm"
        : d.name;
  if (cmd === "privacy") return privateData(privacy);
  if (cmd === "tutorial") return tutorialPage(options.topic);
  if (cmd === "setup") {
    requireManager(i);
    const { feed, logs: reports = null, moderators = "owner" } = options;
    check(feed, "Choose a primary confession channel.");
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
    const approval = await approvalConfig(e, g);
    if (approval?.channel) {
      check(
        feed !== approval.channel && reports !== approval.channel,
        "Keep the approval channel separate from feeds and logs.",
      );
      if (
        approval.enabled ||
        (await one(
          e,
          "SELECT 1 AS pending FROM approval_queue WHERE g=? AND state IN ('pending','processing') AND expires>unixepoch() LIMIT 1",
          g,
        ))
      )
        await channel(e, g, approval.channel, moderators);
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
    await refreshPanel(e, g, feed).catch(() => {});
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
  if (cmd === "dashboard")
    return {
      ...privateData(
        "Open the server administration dashboard. Sign in with Discord; only server managers can change configuration.",
      ),
      components: [
        {
          type: 1,
          components: [
            {
              type: 2,
              style: 5,
              label: "Open dashboard",
              url: new URL("/dashboard", e.INTERACTIONS_URL).href,
            },
          ],
        },
      ],
    };
  if (cmd === "rate-limit") {
    requireManager(i);
    return setRates(e, g, cfg, options);
  }
  if (cmd === "approval") {
    requireManager(i);
    return setApproval(e, g, cfg, options.enabled, options.channel);
  }
  if (i.type === 3 && /^(?:approve|reject):[0-9a-f-]{36}$/.test(d.custom_id))
    return decideApproval(e, g, u, cfg, i);
  if (cmd === "react" || (i.type === 3 && /^react:[0-9]+$/.test(d.custom_id)))
    return reactionAction(
      e,
      g,
      u,
      cmd === "react" ? options.number : Number(d.custom_id.split(":")[1]),
      cmd === "react" ? options.reaction : d.values?.[0],
      cmd === "react" ? null : i,
    );
  if (i.type === 5 && /^edit:[0-9]+$/.test(d.custom_id)) {
    const n = Number(d.custom_id.split(":")[1]),
      post = await ownedPost(e, g, u, n),
      body = safeBody(modalValue(d, "body"));
    await filterWords(e, g, [body]);
    const root = await rootPost(e, g, post);
    await cooldown(e, g, u, "publish", post.feed, root?.feed ?? post.feed);
    await serverCap(e, g, "publish", (await rateConfig(e, g)).per_minute);
    await dedupe(e, g, u, body);
    if ((await approvalConfig(e, g))?.enabled)
      return queuePost(e, g, u, cfg, { edit: n, body });
    await editPost(e, g, u, n, body);
    return privateData("Edited post #" + n + ".");
  }
  if (i.type === 3 && /^poll(?:vote|results):[0-9]+$/.test(d.custom_id))
    return pollAction(e, g, u, i);
  if (cmd === "word-filter") {
    requireManager(i);
    if (options.values !== undefined) {
      const words = filterInput(options.values);
      await sql(
        e,
        "INSERT INTO word_filters(g,words) VALUES(?,?) ON CONFLICT(g) DO UPDATE SET words=excluded.words",
        g,
        JSON.stringify(words),
      ).run();
    }
    const row = await one(e, "SELECT words FROM word_filters WHERE g=?", g);
    const words = JSON.parse(row?.words ?? "[]");
    return privateData(
      words.length
        ? "Word filter (" +
            words.length +
            "): " +
            words.join(" | ").slice(0, 1850)
        : "Word filter is off.",
    );
  }
  if (cmd === "panel") {
    requireManager(i);
    const feed =
      options.channel ??
      ((await isFeed(e, g, cfg, i.channel_id ?? "")) ? i.channel_id : cfg.feed);
    check(
      await isFeed(e, g, cfg, feed),
      "Select a configured confession feed.",
    );
    const done = await refreshPanel(e, g, feed, true);
    return privateData(
      done
        ? "Refreshed the single Confess panel in <#" + feed + ">."
        : "The panel is already being refreshed. Try again shortly.",
    );
  }
  if (
    cmd === "self-delete" ||
    (i.type === 3 && /^self-delete:[0-9a-f-]{36}$/.test(d.custom_id))
  ) {
    const confirmation = i.type === 3;
    let n = options.number;
    if (confirmation) {
      const ticket = await one(
        e,
        "DELETE FROM transient WHERE k=? AND expires>unixepoch() RETURNING v",
        "self-delete:" + g + ":" + u + ":" + d.custom_id,
      );
      check(
        ticket,
        "This private confirmation expired or belongs to another member. Run /self-delete again.",
      );
      n = Number(ticket.v);
    }
    check(Number.isSafeInteger(n) && n > 0, "Enter your post number.");
    const post = await getPost(e, g, n);
    const tag = await tagFor(e, "self-delete", [g, n, u]);
    const claim = await one(
      e,
      "SELECT tag FROM self_delete_claims WHERE g=? AND n=? AND expires>unixepoch()",
      g,
      n,
    );
    let owns = claim?.tag === tag;
    if (!owns && post?.secret && post.expires > Math.floor(Date.now() / 1000)) {
      const author = await crypt(
        e,
        g + ":" + n + ":" + post.feed,
        post.secret,
        true,
      );
      owns = author === u;
    }
    check(
      post && owns,
      "You can only delete your own post while its author link is available (30 days).",
    );
    if (!confirmation) {
      const id = "self-delete:" + crypto.randomUUID();
      await reserve(e, "self-delete:" + g + ":" + u + ":" + id, 60, String(n));
      return {
        ...privateData(
          "Permanently remove your post #" +
            n +
            "? This does not remove screenshots, backups or other members' replies. Confirm within 60 seconds.",
        ),
        components: [
          {
            type: 1,
            components: [
              { type: 2, style: 4, label: "Delete my post", custom_id: id },
            ],
          },
        ],
      };
    }
    // Erase the revealable identity first; retain only an expiring retry tag if Discord deletion fails.
    if (!claim)
      await e.DB.batch([
        sql(
          e,
          "INSERT OR IGNORE INTO self_delete_claims(g,n,tag,expires) SELECT g,n,?,expires FROM posts WHERE g=? AND n=? AND secret=? AND expires>unixepoch()",
          tag,
          g,
          n,
          post.secret,
        ),
        sql(
          e,
          "UPDATE posts SET secret=NULL WHERE g=? AND n=? AND EXISTS(SELECT 1 FROM self_delete_claims WHERE g=? AND n=? AND tag=? AND expires>unixepoch())",
          g,
          n,
          g,
          n,
          tag,
        ),
      ]);
    check(
      (
        await one(
          e,
          "SELECT tag FROM self_delete_claims WHERE g=? AND n=? AND expires>unixepoch()",
          g,
          n,
        )
      )?.tag === tag,
      "Your author link expired or the post was removed.",
    );
    try {
      await removeDiscordPost(e, post.feed, post.msg);
    } catch {
      return privateData(
        "Your identity has been erased, but Discord could not remove the message. Restore the bot's access and retry /self-delete.",
      );
    }
    await removePostData(e, g, n);
    return privateData(
      "Deleted your post #" + n + " and erased its stored author link.",
    );
  }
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
        await refreshPanel(e, g, id, false, true).catch(() => {});
        return privateData("Removed <#" + id + "> from confession feeds.");
      }
      check(
        action === "add" &&
          id !== cfg.inbox &&
          id !== (await approvalConfig(e, g))?.channel,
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
      await refreshPanel(e, g, id).catch(() => {});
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
    let poll = null;
    const body = safeBody(
      (pollForm ? modalValue(d, "question") : modalValue(d, "body")) ??
        d.components?.find((x) => typeof x.component?.value === "string")
          ?.component?.value,
    );
    if (pollForm) {
      const hours = Number(d.custom_id.split(":")[2]);
      check(
        Number.isSafeInteger(hours) && hours >= 1 && hours <= 168,
        "Poll duration must be between 1 and 168 hours.",
      );
      const raw = modalValue(d, "choices");
      check(typeof raw === "string", "Enter two to five choices.");
      const choices = raw
        .split(/\r?\n/)
        .map((v) => v.trim())
        .filter(Boolean)
        .map(safeBody);
      check(
        body.length <= 200 &&
          choices.length >= 2 &&
          choices.length <= 5 &&
          choices.every((v) => v.length <= 80) &&
          new Set(choices.map(normalizedWords)).size === choices.length,
        "Use a question up to 200 characters and two to five distinct choices up to 80 characters each.",
      );
      poll = { choices, hours };
    }
    await filterWords(e, g, poll ? [body, ...poll.choices] : [body]);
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
      check(
        pollForm || /^confess:[0-9A-Za-z]+$/.test(d.custom_id),
        "Reopen /confess or /poll.",
      );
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
    // A thread inherits its parent feed's configurable cooldown but has its own key.
    await cooldown(e, g, u, "publish", root?.msg ?? feed, root?.feed ?? feed);
    await serverCap(e, g, "publish", (await rateConfig(e, g)).per_minute);
    await dedupe(
      e,
      g,
      u,
      poll ? JSON.stringify([body, ...poll.choices]) : body,
    );
    const payload = {
      feed: root?.feed ?? feed,
      rootN: root?.n ?? null,
      body,
      category,
      poll,
    };
    if ((await approvalConfig(e, g))?.enabled)
      return queuePost(e, g, u, cfg, payload);
    const posted = await publishPost(e, g, u, payload);
    return privateData(`Posted #${posted.n} in <#${posted.feed}>.`);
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
    await removePostData(e, g, n);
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
    if (
      path === "/dashboard" ||
      path === "/oauth/login" ||
      path === "/oauth/callback"
    )
      try {
        return await dashboard(req, e, {
          sql,
          one,
          crypt,
          tagFor,
          reserve,
          check,
          api,
          settings,
          prefs,
          rateConfig,
          approvalConfig,
          feeds,
          handle,
          explain,
          parseLabels,
          filterInput,
        });
      } catch {
        return new Response("Dashboard could not complete the request.", {
          status: 503,
          headers: { "Cache-Control": "no-store" },
        });
      }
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
    if (
      button &&
      /^tutorial:(members|moderators|setup)$/.test(i.data.custom_id)
    )
      return Response.json({
        type: 7,
        data: tutorialPage(i.data.custom_id.split(":")[1]),
      });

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
      if (i.type === 2 && i.data.name === "edit") {
        const n = i.data.options?.find((o) => o.name === "number")?.value;
        const p = await ownedPost(e, g, i.member.user.id, n);
        const msg = await api(e, messages(p.feed) + "/" + p.msg);
        check(
          msg.author?.id === e.APPLICATION_ID,
          "The original message is no longer available.",
        );
        const { card } = postComponents(msg, n);
        const value = card[2].content.replace(/^## /, "");
        return Response.json({
          type: 9,
          data: {
            title: "Edit post #" + n,
            custom_id: "edit:" + n,
            components: [
              {
                type: 18,
                label: "Your updated message",
                component: {
                  type: 4,
                  style: 2,
                  custom_id: "body",
                  required: true,
                  max_length: 1800,
                  value,
                },
              },
            ],
          },
        });
      }
      if (
        (i.type === 2 && ["confess", "poll"].includes(i.data.name)) ||
        (button && i.data.custom_id === "compose")
      ) {
        const cfg = await settings(e, g);
        if (button) {
          const panel = await one(
            e,
            "SELECT msg FROM confess_panels WHERE g=? AND feed=?",
            g,
            i.channel_id,
          );
          check(
            panel?.msg === i.message.id,
            "Use the current Confess panel or /confess.",
          );
        }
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
          data:
            i.data.name === "poll"
              ? pollModal(
                  feed,
                  await prefs(e, g),
                  i.data.options?.find((o) => o.name === "hours")?.value ?? 24,
                )
              : composeModal(feed, await prefs(e, g)),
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
