import { commands, form } from "./forms.mjs";
const enc = new TextEncoder(),
  text = (s) => enc.encode(s);
const hex = (b) =>
  Array.from(new Uint8Array(b), (n) => n.toString(16).padStart(2, "0")).join(
    "",
  );
const bytes = (s) => Uint8Array.from(s.match(/../g), (v) => parseInt(v, 16));
const reasons = commands
  .find((c) => c.name === "report")
  .options.find((x) => x.name === "reason")
  .choices.map((x) => x.value);
const privacy =
  "Posts are public. The bot encrypts your ID for 30 days or until redaction. A moderator must announce a check in the original feed before receiving your ID. /audit lists attempts. Operators with keys and data can access IDs. Discord, backups and screenshots can retain data. Avoid identifying details.";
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
      ". Check View Channel, Read Message History, Send Messages and Embed Links under Edit Channel → Permissions."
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
const mute = { parse: [] };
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
  const key = e.GUILD_ID + ":4";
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
async function cooldown(e, g, user, action) {
  const k = hex(
    await crypto.subtle.sign(
      "HMAC",
      await derive(e, "limits"),
      text([g, user, action].join(":")),
    ),
  );
  if (!(await reserve(e, k, action === "publish" ? 60 : 30))) {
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
          publish: "posting another confession.",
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
export function confessionCard(n, body) {
  const content =
    body.length <= 160 && !body.includes("\n") ? "## " + body : body;
  return {
    flags: 32768,
    components: [
      {
        type: 17,
        accent_color: 0x9899ce,
        components: [
          { type: 10, content: "### Confession #" + n },
          { type: 14, divider: true, spacing: 1 },
          { type: 10, content },
          { type: 14, divider: false, spacing: 2 },
          {
            type: 1,
            components: [
              { type: 2, style: 1, label: "Confess", custom_id: "compose" },
              { type: 2, style: 2, label: "Report", custom_id: "report:" + n },
            ],
          },
        ],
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
  const cmd = reportForm
    ? "report"
    : i.type === 5
      ? "submit"
      : i.type === 3
        ? "confirm"
        : d.name;
  if (cmd === "privacy") return privateData(privacy);
  if (cmd === "setup") {
    check(
      BigInt(i.member.permissions) & 40n,
      "Only members with Manage Server can run /setup. Ask a server manager to configure the feed.",
    );
    const { feed, logs: reports = null, moderators = "owner" } = options;
    check(feed !== reports, "Choose a separate private logs channel.");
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
      "SELECT *,EXISTS(SELECT 1 FROM delivered WHERE audit_id=audit.id) AS completed FROM audit WHERE g=? AND id<CAST(? AS INTEGER) ORDER BY id DESC LIMIT 10",
      g,
      cursor,
    ).all();
    return privateData(
      results.length
        ? "Logged attempts, including failures. Use /audit before for older checks.\n" +
            results
              .map(
                (a) =>
                  `Audit #${a.id} · <t:${a.ts}:R> · <@${a.mod}> · #${a.n} · ${a.reason} · ${a.completed ? "Revealed" : "Requested"}`,
              )
              .join("\n")
        : "No logged checks in this range.",
    );
  }
  const cfg = await settings(e, g);
  if (cmd === "submit") {
    check(
      d.custom_id === "confess:" + cfg.feed,
      "Feed changed. Reopen /confess.",
    );
    const body = d.components[0]?.component?.value?.trim();
    check(body, "Your confession is empty. Enter some text before submitting.");
    check(
      body.length <= 1800,
      "Shorten your confession to 1,800 characters or fewer.",
    );
    check(
      !/(https?:|www\.|discord\.gg)/i.test(body),
      "Remove web links and Discord invites before submitting.",
    );
    check(
      !/(<[@#]|@everyone|@here)/i.test(body),
      "Remove user, role and channel mentions before submitting.",
    );
    await channel(e, g, cfg.feed);
    await cooldown(e, g, u, "publish");
    const row = await one(
      e,
      "UPDATE settings SET seq=seq+1 WHERE g=? AND feed=? RETURNING seq",
      g,
      cfg.feed,
    );
    check(row, "The feed changed before posting. Open /confess again.");
    const n = row.seq;
    const secret = await crypt(e, `${g}:${n}:${cfg.feed}`, u);
    const msg = await send(e, cfg.feed, confessionCard(n, body));
    try {
      await sql(
        e,
        "INSERT INTO posts VALUES(?,?,?,?,?,unixepoch()+2592000)",
        g,
        n,
        cfg.feed,
        msg.id,
        secret,
      ).run();
    } catch (err) {
      await api(e, messages(cfg.feed) + "/" + msg.id, "DELETE");
      throw err;
    }
    return privateData(`Posted #${n} in <#${cfg.feed}>.`);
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
        cfg.role !== g && i.member.roles.includes(cfg.role),
        "Moderator role required. You need <@&" +
          cfg.role +
          "> to use this command.",
      );
      const member = await api(e, "/guilds/" + g + "/members/" + u);
      check(
        member.roles.includes(cfg.role),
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
      "For before, enter the number after Report # without the # sign.",
    );
    const { results } = await sql(
      e,
      "SELECT r.id,r.n,r.reason,p.feed,p.msg FROM reports r JOIN posts p ON p.g=r.g AND p.n=r.n WHERE r.g=? AND r.id<CAST(? AS INTEGER) AND r.expires>unixepoch() AND p.msg IS NOT NULL ORDER BY r.id DESC LIMIT 10",
      g,
      before,
    ).all();
    return privateData(
      results.length
        ? results
            .map(
              (r) =>
                "Report #" +
                r.id +
                " · " +
                r.reason +
                " · [Confession #" +
                r.n +
                "](https://discord.com/channels/" +
                g +
                "/" +
                r.feed +
                "/" +
                r.msg +
                ")",
            )
            .join("\n")
        : "No recent reports.",
    );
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
    "SELECT feed,msg,secret IS NOT NULL AND expires>unixepoch() AS live FROM posts WHERE g=? AND n=? AND msg IS NOT NULL",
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
    await sql(
      e,
      "INSERT INTO reports(g,n,reason,expires) VALUES(?,?,?,unixepoch()+2592000)",
      g,
      n,
      reason,
    ).run();
    await log(
      `Reported #${n} · ${reason}\nhttps://discord.com/channels/${g}/${feed}/${msg}`,
    );
    return privateData("Report delivered privately.");
  }
  await authorize();
  if (cmd === "redact") {
    await sql(e, "UPDATE posts SET secret=NULL WHERE g=? AND n=?", g, n).run();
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
  check(reasons.includes(reason), "Choose a reason from the /reveal menu.");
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
  await channel(e, g, feed);
  await cooldown(e, g, u, "check");
  const audit = await one(
    e,
    "INSERT INTO audit(g,n,mod,reason) VALUES(?,?,?,?) RETURNING id",
    g,
    n,
    u,
    reason,
  );
  check(audit, "Could not record this check in /audit. No identity was shown.");
  const content = `<@${u}> checked confession #${n} · ${reason} · Audit #${audit.id}`;
  await log(
    `<@${u}> requested an ID check on #${n} · ${reason} · Audit #${audit.id}`,
    true,
  );
  const notice = await send(e, feed, {
    content,
    allowed_mentions: { users: [u] },
  });
  check(
    notice.id && notice.channel_id === feed,
    "Discord did not confirm the notice in the original feed. No identity was shown.",
  );
  await authorize();
  await channel(e, g, feed);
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
    if (!i.guild_id || !i.member || !i.id || ![2, 3, 5].includes(i.type))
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
      if (
        (i.type === 2 && i.data.name === "confess") ||
        (button && i.data.custom_id === "compose")
      ) {
        const cfg = await one(
          e,
          "SELECT feed FROM settings WHERE g=?",
          i.guild_id,
        );
        if (button && cfg?.feed !== i.channel_id)
          return reply("The feed changed. Use /confess.");
        return cfg
          ? Response.json({
              type: 9,
              data: { ...form, custom_id: "confess:" + cfg.feed },
            })
          : reply("Ask an administrator to run /setup first.");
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
