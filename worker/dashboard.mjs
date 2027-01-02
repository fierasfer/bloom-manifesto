// Server-rendered BBC dashboard. The browser never receives a Discord OAuth token.
// Only a short-lived, encrypted session containing the verified account and eligible guilds persists.
const esc = (x) =>
  String(x ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
const token = () =>
  Array.from(crypto.getRandomValues(new Uint8Array(32)), (n) =>
    n.toString(16).padStart(2, "0"),
  ).join("");
const cookie = (name, value, age) =>
  name +
  "=" +
  value +
  "; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=" +
  age;
const cookies = (req) =>
  Object.fromEntries(
    (req.headers.get("cookie") ?? "")
      .split(";")
      .map((s) => s.trim().split(/=(.*)/s).slice(0, 2))
      .filter((a) => a.length === 2),
  );
const headers = {
  "Content-Type": "text/html;charset=utf-8",
  "Cache-Control": "no-store",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "Content-Security-Policy":
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
};
const css = `*{box-sizing:border-box}body{margin:0;background:#101116;color:#e9e9f0;font-family:system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;font-size:14px;line-height:1.55}a{color:#b0b5ff;text-decoration:none}header{height:65px;border-bottom:1px solid #282a34;display:flex;align-items:center;justify-content:space-between;padding:0 5vw;gap:12px;background:#15161d}.brand{display:flex;align-items:center;gap:10px;font-weight:700}.mark{width:30px;height:30px;border-radius:9px;background:#9698ce;color:#171722;display:grid;place-items:center;font-size:17px}.subtle{color:#9b9dad}.layout{display:grid;grid-template-columns:220px minmax(0,1fr);max-width:1220px;margin:auto;min-height:calc(100vh - 65px)}aside{border-right:1px solid #282a34;padding:32px 18px}aside nav{display:grid;gap:5px}aside a{display:block;padding:9px 12px;color:#c7c8d5;border-radius:8px;overflow-wrap:anywhere}aside a.active{background:#252637;color:#d7d8ff;border:1px solid #3c3e55}main{padding:38px clamp(20px,4vw,52px);min-width:0}.login{max-width:520px;margin:9vh auto;padding:35px}.login .mark{width:52px;height:52px;border-radius:16px;font-size:26px}h1{font-size:30px;letter-spacing:-.7px;margin:0 0 8px;line-height:1.25}h2{font-size:17px;margin:0 0 18px;letter-spacing:-.2px}h3{font-size:13px;margin:0 0 12px}.card{background:#191b24;border:1px solid #2c2e3a;border-radius:13px;padding:22px;margin:16px 0}.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}.fields{display:grid;gap:14px}label{display:grid;gap:6px;color:#d9dbe6;font-weight:550;font-size:13px}input,select,textarea{font:inherit;width:100%;border-radius:7px;border:1px solid #373945;padding:9px 11px;color:#eee;background:#101116;min-width:0}input[type=color]{height:42px;padding:4px}textarea{min-height:72px;resize:vertical}button,.btn{background:#999bdc;color:#171725;border:0;border-radius:7px;display:inline-flex;padding:10px 15px;font:600 13px system-ui;cursor:pointer;align-items:center;justify-content:center;white-space:normal}.secondary{background:#2a2c39;color:#f0f0f7;border:1px solid #383b49}.inline{display:inline-flex;gap:8px;align-items:center}.inline form{margin:0}.actions{display:flex;justify-content:flex-end;margin-top:15px;gap:8px}.pill{display:inline-block;border-radius:999px;padding:4px 9px;background:#242837;color:#b9c4df;font-size:12px}.ok{border:1px solid #355c4d;background:#172a24;color:#b7e6cb;padding:10px 12px;border-radius:8px}.error{border:1px solid #6c454c;background:#301f25;color:#fac7cb;padding:10px 12px;border-radius:8px;white-space:pre-wrap}.small{font-size:12px}.list{display:grid;gap:8px}.line{display:flex;justify-content:space-between;align-items:center;gap:12px;border-bottom:1px solid #282a34;padding:8px 0}.line:last-child{border:0}code{font-family:monospace;color:#c4c5ec;overflow-wrap:anywhere}.title-row{display:flex;align-items:center;justify-content:space-between;gap:15px;margin-bottom:20px}.signout button{font-size:12px;background:transparent;color:#bcbfcb;border:1px solid #343643;padding:7px 11px}@media(max-width:760px){.layout{display:block}aside{padding:14px 18px;border-right:0;border-bottom:1px solid #282a34}aside nav{display:flex;overflow:auto}aside a{white-space:nowrap}.grid{grid-template-columns:1fr}main{padding:24px 16px}.login{margin:5vh 16px;padding:24px}.title-row{align-items:flex-start;flex-direction:column}}`;
const page = (content, status = 200, extra = {}) =>
  new Response(
    "<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'><title>Better Confessions · Dashboard</title><style>" +
      css +
      "</style></head>" +
      content +
      "</html>",
    { status, headers: { ...headers, ...extra } },
  );
const redirect = (location, cs = []) => {
  const h = new Headers({
    Location: location,
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
  });
  for (const c of cs) h.append("Set-Cookie", c);
  return new Response(null, { status: 303, headers: h });
};
const loginPage = (e, notice = "") =>
  page(
    `<body><header><div class="brand"><span class="mark">B</span> Better Confessions</div><span class="subtle">Dashboard</span></header><section class="login card"><span class="mark">B</span><h1 style="margin-top:22px">Manage your server</h1><p class="subtle">Sign in with Discord to control the confession feeds, moderation, appearance and rate limits for servers you manage.</p>${notice ? `<p class="error">${esc(notice)}</p>` : ""}${e.DISCORD_CLIENT_SECRET ? `<a class="btn" href="/oauth/login" style="margin-top:12px">Sign in with Discord</a>` : `<p class="error">Discord login is not configured yet. Ask the bot operator to set its OAuth2 client secret and redirect URI.</p>`}<p class="small subtle">Your Discord account is used only to verify server management access. This dashboard does not show confessor identities.</p></section></body>`,
    200,
  );
const option = (id, label, active) =>
  `<option value="${esc(id)}"${String(id) === String(active ?? "") ? " selected" : ""}>${esc(label)}</option>`;
const field = (label, name, value, type = "text", extra = "") =>
  `<label>${esc(label)}<input type="${type}" name="${name}" value="${esc(value)}" ${extra}></label>`;
const area = (label, name, value) =>
  `<label>${esc(label)}<textarea name="${name}" maxlength="1800">${esc(value)}</textarea></label>`;
const select = (label, name, options) =>
  `<label>${esc(label)}<select name="${name}">${options}</select></label>`;
const hidden = (name, value) =>
  `<input type="hidden" name="${esc(name)}" value="${esc(value)}">`;
const manage = (guild) =>
  guild.owner === true || (BigInt(guild.permissions ?? "0") & 40n) !== 0n;
async function oauthJson(path, access) {
  const r = await fetch("https://discord.com/api/v10" + path, {
    headers: { Authorization: "Bearer " + access },
    redirect: "manual",
  });
  if (!r.ok) throw new Error("Discord account request failed.");
  return r.json();
}
async function session(e, d, req) {
  const sid = cookies(req).bbc_session;
  if (!/^[a-f0-9]{64}$/.test(sid ?? "")) return null;
  const key = await d.tagFor(e, "dashboard-session", [sid]);
  const row = await d.one(
    e,
    "SELECT data FROM dash_sessions WHERE id=? AND expires>unixepoch()",
    key,
  );
  if (!row) return null;
  try {
    return {
      ...JSON.parse(await d.crypt(e, "dashboard:" + key, row.data, true)),
      key,
    };
  } catch {
    return null;
  }
}
class AccessError extends Error {}
async function freshManager(e, d, g, s) {
  if (!s.guilds.some((x) => x.id === g))
    throw new AccessError("You do not manage this server.");
  const cfg = await d.one(e, "SELECT * FROM settings WHERE g=?", g);
  if (!cfg)
    throw new AccessError(
      "This server has not configured BBC. Run /setup in Discord first.",
    );
  const [guild, roles, member] = await Promise.all([
    d.api(e, "/guilds/" + g),
    d.api(e, "/guilds/" + g + "/roles"),
    d.api(e, "/guilds/" + g + "/members/" + s.user.id),
  ]);
  if (member.user?.id !== s.user.id || !Array.isArray(member.roles))
    throw new AccessError("Discord membership could not be verified.");
  const permissions = roles
    .filter((r) => r.id === g || member.roles.includes(r.id))
    .reduce((a, r) => a | BigInt(r.permissions), 0n);
  if (guild.owner_id !== s.user.id && (permissions & 40n) === 0n)
    throw new AccessError("Your Discord server management permission has changed.");
  return {
    cfg,
    roles,
    member,
    permissions: guild.owner_id === s.user.id ? 40n : permissions,
  };
}
async function availableGuilds(e, d, s) {
  const { results } = await d.sql(e, "SELECT g FROM settings").all();
  const ids = new Set(results.map((r) => r.g));
  return s.guilds.filter((g) => ids.has(g.id));
}
function shell(s, guilds, g, content) {
  const nav = guilds
    .map(
      (x) =>
        `<a href="/dashboard?guild=${encodeURIComponent(x.id)}" class="${x.id === g ? "active" : ""}">${esc(x.name)}</a>`,
    )
    .join("");
  return `<body><header><div class="brand"><span class="mark">B</span> Better Confessions</div><div class="inline"><span class="subtle small">${esc(s.user.name)}</span><form method="post" action="/dashboard" class="signout">${hidden("csrf", s.csrf)}${hidden("action", "logout")}<button type="submit">Sign out</button></form></div></header><div class="layout"><aside><h3 class="subtle">Your servers</h3><nav>${nav || "<span class='small subtle'>No configured servers.</span>"}</nav></aside><main>${content}</main></div></body>`;
}
async function render(e, d, s, g, notice = "", failed = false) {
  const guilds = await availableGuilds(e, d, s);
  if (!g) g = guilds[0]?.id;
  if (!g)
    return page(
      shell(
        s,
        guilds,
        "",
        `<h1>No configured servers</h1><p class="subtle">Run /setup in a server where you have Manage Server permission, then sign in again if necessary.</p>`,
      ),
    );
  let auth;
  try {
    auth = await freshManager(e, d, g, s);
  } catch (err) {
    return page(
      shell(
        s,
        guilds,
        "",
        `<h1>Access denied</h1><p class="error">${esc(err instanceof AccessError ? err.message : d.explain(err))}</p>`,
      ),
      403,
    );
  }
  const { cfg, roles } = auth;
  const [p, rate, approval, channels, feedIds, word, overrides] =
    await Promise.all([
      d.prefs(e, g),
      d.rateConfig(e, g),
      d.approvalConfig(e, g),
      d.api(e, "/guilds/" + g + "/channels"),
      d.feeds(e, g, cfg),
      d.one(e, "SELECT words FROM word_filters WHERE g=?", g),
      d.sql(e, "SELECT channel,seconds FROM channel_rates WHERE g=?", g).all(),
    ]);
  const textChannels = channels.filter((c) => c.type === 0),
    name = (id) => textChannels.find((c) => c.id === id)?.name ?? id;
  const chanOpts = (selected, emptyLabel = "None") =>
    option("", emptyLabel, selected) +
    textChannels.map((c) => option(c.id, "#" + c.name, selected)).join("");
  const roleOpts =
    option("", "Server owner only", cfg.role === "owner" ? "" : cfg.role) +
    roles
      .filter((r) => r.id !== g && !r.managed)
      .map((r) => option(r.id, r.name ?? r.id, cfg.role))
      .join("");
  const form = (action, inner, button = "Save changes", klass = "") =>
    `<form method="post" action="/dashboard" class="${klass}">${hidden("csrf", s.csrf)}${hidden("guild", g)}${hidden("action", action)}<div class="fields">${inner}</div><div class="actions"><button type="submit">${esc(button)}</button></div></form>`;
  const guildName = guilds.find((x) => x.id === g)?.name ?? g;
  const stats = `<div class="title-row"><div><h1>${esc(guildName)}</h1><div class="subtle">Server configuration</div></div><span class="pill">${feedIds.length} confession feed${feedIds.length === 1 ? "" : "s"}</span></div>`;
  const setup = `<section class="card"><h2>Channels and access</h2>${form("setup", select("Primary feed", "feed", chanOpts(cfg.feed, "Choose a feed")) + select("Moderator role", "moderators", roleOpts) + select("Private logs", "logs", chanOpts(cfg.inbox)))}</section>`;
  const extras = feedIds
    .map(
      (id) =>
        `<div class="line"><span>#${esc(name(id))}${id === cfg.feed ? " <span class='small subtle'>Primary</span>" : ""}</span>${id !== cfg.feed ? `<form method="post" action="/dashboard">${hidden("csrf", s.csrf)}${hidden("guild", g)}${hidden("action", "feed-remove")}${hidden("channel", id)}<button class="secondary" type="submit">Remove</button></form>` : ""}</div>`,
    )
    .join("");
  const feedsSection = `<section class="card"><h2>Confession feeds</h2><div class="list">${extras}</div>${form("feed-add", select("Add feed", "channel", chanOpts("", "Choose a public text channel")), "Add feed")}</section>`;
  const appearance = `<section class="card"><h2>Appearance</h2>${form("appearance", `<div class="grid">${field("Accent color", "color", "#" + p.color.toString(16).padStart(6, "0"), "color")}${field("Post heading", "title", p.title, "text", "maxlength=24 required")}</div>` + select("Text style", "style", option("classic", "Classic", p.style) + option("plain", "Plain", p.style)))}</section>`;
  const moderation = `<section class="card"><h2>Moderation</h2>${form("filters", area("Blocked words or phrases (separate with |)", "words", JSON.parse(word?.words ?? "[]").join(" | ")) + area("Confession categories (separate with |)", "categories", p.categories.join(" | ")) + area("Reveal reasons (separate with |; blank restores default)", "reasons", p.reasons.join(" | ")))}</section>`;
  const approvals = `<section class="card"><h2>Approval queue <span class="pill">${approval?.enabled ? "On" : "Off"}</span></h2><p class="subtle small">Submissions and edits stay private until a moderator approves. Choose a private channel, or create one on enable.</p>${form("approval", select("Require approval", "enabled", option("0", "Off", approval?.enabled ? "1" : "0") + option("1", "On", approval?.enabled ? "1" : "0")) + select("Approval channel", "channel", chanOpts(approval?.channel, "Create automatically when enabled")))}</section>`;
  const rateRows = overrides.results
    .map(
      (r) =>
        `<div class="line"><span>#${esc(name(r.channel))} · ${r.seconds}s</span><form method="post" action="/dashboard">${hidden("csrf", s.csrf)}${hidden("guild", g)}${hidden("action", "rate-reset")}${hidden("channel", r.channel)}<button type="submit" class="secondary">Reset</button></form></div>`,
    )
    .join("");
  const rates = `<section class="card"><h2>Rate limits</h2>${form("rates", `<div class="grid">${field("Member cooldown (seconds)", "seconds", rate.seconds, "number", "min=1 max=600 required")}${field("Server submissions/minute", "per-minute", rate.per_minute, "number", "min=1 max=120 required")}</div>`)}<div class="list">${rateRows}</div>${form("rate-channel", select("Channel override", "channel", feedIds.map((id) => option(id, "#" + name(id), null)).join("")) + field("Cooldown seconds", "seconds", rate.seconds, "number", "min=1 max=600 required"), "Set override")}</section>`;
  const flash = notice
    ? `<p role="status" class="${failed ? "error" : "ok"}">${esc(notice)}</p>`
    : "";
  return page(
    shell(
      s,
      guilds,
      g,
      stats +
        flash +
        `<div class="grid">${setup + feedsSection}</div>${appearance + moderation + approvals + rates}`,
    ),
  );
}
export async function dashboard(req, e, d) {
  const url = new URL(req.url),
    origin = new URL(e.INTERACTIONS_URL).origin,
    callback = origin + "/oauth/callback";
  if (url.origin !== origin && !e.DASHBOARD_TEST)
    return page("<body>Invalid dashboard origin.</body>", 400);
  if (url.pathname === "/oauth/login") {
    if (req.method !== "GET" || !e.DISCORD_CLIENT_SECRET) return loginPage(e);
    const ip = req.headers.get("CF-Connecting-IP");
    if (ip && !(await d.reserve(e, "oauth-limit:" + await d.tagFor(e, "oauth-ip", [ip]), 3)))
      return page("<body>Please wait a few seconds before signing in again.</body>",429);
    const state = token(),
      id = await d.tagFor(e, "oauth-state", [state]);
    await d.reserve(e, "oauth:" + id, 600);
    const target = new URL("https://discord.com/oauth2/authorize");
    for (const [k, v] of Object.entries({
      client_id: e.APPLICATION_ID,
      response_type: "code",
      redirect_uri: callback,
      scope: "identify guilds",
      state,
    }))
      target.searchParams.set(k, v);
    return redirect(target.href, [cookie("bbc_oauth", state, 600)]);
  }
  if (url.pathname === "/oauth/callback") {
    if (req.method !== "GET" || !e.DISCORD_CLIENT_SECRET) return loginPage(e);
    const state = url.searchParams.get("state"),
      code = url.searchParams.get("code");
    if (
      !code ||
      !state ||
      state !== cookies(req).bbc_oauth ||
      !/^([a-f0-9]{64})$/.test(state)
    )
      return loginPage(e, "Sign-in expired or was cancelled. Try again.");
    const key = await d.tagFor(e, "oauth-state", [state]);
    if (
      !(await d.one(
        e,
        "DELETE FROM transient WHERE k=? AND expires>unixepoch() RETURNING k",
        "oauth:" + key,
      ))
    )
      return loginPage(e, "Sign-in expired. Try again.");
    try {
      const data = new URLSearchParams({
        client_id: e.APPLICATION_ID,
        client_secret: e.DISCORD_CLIENT_SECRET,
        grant_type: "authorization_code",
        code,
        redirect_uri: callback,
      });
      const r = await fetch("https://discord.com/api/v10/oauth2/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: data,
        redirect: "manual",
      });
      if (!r.ok) throw new Error("OAuth exchange failed.");
      const grant = await r.json();
      if (!grant.access_token) throw new Error("Missing access token.");
      const [user, guilds] = await Promise.all([
        oauthJson("/users/@me", grant.access_token),
        oauthJson("/users/@me/guilds", grant.access_token),
      ]);
      if (!user.id || !Array.isArray(guilds))
        throw new Error("Discord data unavailable.");
      const sid = token(),
        sessionId = await d.tagFor(e, "dashboard-session", [sid]),
        csrf = token();
      const data2 = {
        csrf,
        user: { id: user.id, name: user.global_name ?? user.username },
        guilds: guilds.filter(manage).map((g) => ({ id: g.id, name: g.name })),
      };
      const encrypted = await d.crypt(
        e,
        "dashboard:" + sessionId,
        JSON.stringify(data2),
      );
      await d
        .sql(
          e,
          "INSERT INTO dash_sessions(id,data,expires) VALUES(?,?,unixepoch()+3600)",
          sessionId,
          encrypted,
        )
        .run();
      return redirect("/dashboard", [
        cookie("bbc_session", sid, 3600),
        cookie("bbc_oauth", "", 0),
      ]);
    } catch {
      return loginPage(
        e,
        "Discord sign-in failed. Verify the OAuth2 redirect URI and client secret, then try again.",
      );
    }
  }
  if (url.pathname !== "/dashboard") return page("<body>Not found</body>", 404);
  const s = await session(e, d, req);
  if (!s) return loginPage(e);
  if (req.method === "GET")
    return render(e, d, s, url.searchParams.get("guild"));
  if (req.method !== "POST")
    return page("<body>Method not allowed</body>", 405);
  if (
    req.headers.get("origin") !== origin ||
    !(req.headers.get("content-type") ?? "").startsWith(
      "application/x-www-form-urlencoded",
    )
  )
    return page("<body>Forbidden</body>", 403);
  const raw = await req.text();
  if (raw.length > 16000) return page("<body>Request too large</body>", 413);
  const f = new URLSearchParams(raw);
  if (f.get("csrf") !== s.csrf) return page("<body>Forbidden</body>", 403);
  const action = f.get("action"),
    g = f.get("guild");
  if (action === "logout") {
    await d.sql(e, "DELETE FROM dash_sessions WHERE id=?", s.key).run();
    return redirect("/dashboard", [cookie("bbc_session", "", 0)]);
  }
  let auth;
  try {
    auth = await freshManager(e, d, g, s);
  } catch {
    return page("<body>Access denied</body>", 403);
  }
  const run = (name, params) =>
    d.handle(e, {
      type: 2,
      guild_id: g,
      member: {
        user: { id: s.user.id },
        roles: auth.member.roles,
        permissions: String(auth.permissions),
      },
      data: {
        name,
        options: Object.entries(params)
          .filter(([, v]) => v !== undefined)
          .map(([name, value]) => ({ name, value })),
      },
    });
  const clean = (key) => f.get(key)?.trim() || undefined;
  const integer = (key) => {
    const value = f.get(key);
    if (!/^\d+$/.test(value ?? "")) throw new Error("Enter a valid integer.");
    return Number(value);
  };
  try {
    let result;
    switch (action) {
      case "setup":
        result = await run("setup", {
          feed: clean("feed"),
          moderators: clean("moderators"),
          logs: clean("logs"),
        });
        break;
      case "feed-add":
      case "feed-remove":
        result = await run("feeds", {
          action: action === "feed-add" ? "add" : "remove",
          channel: clean("channel"),
        });
        break;
      case "appearance":
        result = await run("appearance", {
          color: clean("color"),
          title: clean("title"),
          style: clean("style"),
        });
        break;
      case "filters":
        // Validate all inputs first so bad labels don't partially save.
        d.filterInput(f.get("words") || "off");
        if (clean("categories")) d.parseLabels(clean("categories"), 40);
        if (clean("reasons")) d.parseLabels(clean("reasons"), 60);
        await run("word-filter", { values: clean("words") ?? "off" });
        await run("categories", { values: clean("categories") ?? "off" });
        result = await run("reveal-reasons", {
          values: clean("reasons") ?? "default",
        });
        break;
      case "approval":
        result = await run("approval", {
          enabled: f.get("enabled") === "1",
          channel: clean("channel"),
        });
        break;
      case "rates":
        result = await run("rate-limit", {
          seconds: integer("seconds"),
          "per-minute": integer("per-minute"),
        });
        break;
      case "rate-channel":
        result = await run("rate-limit", {
          channel: clean("channel"),
          seconds: integer("seconds"),
        });
        break;
      case "rate-reset":
        result = await run("rate-limit", {
          channel: clean("channel"),
          "reset-channel": true,
        });
        break;
      default:
        return page("<body>Unknown action</body>", 400);
    }
    return render(e, d, s, g, result?.content ?? "Saved changes.");
  } catch (err) {
    return render(e, d, s, g, d.explain(err), true);
  }
}
