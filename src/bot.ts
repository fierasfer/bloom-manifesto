import {
  Client,
  GatewayIntentBits,
  Events,
  MessageFlags,
  PermissionFlagsBits as P,
  ChannelType,
  ActionRowBuilder,
  ButtonBuilder,
  ButtonStyle,
  EmbedBuilder,
  type Guild,
  type Interaction,
} from "discord.js";
import { connect, store, Notice, requireThat, reasons } from "./store.ts";
import { modal } from "./commands.ts";
import { randomUUID } from "node:crypto";
const { DISCORD_TOKEN, IDENTITY_KEY, DATABASE_URL, DATA_DIR } = process.env;
if (!DISCORD_TOKEN || !IDENTITY_KEY || !/^[0-9a-f]{64}$/i.test(IDENTITY_KEY))
  throw Error("Set DISCORD_TOKEN and a 64-hex-digit IDENTITY_KEY.");
const db = await connect(DATABASE_URL, DATA_DIR);
const service = store(db, Buffer.from(IDENTITY_KEY, "hex"));
const bot = new Client({
  intents: [GatewayIntentBits.Guilds],
  allowedMentions: { parse: [] },
});
const privateReply = { flags: MessageFlags.Ephemeral } as const;
const pending = new Map<
  string,
  { g: string; user: string; n: number; reason: string; until: number }
>();
const fail = () =>
  console.error(
    "Operation failed. Check permissions, connectivity and database health.",
  );
async function channel(g: Guild, id: string, feed = true) {
  const ch = await g.channels.fetch(id, { force: true });
  requireThat(
    ch?.type === ChannelType.GuildText,
    "The configured channel is missing.",
  );
  const everyone = ch.permissionsFor(g.roles.everyone);
  const me = ch.permissionsFor(g.members.me!);
  requireThat(
    me.has([P.ViewChannel, P.SendMessages, P.EmbedLinks, P.ReadMessageHistory]),
    "Check the bot permissions in the configured channel.",
  );
  requireThat(
    feed
      ? everyone.has([P.ViewChannel, P.ReadMessageHistory])
      : !everyone.has(P.ViewChannel),
    feed
      ? "The original feed must be visible with history to @everyone."
      : "The report inbox must be private.",
  );
  return ch;
}
async function authorize(g: Guild, user: string, role: string) {
  const member = await g.members.fetch({ user, force: true });
  requireThat(
    role !== g.id && member.roles.cache.has(role),
    "Only the configured moderator role can do that.",
  );
}
async function run(i: Interaction) {
  if (!i.isChatInputCommand() && !i.isModalSubmit() && !i.isButton()) return;
  if (!i.inCachedGuild())
    return i.reply({ ...privateReply, content: "Use this inside a server." });
  const guild = i.guild,
    g = guild.id,
    user = i.user.id;
  const reply = (content: string) =>
    i.editReply({ content, components: [], allowedMentions: { parse: [] } });
  try {
    if (i.isChatInputCommand() && i.commandName === "confess") {
      const cfg = await service.config(g);
      return await i.showModal(modal(cfg.channel));
    }
    if (i.isButton()) {
      const request = pending.get(i.customId);
      requireThat(
        request &&
          request.g === g &&
          request.user === user &&
          Date.now() < request.until,
        "Confirmation invalid or expired. Start a new check.",
      );
      pending.delete(i.customId);
      await i.deferReply(privateReply);
      const { n, reason } = request;
      const author = await service.reveal(
        g,
        n,
        user,
        reason,
        async (role, id) => {
          await authorize(guild, user, role);
          await channel(guild, id);
        },
        async (id, audit) => {
          const feed = await channel(guild, id);
          const receipt = await feed.send({
            content: `<@${user}> checked confession #${n} · ${reason} · Audit #${audit}`,
            allowedMentions: { users: [user] },
          });
          requireThat(receipt.channelId === id, "Audit channel mismatch.");
          return receipt.id;
        },
      );
      await reply(
        `Confession #${n} was submitted by <@${author}> (${author}). Keep this private.`,
      );
      await bot.users
        .send(author, {
          content: `A moderator (<@${user}>) checked your confession #${n} in server ${g}. Reason: ${reason}.`,
        })
        .catch(() => {});
      return;
    }
    await i.deferReply(privateReply);
    if (i.isModalSubmit()) {
      const cfg = await service.config(g);
      requireThat(
        i.customId === "confess:" + cfg.channel,
        "The feed changed. Run /confess again.",
      );
      const body = i.fields.getTextInputValue("body").trim();
      requireThat(
        body.length &&
          body.length <= 1800 &&
          !/(https?:|www\.|discord\.gg|<[@#]|@everyone|@here)/i.test(body),
        "Use plain text without links or mentions.",
      );
      const feed = await channel(guild, cfg.channel);
      const n = await service.publish(g, user, feed.id, async (no) => {
        const embed = new EmbedBuilder()
          .setTitle(`Confession #${no}`)
          .setDescription(body)
          .setColor(0x8764ce)
          .setFooter({
            text: `Anonymous  •  /report number:${no}  •  /privacy`,
          });
        return (await feed.send({ embeds: [embed] })).id;
      });
      return await reply(`Posted #${n} in <#${feed.id}>.`);
    }
    const o = i.options;
    if (i.commandName === "privacy")
      return await reply(
        "Posts are public. The bot stores your Discord ID encrypted for 30 days, or until redacted. Designated moderators can request it. The bot posts their name, reason and confession number in the original channel first. /audit lists recent attempts. Bot operators can access identities. Discord, screenshots, backups and clues in your text may persist. Avoid personal details. Reports omit your ID.",
      );
    if (i.commandName === "setup") {
      requireThat(
        i.memberPermissions.has(P.ManageGuild),
        "Manage Server permission required.",
      );
      const feed = await channel(guild, o.getChannel("feed", true).id);
      const reports = await channel(
        guild,
        o.getChannel("reports", true).id,
        false,
      );
      const role = await guild.roles.fetch(o.getRole("moderators", true).id);
      requireThat(
        role &&
          role.id !== g &&
          !role.managed &&
          reports
            .permissionsFor(role)
            .has([P.ViewChannel, P.ReadMessageHistory]),
        "Choose a moderator role with access to the private inbox.",
      );
      await service.setup(g, {
        channel: feed.id,
        role: role.id,
        reports: reports.id,
      });
      return await reply(
        `Feed <#${feed.id}> · Reports <#${reports.id}> · Moderators <@&${role.id}>. Verify inbox permissions before inviting submissions.`,
      );
    }
    if (i.commandName === "audit") {
      const rows = await service.audit(g);
      return await reply(
        rows.length
          ? "Recent checks (includes attempts that failed):\n" +
              rows
                .map(
                  (r) =>
                    `<t:${r.ts}:R> · <@${r.moderator}> · #${r.n} · ${r.reason}`,
                )
                .join("\n")
          : "No identity checks recorded.",
      );
    }
    const cfg = await service.config(g);
    const n = o.getInteger("number", true);
    const reason = o.getString("reason") || "";
    const post = await service.post(g, n);
    if (i.commandName === "report") {
      requireThat(reasons.includes(reason), "Choose a report category.");
      await service.limit(g, user, "report");
      const inbox = await channel(guild, cfg.reports, false);
      await inbox.send(
        `Reported confession #${n} · ${reason}\nhttps://discord.com/channels/${g}/${post.channel}/${post.msg}`,
      );
      return await reply("Report delivered without your name.");
    }
    await authorize(guild, user, cfg.role);
    if (i.commandName === "redact") {
      const feed = await guild.channels.fetch(post.channel);
      requireThat(
        feed?.type === ChannelType.GuildText && post.msg,
        "Original channel unavailable.",
      );
      try {
        await feed.messages.delete(post.msg);
      } catch (error) {
        if ((error as { code?: number }).code !== 10008) throw error;
      }
      await service.redact(g, n);
      return await reply(`Removed #${n} and its stored identity.`);
    }
    if (i.commandName === "reveal") {
      requireThat(post.live, "Identity unavailable.");
      const id = randomUUID();
      pending.set(id, { g, user, n, reason, until: Date.now() + 60000 });
      const button = new ButtonBuilder()
        .setCustomId(id)
        .setLabel("Post notice and reveal")
        .setStyle(ButtonStyle.Danger);
      return await i.editReply({
        content: `Your name and reason (${reason}) will be posted in <#${post.channel}> before checking #${n}. Confirm within 60 seconds or dismiss to cancel.`,
        components: [
          new ActionRowBuilder<ButtonBuilder>().addComponents(button),
        ],
      });
    }
  } catch (error) {
    const content =
      error instanceof Notice
        ? error.message
        : "Could not complete this action. Check the channel before retrying.";
    if (!(error instanceof Notice)) fail();
    if (i.deferred || i.replied) await reply(content);
    else await i.reply({ ...privateReply, content });
  }
}
bot.on(Events.InteractionCreate, (i) => {
  void run(i).catch(fail);
});
bot.on(Events.Error, fail);
bot.once(Events.ClientReady, () => console.log("Bloom online"));
await service.clean();
setInterval(() => {
  for (const [id, r] of pending) if (Date.now() >= r.until) pending.delete(id);
  void service.clean().catch(fail);
}, 60000).unref();
for (const signal of ["SIGINT", "SIGTERM"])
  process.once(signal, async () => {
    await bot.destroy();
    await db.close();
  });
try {
  await bot.login(DISCORD_TOKEN);
} catch {
  console.error("Discord login failed. Check DISCORD_TOKEN.");
  process.exit(1);
}
