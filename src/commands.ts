import {
  SlashCommandBuilder,
  ChannelType,
  PermissionFlagsBits as P,
  InteractionContextType,
  ModalBuilder,
  TextInputBuilder,
  TextInputStyle,
  LabelBuilder,
} from "discord.js";
import { reasons } from "./store.ts";
const command = (name: string, desc: string) =>
  new SlashCommandBuilder()
    .setName(name)
    .setDescription(desc)
    .setContexts(InteractionContextType.Guild);
const numbered = (name: string, desc: string) =>
  command(name, desc).addIntegerOption((x) =>
    x
      .setName("number")
      .setDescription("Confession number")
      .setMinValue(1)
      .setMaxValue(2147483647)
      .setRequired(true),
  );
const reason = (name: string, desc: string) =>
  numbered(name, desc).addStringOption((x) =>
    x
      .setName("reason")
      .setDescription("Select a category")
      .setRequired(true)
      .addChoices(...reasons.map((value) => ({ name: value, value }))),
  );
export const commands = [
  command(
    "setup",
    "Choose the public feed, private report inbox and moderator role",
  )
    .setDefaultMemberPermissions(P.ManageGuild)
    .addChannelOption((x) =>
      x
        .setName("feed")
        .setDescription("Server-wide text channel for posts and access notices")
        .addChannelTypes(ChannelType.GuildText)
        .setRequired(true),
    )
    .addChannelOption((x) =>
      x
        .setName("reports")
        .setDescription("Private moderator text channel")
        .addChannelTypes(ChannelType.GuildText)
        .setRequired(true),
    )
    .addRoleOption((x) =>
      x
        .setName("moderators")
        .setDescription("Only this role may reveal or redact")
        .setRequired(true),
    ),
  command("confess", "Send an anonymous text confession to the server feed"),
  command("privacy", "See who can access your identity and for how long"),
  command(
    "audit",
    "Review ten logged identity checks at a time",
  ).addStringOption((o) =>
    o
      .setName("before")
      .setDescription("Show checks older than this audit ID")
      .setMaxLength(19),
  ),
  reason(
    "reveal",
    "Request an identity check. Your name and reason will be public.",
  ),
  reason("report", "Flag a post privately for moderators"),
  numbered("redact", "Remove a post and erase the stored author link"),
].map((c) => c.toJSON());
export function modal(channel: string) {
  return new ModalBuilder()
    .setCustomId("confess:" + channel)
    .setTitle("Anonymous confession")
    .addLabelComponents(
      new LabelBuilder()
        .setLabel("Message for the public feed")
        .setDescription(
          "Mods can check your ID for 30 days. Checks are public. See /privacy.",
        )
        .setTextInputComponent(
          new TextInputBuilder()
            .setStyle(TextInputStyle.Paragraph)
            .setCustomId("body")
            .setRequired(true)
            .setMinLength(1)
            .setMaxLength(1800)
            .setPlaceholder(
              "Leave out names, contact details and identifying clues.",
            ),
        ),
    );
}

export function registration(guild?: string) {
  return guild ? commands.map(({ contexts, ...command }) => command) : commands;
}
