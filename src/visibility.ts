import {
  PermissionFlagsBits as P,
  type PermissionOverwrites,
  type TextChannel,
} from "discord.js";
import { requireThat } from "./store.ts";

export function checkOverrides(
  overrides: Iterable<Pick<PermissionOverwrites, "id" | "deny" | "allow">>,
  guild: string,
  bot: string,
  inboxRole?: string,
  botRole?: string,
) {
  for (const o of overrides) {
    if (o.id === guild) continue;
    if (inboxRole) {
      requireThat(
        o.id === bot ||
          o.id === botRole ||
          o.id === inboxRole ||
          !o.allow.has(P.ViewChannel, false),
        "Only the moderator role and Better Confessions may have explicit View Channel grants in the reports inbox.",
      );
    } else {
      requireThat(
        !o.deny.any([P.ViewChannel, P.ReadMessageHistory], false),
        "Remove role or member overrides hiding the feed or its history before continuing.",
      );
    }
  }
}

export async function verifyNotice(
  feed: Pick<TextChannel, "id" | "messages">,
  id: string,
  bot: string,
  content: string,
) {
  const notice = await feed.messages.fetch({
    message: id,
    force: true,
    cache: false,
  });
  requireThat(
    notice.id === id &&
      notice.channelId === feed.id &&
      notice.author.id === bot &&
      notice.content === content,
    "Notice could not be verified. Access denied.",
  );
}
