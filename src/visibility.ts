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
        `In the reports channel, open Edit Channel → Permissions. Clear the View Channel grant for role or member ID ${o.id}.`,
      );
    } else {
      requireThat(
        !o.deny.any([P.ViewChannel, P.ReadMessageHistory], false),
        `In feed permissions, clear the View Channel or Read Message History denial for role or member ID ${o.id}.`,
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
    "The notice was removed or changed. No ID was shown. Run /reveal again.",
  );
}
