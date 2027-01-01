import { REST, Routes } from "discord.js";
import { registration } from "./commands.ts";
const { DISCORD_TOKEN, APPLICATION_ID, GUILD_ID } = process.env;
if (!DISCORD_TOKEN || !APPLICATION_ID)
  throw Error("Set DISCORD_TOKEN and APPLICATION_ID.");
const commands = registration(GUILD_ID);
const route = GUILD_ID
  ? Routes.applicationGuildCommands(APPLICATION_ID, GUILD_ID)
  : Routes.applicationCommands(APPLICATION_ID);
try {
  await new REST().setToken(DISCORD_TOKEN).put(route, { body: commands });
  console.log(
    "Registered",
    commands.length,
    "commands for",
    GUILD_ID || "all servers",
  );
} catch {
  console.error(
    "Registration failed. Check the bot token, application ID and guild installation.",
  );
  process.exitCode = 1;
}
