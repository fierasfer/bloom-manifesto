# Bloom Manifesto

A Discord confession bot for multiple servers. Members submit text privately with `/confess`. Bloom posts a numbered embed in the server feed. The database stores message references and encrypted authors, without a copy of the confession text.

**Before revealing an author, Bloom posts a message in the original feed.**

> @Moderator checked confession #42 · Harassment · Audit #8

The moderator chooses a public reason and confirms within 60 seconds. Bloom records the attempt, waits for Discord to acknowledge the notice, verifies the role and channel again, fetches the notice directly from Discord to confirm its contents and author, then decrypts and replies privately. It also tries to DM the author. A failed notice blocks the reveal. A notice can still appear if a later step fails. Changing the feed only affects new posts.

## Run it

Use Node.js 24 or newer and a dedicated [Discord application](https://discord.com/developers/applications). Registration replaces this application's commands in the selected scope.

1. Under **General Information**, copy the application ID. Under **Bot**, obtain a bot token. Leave privileged intents off and the Interactions Endpoint URL blank. This bot uses the Gateway.
2. Under **Installation**, enable Guild Install with `bot` and `applications.commands`. Grant View Channels, Send Messages, Embed Links and Read Message History. Use the install link to add the bot to a test server.
3. Copy `.env.example` to `.env`. Set DISCORD_TOKEN, APPLICATION_ID and a unique IDENTITY_KEY from the command below. Set GUILD_ID for one test server or leave it blank to register globally. Keep secrets out of Git and chat. Store a secure backup of the key. Changing it makes existing encrypted IDs unreadable.
4. Run the commands below from the repository directory. Register once and again when command definitions change.

~~~sh
# Generate IDENTITY_KEY locally and paste the output only into your secret settings.
node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
~~~

~~~sh
npm ci
npm run check
npm run register
npm start
~~~

5. Create a server-wide text feed where @everyone can view messages and read history. Allow the bot to post, and consider denying Send Messages to members. Create a separate reports inbox hidden from @everyone. Give the bot and the chosen moderator role access. Bloom rejects feed overrides that deny viewing or history to any role or member. In the inbox, grant View Channel only to the configured moderator role and Bloom (directly or via its managed bot role). Administrators may still have access. Allow members to use application commands in at least one channel.
6. With Manage Server, run `/setup feed:#confessions reports:#reports moderators:@Mods`. Only members with this specific role can check identities or redact posts. Administrators who can change setup or assign roles can change who qualifies.

Upgrading an existing bot? Restart the worker and run `npm run register` in the same scope to enable the optional audit cursor. Existing database records are retained.

## Commands

| Command | Who | Effect |
| --- | --- | --- |
| /confess | Members | Opens a private form for up to 1,800 characters. One submission per minute. |
| /privacy | Members | Explains identity access and retention. |
| /report | Members | Sends a category and message link to the inbox without the reporter's name. |
| /audit | Members | Shows ten logged attempts at a time without author IDs. Use /audit before:123 for entries older than audit #123. |
| /reveal | Moderator role | Requires a public category and single-use confirmation. |
| /redact | Moderator role | Erases the identity first. If Discord refuses deletion, restore access and retry the command to remove the post. |
| /setup | Manage Server | Configures channels and role without resetting numbering. |

Reports and checks have separate 30-second per-user cooldowns. Basic filtering rejects common links and mentions. Human moderation is still necessary. Failed submissions can leave gaps in numbering. If Discord returns a message ID but saving it fails, Bloom attempts to delete the message. A network failure or crash can still leave a post without a database record. Removing a post directly in Discord does not erase its stored ID. Use /redact.

## Storage and hosting

Run one continuously running worker. No public HTTP endpoint is required. By default PGlite persists PostgreSQL files in ./data. Keep the directory private and mount persistent storage on container hosts. Do not run multiple processes against the same data directory.

~~~sh
docker build -t bloom .
docker run --rm --env-file .env bloom npm run register
docker run -d --name bloom --restart unless-stopped --env-file .env -v bloom-data:/app/data bloom
~~~

Alternatively set DATABASE_URL to a dedicated PostgreSQL database, including Supabase via its direct or session pooler connection. Use a TLS-verified connection with the provider's CA where needed. The database user needs permission to create and manage the bloom schema. Keep it outside exposed API schemas. The worker creates its tables on startup. Select storage before first use. Switching stores does not migrate data.

## Privacy limits

- Author IDs use AES-256-GCM with random nonces and server, number and channel binding. Keep the key separate from database backups. Access expires after 30 days. Cleanup runs on startup and every minute while online. Backups can retain older data.
- Audit attempts persist with moderator ID, category, number and time. A database trigger rejects ordinary edits, deletion and truncation. Database owners can override it. Operators with the key and database can bypass the bot. Discord and bot infrastructure process submissions.
- Discord admins can delete notices or change channel visibility. Bloom checks visibility and verifies the notice immediately before reading the encrypted ID. It cannot guarantee that everyone sees it or prevent deletion after verification. The audit list remains available if a notice is deleted.
- Screenshots, wording and timing can identify people. Never promise absolute anonymity. Restrict host access and avoid logging interaction payloads.

## Verify before launch

Use two test accounts and harmless text. Confirm that a member can submit, report and review /audit but cannot reveal. Confirm a moderator sees the public notice before receiving the private ID. Remove the bot's Send Messages permission in the feed and confirm a reveal fails. Restore it, test /redact, then restart the worker to check persistence. Automated tests exercise the real embedded database with simulated Discord delivery.
