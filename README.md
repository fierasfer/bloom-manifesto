# Bloom's Better Confessions

A Discord confession bot for multiple servers. Members submit text privately with `/confess`. Better Confessions posts a numbered embed in the server feed. The database stores message references and encrypted authors, without a copy of regular confession or reply text. Poll questions and choices are stored to support voting and results.

**Before revealing an author, Better Confessions posts a message in the original feed.**

> @Moderator checked confession #42 · Harassment · Audit #8

The moderator chooses a public reason and confirms within 60 seconds. Better Confessions records the attempt, waits for Discord to acknowledge the notice, verifies the role and channel again, fetches the notice directly from Discord to confirm its contents and author, then decrypts and replies privately. It also tries to DM the author. A failed notice blocks the reveal. A notice can still appear if a later step fails. Changing the feed only affects new posts.

## Cloudflare deployment

Better Confessions runs at https://bloombot.notagai.com/interactions using the Worker in [worker/index.mjs](worker/index.mjs). Use only one Discord interaction transport at a time. This Worker and the optional Gateway implementation below have separate databases. A Worker handles signed HTTP requests without a persistent presence connection, so use /privacy to test reception.

The deployed Worker needs these bindings in Cloudflare **Settings → Variables and Secrets**.

| Binding | Purpose |
| --- | --- |
| DISCORD_TOKEN | Secret. Enter the bot token directly in Cloudflare. |
| IDENTITY_KEY | Secret. A stable random 32-byte key encoded as 64 hex digits. Never replace it during normal deployments. |
| APPLICATION_ID | Discord application ID |
| GUILD_ID | Discord test server ID for command registration |
| INTERACTIONS_URL | HTTPS URL ending in /interactions |
| DB | D1 binding configured separately under Bindings |

The two-minute cron checks for expired data and initializes Discord after the token is supplied. It looks up the application verification key, configures the endpoint if blank and registers twenty-four guild and global server-installed commands. It stops setup if there is a different endpoint or unrelated command names. Invite the app to the server first. Scheduled changes can take time to propagate. Keep the Gateway process stopped. Run /setup as a server manager using the channel instructions below.

The Worker verifies signatures and timestamps and rejects duplicate action IDs. Confirmation tickets are single-use and valid for 60 seconds. D1 stores encrypted authors with a 30-day access cutoff and scheduled cleanup. Ordinary SQL updates and deletes of audit entries are blocked by triggers. Account administrators with database and deployment control remain trusted. Do not log request bodies or webhook URLs.

### Discord admin dashboard (v8)

- Open https://bloombot.notagai.com/dashboard or use /dashboard in Discord.
- In the Discord Developer Portal, select the application, open OAuth2, and add the exact redirect URI `https://bloombot.notagai.com/oauth/callback`.
- Set the OAuth2 **client secret** as a Cloudflare Worker secret named `DISCORD_CLIENT_SECRET` (not the Discord bot token). Do not put it in the repository, logs or chat.
- Sign in with Discord. Only the server owner and members with Administrator or Manage Server can edit settings for configured servers. Discord permissions are checked again on each request; sessions expire after one hour. The dashboard never exposes confessor identities.
- /edit number:… opens an author's existing confession or reply for editing within 30 days; polls cannot be edited. Edited posts retain their original message and number.
- /react number:… reaction:… or the anonymous reaction menu lets each member choose one of three reactions or remove it. Only aggregate counts appear; keyed voter records expire after 30 days.
- /approval enabled:true creates a separate private approval channel (requires Manage Channels), or select an existing private channel. Defaults to off. New posts, replies, polls, and edits require a moderator decision when enabled. Pending requests expire after 72 hours. Turn approval off with /approval enabled:false; existing requests are not automatically published.
- /rate-limit seconds:5 per-minute:20 sets the separate member/channel cooldown and server-wide submission cap. Channel overrides use /rate-limit channel:… seconds:… or reset-channel:true. Fixed 60-second server windows count submissions and edits including queued requests; reactions and poll votes have separate caps. These limits mitigate abuse, not all botting or DDoS.

The Cloudflare Worker is managed hosting; it does not require your laptop or a local process to stay on.

### Worker development

Use Node 24. Run `npm ci --prefix worker` and `npm test --prefix worker` to exercise a local Worker with D1 and simulated Discord. Worker command definitions live in `worker/forms.mjs`. Run `node worker/generate.mjs` to validate them, and increment the registration version in maintain() to re-register changes. An update on GitHub does not automatically deploy the Worker.

### Worker features and setup

Existing feeds, counters, encrypted identities, reports and audit records are preserved. Before upgrading an existing D1 database, apply [worker/upgrade-v5.sql](worker/upgrade-v5.sql) (additive and safe to repeat). For v6, also apply [worker/upgrade-v6.sql](worker/upgrade-v6.sql), which adds private self-deletion, blocked-word configuration, panels, and polls. For v8, also apply [worker/upgrade-v8.sql](worker/upgrade-v8.sql). For a fresh database, use the full schema below. Keep the existing IDENTITY_KEY and all bindings.

| Command | Use |
|---|---|
| /setup | Configure the primary public feed, moderator role and optional private logs channel. |
| /feeds action:add channel:… | Add a public feed (maximum ten total); use list/remove to manage feeds. |
| /confess channel:… | Choose a configured feed; otherwise use the current feed or primary. |
| /reply number:… | Open an anonymous reply form; the bot creates a public thread from the root confession on the first reply. The Reply button does the same. |
| /appearance color:#9899CE title:Confession style:plain | Customize accent, heading and typography for new posts; omit options to list current settings. |
| /categories values:School \| Hockey | Configure up to ten unique categories; use off to disable or omit values to list. |
| /reveal-reasons values:Safety review \| Rule violation | Configure up to ten reasons; use default to restore defaults or omit values to list. |
| /reports status:open | Review open, resolved or all reports; use before to page through older results. |
| /resolve report:… outcome:… | Close a report as Dismissed, Action taken or Post removed (redact first for the last option). |

### Worker v6 additions

| Command | Use |
|---|---|
| /tutorial | Private walkthrough of member actions, moderation and server setup, with three navigation buttons. |
| /self-delete number:… | Privately confirm deletion of your own confession, reply or poll while your author link is still verifiable (up to 30 days). Erases the stored author link and deletes the Discord message. Other members' replies are not deleted. |
| /word-filter values:word \| phrase | Set up to 50 case-insensitive blocked words/phrases (40 characters each). Use off to clear; omit values to view. Matches whole words/phrases, with Unicode normalization and punctuation separation. Applied to new confessions, replies, poll questions and choices. |
| /panel channel:… | Repair or move the single Confess panel to the bottom of a configured feed. By default, use the current feed or primary. The bot automatically replaces the panel after a new top-level post. |
| /poll channel:… hours:24 | Create an anonymous poll with two to five choices, one per line. Duration is 1–168 hours (24 by default). Members can vote once and change their vote while open; Results shows current/final totals privately. |

New post cards have Report and Reply buttons, but no individual Confess button. Scheduled maintenance restores missing panels and gradually removes old per-post Confess controls (four older posts per run, preserving content and other controls). Panel updates are leased per channel; the reconciler repairs missing or interrupted panels. A very old untracked panel that is no longer among the latest 100 messages may require manual removal.

Poll creators use the same numbered, encrypted author links and accountable moderation as other posts. Ballots use a per-poll keyed pseudonymous identifier and never show member identities in the voting interface. On close, only aggregate totals remain and the voter keys are deleted. Operators who control the key and database could correlate keyed identifiers before closure. Poll questions/choices are retained until the poll is removed. Screenshots and Discord/backups may retain content after deletion.

On each confession feed, grant the bot **Create Public Threads** and **Send Messages in Threads** as well as the existing permissions. Members can click Reply instead of posting under their own names; optionally deny ordinary members Send Messages in Threads if the server wants bot-only anonymous discussion. Replies receive their own persistent server-wide IDs and can be individually reported, redacted or revealed. The original thread must remain public and unlocked for new replies. Existing posts may use /reply even if they predate the Reply button; existing cards are not rewritten.

New identity checks have HMAC-signed receipts published in the original channel/thread before disclosure and stored in immutable D1 audit tables. /audit verifies receipts; old audit entries are unsealed. This is tamper-resistant, not tamper-proof against an operator who controls both the database and encryption key. Posting and replying have a five-second per-member cooldown scoped to each destination channel or thread, repeated submissions are blocked for ten minutes, and repeat reports of the same post by the same member are blocked for one day. Reports and replies never disclose their authors publicly. All Discord sends disable mentions, including moderator audit receipts. Reports remain available for 30 days; the resolution log persists without reporter identities.

For a new environment, bind an empty D1 database as DB and apply worker/schema.sql once. Deploy worker/index.mjs with forms.mjs as its sibling module, a compatibility date of 2025-12-01 or newer, and the cron schedule `*/2 * * * *`. Configure the bindings above and a dedicated custom domain. Verify that unsigned POST requests to /interactions return 401. Never commit tokens or private configuration.

## Optional local Gateway mode

The instructions below apply only to the Node.js Gateway build. Leave the Discord Interactions Endpoint URL blank for this mode.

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

5. Create a server-wide text feed where @everyone can view messages and read history. Allow the bot to post, and consider denying Send Messages to members. Create a separate reports inbox hidden from @everyone. Give the bot and the chosen moderator role access. Better Confessions rejects feed overrides that deny viewing or history to any role or member. In the inbox, grant View Channel only to the configured moderator role and Better Confessions (directly or via its managed bot role). Administrators may still have access. Allow members to use application commands in at least one channel.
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

Reports and checks have separate 30-second per-user cooldowns. Basic filtering rejects common links and mentions. Human moderation is still necessary. Failed submissions can leave gaps in numbering. If Discord returns a message ID but saving it fails, Better Confessions attempts to delete the message. A network failure or crash can still leave a post without a database record. Removing a post directly in Discord does not erase its stored ID. Use /redact.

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
- Discord admins can delete notices or change channel visibility. Better Confessions checks visibility and verifies the notice immediately before reading the encrypted ID. It cannot guarantee that everyone sees it or prevent deletion after verification. The audit list remains available if a notice is deleted.
- Screenshots, wording and timing can identify people. Never promise absolute anonymity. Restrict host access and avoid logging interaction payloads.

## Verify before launch

Use two test accounts and harmless text. Confirm that a member can submit, report and review /audit but cannot reveal. Confirm a moderator sees the public notice before receiving the private ID. Remove the bot's Send Messages permission in the feed and confirm a reveal fails. Restore it, test /redact, then restart the worker to check persistence. Automated tests exercise the real embedded database with simulated Discord delivery.
