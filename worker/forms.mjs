// Canonical registration and modal definitions for the deployed Worker.
const string = (name, description, required = false, extra = {}) => ({
  type: 3,
  name,
  description,
  required,
  ...extra,
});
const channel = (name, description, required = false) => ({
  type: 7,
  name,
  description,
  required,
  channel_types: [0],
});
const number = (
  name = "number",
  description = "Confession or reply number",
) => ({
  type: 4,
  name,
  description,
  required: true,
  min_value: 1,
  max_value: 2147483647,
});
const choice = (name, value = name) => ({ name, value });
const cmd = (name, description, options = [], manager = false) => ({
  type: 1,
  name,
  description,
  options,
  ...(manager ? { default_member_permissions: "32" } : {}),
});
export const reasons = [
  "Harassment",
  "Threat or safety concern",
  "Private information",
  "Spam or abuse",
];
export const outcomes = ["Dismissed", "Action taken", "Post removed"];
export const commands = [
  cmd(
    "setup",
    "Choose the primary confession feed and moderator role",
    [
      channel("feed", "Primary public confession channel", true),
      {
        type: 8,
        name: "moderators",
        description: "Optional moderator role; defaults to server owner only",
        required: false,
      },
      channel("logs", "Private reports and moderator action logs"),
    ],
    true,
  ),
  cmd("confess", "Post anonymously in a confession feed", [
    channel(
      "channel",
      "Choose a configured feed (defaults to this channel or primary)",
    ),
  ]),
  cmd("reply", "Reply anonymously in a confession's public thread", [number()]),
  cmd("self-delete", "Privately remove your own confession, reply or poll", [
    number("number", "Your post number"),
  ]),
  cmd(
    "word-filter",
    "Manage the server's blocked words and phrases",
    [
      string(
        "values",
        "Separate words or phrases with |; enter off to clear; omit to list",
        false,
        { max_length: 1800 },
      ),
    ],
    true,
  ),
  cmd(
    "panel",
    "Repair or move the single Confess button to the bottom of a feed",
    [
      channel(
        "channel",
        "Configured confession feed (defaults to current or primary)",
      ),
    ],
    true,
  ),
  cmd("poll", "Create an anonymous poll in a confession feed", [
    channel("channel", "Configured confession feed"),
    {
      type: 4,
      name: "hours",
      description: "Voting duration in hours (default 24)",
      min_value: 1,
      max_value: 168,
      required: false,
    },
  ]),
  cmd("tutorial", "Learn how to use, moderate or set up Better Confessions", [
    string("topic", "Choose a tutorial section", false, {
      choices: [
        choice("Members", "members"),
        choice("Moderators", "moderators"),
        choice("Server setup", "setup"),
      ],
    }),
  ]),
  cmd("edit", "Privately edit your own confession or reply", [number()]),
  cmd("react", "React anonymously to a confession or reply", [
    number(),
    string("reaction", "Choose one reaction or remove your vote", true, {
      choices: [
        choice("Heart", "heart"),
        choice("Like", "like"),
        choice("Support", "support"),
        choice("Remove", "remove"),
      ],
    }),
  ]),
  cmd(
    "approval",
    "Enable or disable private moderator review before posting",
    [
      {
        type: 5,
        name: "enabled",
        description: "Require approval before public posting",
        required: false,
      },
      channel(
        "channel",
        "Private approval channel; omit to create a new one on enable",
      ),
    ],
    true,
  ),
  cmd(
    "rate-limit",
    "Configure per-channel and server-wide posting limits",
    [
      {
        type: 4,
        name: "seconds",
        description: "Member cooldown in seconds (1 to 600)",
        min_value: 1,
        max_value: 600,
        required: false,
      },
      {
        type: 4,
        name: "per-minute",
        description:
          "Maximum total submissions per server per minute (1 to 120)",
        min_value: 1,
        max_value: 120,
        required: false,
      },
      channel(
        "channel",
        "Optional feed to override, otherwise default for every channel",
      ),
      {
        type: 5,
        name: "reset-channel",
        description: "Remove the specified channel override",
        required: false,
      },
    ],
    true,
  ),
  cmd("dashboard", "Open your server administration dashboard"),
  cmd("privacy", "See who can access your identity and for how long"),
  cmd("audit", "Review public identity check receipts", [
    string("before", "Audit ID cursor", false, { max_length: 19 }),
  ]),
  cmd(
    "reveal",
    "Request an identity check; your name and reason will be public",
    [
      number(),
      string("reason", "Select a configured reveal reason", true, {
        autocomplete: true,
        max_length: 60,
      }),
    ],
  ),
  cmd("report", "Flag a confession or reply privately", [
    number(),
    string("reason", "Select a report category", true, {
      choices: reasons.map((v) => choice(v)),
    }),
  ]),
  cmd("redact", "Remove a post and erase its stored author link", [number()]),
  cmd("reports", "Review private reports and their resolution status", [
    string("status", "Report queue", false, {
      choices: [
        choice("Open", "open"),
        choice("Resolved", "resolved"),
        choice("All", "all"),
      ],
    }),
    string("before", "Report ID cursor", false, { max_length: 19 }),
  ]),
  cmd("resolve", "Resolve a private report", [
    number("report", "Report ID"),
    string("outcome", "Resolution outcome", true, {
      choices: outcomes.map((v) => choice(v)),
    }),
  ]),
  cmd(
    "feeds",
    "Manage additional confession feeds",
    [
      string("action", "Manage configured feeds", true, {
        choices: ["add", "remove", "list"].map((v) => choice(v)),
      }),
      channel("channel", "Feed to add or remove"),
    ],
    true,
  ),
  cmd(
    "appearance",
    "Customize the appearance of new confessions and replies",
    [
      string("color", "Six-digit hex accent (e.g. #9899CE)"),
      string("title", "Confession heading (up to 24 characters)", false, {
        max_length: 24,
      }),
      string("style", "Body typography", false, {
        choices: [choice("Classic", "classic"), choice("Plain", "plain")],
      }),
    ],
    true,
  ),
  cmd(
    "categories",
    "Set confession categories or clear them",
    [
      string("values", "Separate up to 10 labels with |, or enter off", false, {
        max_length: 400,
      }),
    ],
    true,
  ),
  cmd(
    "reveal-reasons",
    "Configure identity reveal reasons",
    [
      string(
        "values",
        "Separate up to 10 reasons with |, or enter default",
        false,
        { max_length: 650 },
      ),
    ],
    true,
  ),
];
export const form = {
  custom_id: "confess:CHANNEL",
  title: "Confess",
  components: [
    {
      type: 18,
      label: "Your confession",
      description:
        "Public post. Mods can check your ID for 30 days. Checks are public.",
      component: {
        type: 4,
        style: 2,
        custom_id: "body",
        required: true,
        min_length: 1,
        max_length: 1800,
        placeholder: "Leave out identifying details.",
      },
    },
  ],
};
