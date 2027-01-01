#!/usr/bin/env bash
# Temporary remote testing in a trusted Codespace. No token stored on disk.
set +x
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
if ! node -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 24 ? 0 : 1)' 2>/dev/null; then
  if ! command -v nvm >/dev/null && [[ -s "${NVM_DIR:-$HOME/.nvm}/nvm.sh" ]]; then
    source "${NVM_DIR:-$HOME/.nvm}/nvm.sh"
  fi
  command -v nvm >/dev/null || { echo 'Node 24+ required. Run nvm install 24 first.'; exit 1; }
  nvm install 24
fi
npm ci --omit=dev --ignore-scripts
export APPLICATION_ID=1588442122045100178
read -rp 'Discord test server ID: ' GUILD_ID
[[ "$GUILD_ID" =~ ^[0-9]{17,20}$ && "$GUILD_ID" != "$APPLICATION_ID" ]] || { echo 'Expected a Discord server ID.'; exit 1; }
export GUILD_ID
# Keep test data separate from the normal .env and production database.
export DATABASE_URL=''
export DATA_DIR="$PWD/data/test-$GUILD_ID"
mkdir -p data
keyfile="data/test-$GUILD_ID.key"
if [[ ! -e "$keyfile" ]]; then
  [[ ! -d "$DATA_DIR" ]] || { echo 'Missing test key for existing data. Restore it before continuing.'; exit 1; }
  node -e 'require("node:fs").writeFileSync(process.argv[1],require("node:crypto").randomBytes(32).toString("hex"),{flag:"wx",mode:0o600})' "$keyfile"
fi
IDENTITY_KEY=$(cat "$keyfile")
[[ "$IDENTITY_KEY" =~ ^[0-9a-f]{64}$ ]] || { echo 'Invalid test key.'; exit 1; }
export IDENTITY_KEY
read -rsp 'Better Confessions bot token (input hidden): ' DISCORD_TOKEN
echo
[[ -n "$DISCORD_TOKEN" ]] || { echo 'Token required.'; exit 1; }
export DISCORD_TOKEN
node src/register.ts
exec node src/bot.ts
