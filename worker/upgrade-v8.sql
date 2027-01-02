-- Additive BBC v8 migration, safe to repeat.
CREATE TABLE IF NOT EXISTS rate_config(g TEXT PRIMARY KEY,seconds INTEGER NOT NULL DEFAULT 5,per_minute INTEGER NOT NULL DEFAULT 20);
CREATE TABLE IF NOT EXISTS channel_rates(g TEXT NOT NULL,channel TEXT NOT NULL,seconds INTEGER NOT NULL,PRIMARY KEY(g,channel));
CREATE TABLE IF NOT EXISTS server_limits(g TEXT NOT NULL,bucket TEXT NOT NULL,used INTEGER NOT NULL,expires INTEGER NOT NULL,PRIMARY KEY(g,bucket));
CREATE INDEX IF NOT EXISTS server_limits_expiry ON server_limits(expires);
CREATE TABLE IF NOT EXISTS approval_config(g TEXT PRIMARY KEY,enabled INTEGER NOT NULL DEFAULT 0,channel TEXT);
CREATE TABLE IF NOT EXISTS approval_queue(g TEXT NOT NULL,id TEXT NOT NULL,channel TEXT NOT NULL,msg TEXT,payload TEXT,state TEXT NOT NULL DEFAULT 'pending',expires INTEGER NOT NULL,PRIMARY KEY(g,id));
CREATE INDEX IF NOT EXISTS queue_expiry ON approval_queue(expires);
CREATE TABLE IF NOT EXISTS post_reactions(g TEXT NOT NULL,n INTEGER NOT NULL,voter TEXT NOT NULL,kind TEXT NOT NULL,PRIMARY KEY(g,n,voter));
CREATE TABLE IF NOT EXISTS dash_sessions(id TEXT PRIMARY KEY,data TEXT NOT NULL,expires INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS dash_sessions_expiry ON dash_sessions(expires);
