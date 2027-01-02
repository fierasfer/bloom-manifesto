-- Additive migration; safe to apply again. Retains every existing post and counter.
CREATE TABLE IF NOT EXISTS extra_feeds(g TEXT NOT NULL, feed TEXT NOT NULL, PRIMARY KEY(g,feed));
CREATE TABLE IF NOT EXISTS preferences(g TEXT PRIMARY KEY, color INTEGER NOT NULL DEFAULT 10000846, title TEXT NOT NULL DEFAULT 'Confession', style TEXT NOT NULL DEFAULT 'classic', categories TEXT NOT NULL DEFAULT '[]', reveal_reasons TEXT);
CREATE TABLE IF NOT EXISTS post_details(g TEXT NOT NULL, n INTEGER NOT NULL, root_n INTEGER, category TEXT, PRIMARY KEY(g,n));
CREATE INDEX IF NOT EXISTS post_roots ON post_details(g,root_n);
CREATE TABLE IF NOT EXISTS report_resolutions(id INTEGER PRIMARY KEY, g TEXT NOT NULL, moderator TEXT NOT NULL, outcome TEXT NOT NULL, ts INTEGER NOT NULL DEFAULT(unixepoch()));
CREATE INDEX IF NOT EXISTS resolved_reports ON report_resolutions(g,id);
CREATE TRIGGER IF NOT EXISTS resolution_update BEFORE UPDATE ON report_resolutions BEGIN SELECT RAISE(ABORT,'immutable'); END;
CREATE TRIGGER IF NOT EXISTS resolution_delete BEFORE DELETE ON report_resolutions BEGIN SELECT RAISE(ABORT,'immutable'); END;
CREATE TABLE IF NOT EXISTS audit_seals(id INTEGER PRIMARY KEY, receipt TEXT NOT NULL, FOREIGN KEY(id) REFERENCES audit(id));
CREATE TRIGGER IF NOT EXISTS seal_update BEFORE UPDATE ON audit_seals BEGIN SELECT RAISE(ABORT,'immutable'); END;
CREATE TRIGGER IF NOT EXISTS seal_delete BEFORE DELETE ON audit_seals BEGIN SELECT RAISE(ABORT,'immutable'); END;
