-- Remove only retired web authentication data after deploying Worker v9.
DROP TABLE IF EXISTS dash_sessions;
DELETE FROM transient WHERE k LIKE 'oauth:%' OR k LIKE 'oauth-limit:%';
