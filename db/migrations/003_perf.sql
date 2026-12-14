-- Performance : table events append-only (rétention par chunks) et réglages PostgreSQL
-- pour tenir 15 000 événements/s sans pics de latence (checkpoints/fsync/autovacuum).
ALTER TABLE events SET (
    autovacuum_enabled = false,
    autovacuum_vacuum_threshold = 1000000000,
    autovacuum_vacuum_scale_factor = 100,
    autovacuum_analyze_threshold = 1000000000,
    autovacuum_analyze_scale_factor = 100
);
ALTER SYSTEM SET shared_buffers = '512MB';
ALTER SYSTEM SET effective_cache_size = '2GB';
ALTER SYSTEM SET max_wal_size = '4GB';
ALTER SYSTEM SET checkpoint_timeout = '15min';
ALTER SYSTEM SET wal_compression = on;
ALTER SYSTEM SET commit_delay = 2000;
ALTER SYSTEM SET commit_siblings = 2;
