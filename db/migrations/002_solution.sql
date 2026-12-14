-- HK 2026 solution schema: durable outbox / pending jobs for archive & replication.
-- Additive only: does not alter or drop any 001_socle.sql table or column.

CREATE TABLE IF NOT EXISTS outbox_jobs (
    id           bigserial   PRIMARY KEY,
    job_type     text        NOT NULL,                         -- archive | replicate | verify | restore...
    node         text        NOT NULL DEFAULT '',              -- n1 / n2 / n3 or '' for node-agnostic
    batch_id     uuid,
    object_key   text        NOT NULL,
    payload      jsonb       NOT NULL DEFAULT '{}'::jsonb,
    status       text        NOT NULL DEFAULT 'pending'
                 CHECK (status IN ('pending', 'running', 'done', 'failed')),
    attempts     integer     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    available_at timestamptz NOT NULL DEFAULT now(),
    locked_at    timestamptz,
    locked_by    text,
    last_error   text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    completed_at timestamptz
);

-- Claim pending jobs in order; dedupe only active work so a later backfill can requeue.
CREATE INDEX IF NOT EXISTS outbox_jobs_claim_idx
    ON outbox_jobs (available_at, id) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS outbox_jobs_status_idx
    ON outbox_jobs (status, job_type);
CREATE INDEX IF NOT EXISTS outbox_jobs_node_status_idx
    ON outbox_jobs (node, status);
CREATE INDEX IF NOT EXISTS outbox_jobs_batch_idx
    ON outbox_jobs (batch_id);
CREATE INDEX IF NOT EXISTS outbox_jobs_object_idx
    ON outbox_jobs (object_key);
CREATE UNIQUE INDEX IF NOT EXISTS outbox_jobs_active_uniq
    ON outbox_jobs (job_type, object_key, node)
    WHERE status IN ('pending', 'running');

-- Cumulative node write outcomes for Prometheus export by the API process.
CREATE TABLE IF NOT EXISTS replication_stats (
    node   text   NOT NULL,
    result text   NOT NULL CHECK (result IN ('ok', 'failed')),
    total  bigint NOT NULL DEFAULT 0 CHECK (total >= 0),
    PRIMARY KEY (node, result)
);

-- Encrypted personal blob per cleaned event (needed to rebuild archive objects durably).
ALTER TABLE events ADD COLUMN IF NOT EXISTS encrypted_personal text;

-- Runtime snapshot written by the background verifier, exported by the API process.
CREATE TABLE IF NOT EXISTS integrity_runtime (
    id                    smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    last_verification     timestamptz,
    objects_verified_total bigint NOT NULL DEFAULT 0,
    last_duration_seconds double precision NOT NULL DEFAULT 0,
    chain_valid           boolean NOT NULL DEFAULT true
);
INSERT INTO integrity_runtime (id) VALUES (1) ON CONFLICT (id) DO NOTHING;
