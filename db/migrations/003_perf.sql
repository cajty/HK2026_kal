-- Performance append-only : la table events ne subit jamais UPDATE/DELETE (rétention par chunks).
-- Désactive autovacuum/autoanalyze sur le parent hypertable et ses chunks (TimescaleDB 2.18
-- propage les paramètres de stockage aux chunks existants et futurs). Évite les pics de latence
-- d'ingestion pendant les charges soutenues (15 000 événements/s).
ALTER TABLE events SET (
    autovacuum_enabled = false,
    autovacuum_vacuum_threshold = 1000000000,
    autovacuum_vacuum_scale_factor = 100,
    autovacuum_analyze_threshold = 1000000000,
    autovacuum_analyze_scale_factor = 100
);
