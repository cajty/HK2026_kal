-- Performance ingestion : retire deux index non utilisés par l'API ni les exporteurs.
-- Conserve les index de recherche (log_id, batch_id, src_ip_pseudo, subject_pseudo).
DROP INDEX IF EXISTS events_action;
DROP INDEX IF EXISTS events_event_type;
