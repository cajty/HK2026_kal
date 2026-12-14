"""Single place for shared limits: 120s freshness, 500 events, 20k/1s, 6/8 bits, intervals."""

from __future__ import annotations

BUCKET = "logs"
NODES = ("n1", "n2", "n3")
WORM_NODES = frozenset(("n2", "n3"))
MINIO_HOSTS = {"n1": "warm-n1:9000", "n2": "cold-n2:9000", "n3": "cold-n3:9000"}
DB_HOST = "hot"

# Ingest limits (SUJET.md partie 2)
FRESHNESS_WINDOW_S = 120.0
MIN_EVENTS = 1
MAX_EVENTS = 500
POW_WINDOW_S = 1.0
POW_WINDOW_MAX_EVENTS = 20_000
POW_DIFFICULTY_NORMAL = 6
POW_DIFFICULTY_PEAK = 8

REJECTION_CAUSES = ("structure", "pow", "hash", "key", "signature", "clock", "replay")

# Ingestion/cleaning labels
SECRET_KINDS = ("token", "password", "cookie", "key")

# Forensics / privacy (SUJET.md partie 5)
INVESTIGATOR_ROLE = "investigator"
HEADER_ROLE = "X-HK-Role"
HEADER_CASE_ID = "X-HK-Case-ID"
HEADER_REASON = "X-HK-Reason"
HEADER_APPROVAL_A = "X-HK-Approval-A"
HEADER_APPROVAL_B = "X-HK-Approval-B"
REASON_MIN_LENGTH = 20
REASON_MAX_LENGTH = 300
FORENSIC_PAGE_LIMIT = 100
FORENSIC_MAX_RESULTS = 500
DENIAL_REASONS = ("role", "case", "reason", "approval", "export")

# Storage object prefixes (SUJET.md partie 3)
BATCH_KEY_PREFIX = "batches"
MANIFEST_KEY_PREFIX = "manifests"
