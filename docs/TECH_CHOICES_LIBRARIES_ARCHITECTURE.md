# Technical choices — Libraries, Architecture & Why

Reference for phase 1 HK 2026 team implementation. All runtime packages come from `vendor/wheels/` (offline Docker build with `PIP_NO_INDEX=1`, `--no-index --find-links /wheels`). Any new library must be vendored as a Linux wheel for Python 3.12 and declared with its licence in `README.md`.

---

## 1. Runtime libraries (already available in the kit)

| Library | Role in solution | Why it is a good fit |
|---|---|---|
| `app/hklib.py` (provided) | Canonical JSON, ECDSA P-256 verify, PoW digest, Merkle leaves/root/proof, custody hash, pseudonym | Reference implementation matching `KIT/test-vectors/`; guarantees exact formula compliance. Use directly, never reimplement. |
| `fastapi` 0.115 | HTTP API routes, headers, query params, validation, dependency wiring | Async native; Pydantic models reject malformed batches early; lifespan hooks start/stop workers; small overhead. |
| `uvicorn` 0.34 | ASGI server | Lightweight async server; one process keeps the custody-chain single-writer simple; already runs `app.main:app`. |
| `pydantic` (via FastAPI) | Request/response models, schema validation | Fast Rust `pydantic-core`; validates structure before expensive crypto/DB work. |
| `psycopg[binary]` 3.2 | TimescaleDB (hot) access | Async connection pool, binary protocol, transactions, `executemany` / COPY; direct SQL control for p99 ≤ 50 ms and batched 500-event inserts. |
| `psycopg-pool` 3.2 | Async connection pool | Reuses connections; avoids per-request connect latency. |
| `minio` 7.2 | N1/N2/N3 object storage, manifests, versioning/WORM | Official MinIO client; uploads exact bytes with SHA-256; wrap sync calls in thread pool so async loop is never blocked. |
| `cryptography` 45 | AES-GCM encryption per subject, key wrapping, ECDSA verify helpers, random keys | OpenSSL-backed C speed; same library family as `hklib`; deterministic tested primitives. |
| `prometheus-client` 0.22 | All 14 required + 15 dashboard metrics, `/metrics` | Thread-safe counters/gauges/histograms; exact metric names from kit preserved; negligible overhead. |
| Python stdlib (`asyncio`, `re`, `hashlib`, `hmac`, `json`, `base64`, `time`, `datetime`, `uuid`, `logging`, `dataclasses`, `secrets`, `contextlib`) | Bounded queue, timeout `wait_for`, redaction regex, SHA-256/HMAC, canonical helpers, logging | C implementations for hash/regex/JSON; zero extra dependencies; no wheel/licence burden. |

### 1.1 Optional performance libraries (only after profiling)

| Library | What it speeds | Why / conditions |
|---|---|---|
| `uvloop` | asyncio event loop | Cited 2–4x faster async scheduling under high concurrency. Needs Linux wheel in `vendor/wheels/`. Add only if event loop is measured bottleneck. |
| `httptools` | HTTP parsing in uvicorn | Cited ~40% faster request parsing. Needs wheel; less lenient for malformed requests (fine for JSON API). |
| `orjson` | JSON encode/decode | 3–10x faster JSON. **Never** for canonical crypto bytes: keep `hklib.canonical_json` for signature/Merkle/hash inputs. HTTP responses only. |
| `secretmask` | Extra deterministic secret masking | Zero-dependency pure Python library for logs/strings/JSON (Bearer, password assignments, JWT, PEM, vendor prefixes). Optional extra detector layer; must be vendored, wrapped to emit required `[SECRET:token|password|cookie|key]` and `hk_secret_redactions_total{kind}`; must be tested against `03-secret-leak-batch.json` and custom `HKDEV-*` formats. |

**Statut (2026-12-14) :** les quatre bibliothèques de cette section sont intégrées — roues Python 3.12 dans `vendor/wheels/`, versions épinglées dans `api/requirements.txt`.
- `orjson` : décodage du corps HTTP de `POST /ingest/batch` et réponses JSON (`ORJSONResponse`) ; jamais utilisé pour les octets canoniques de `hklib`.
- `uvloop` + `httptools` : `uvicorn --loop uvloop --http httptools` (image API) et `uvloop.run()` pour le worker de fond.
- `secretmask` : couche détectrice supplémentaire dans `cleaning.mask_secrets` (après les motifs maison), sortie normalisée `[SECRET:token|password|cookie|key]` et comptée dans `hk_secret_redactions_total{kind}` ; emails/cartes exclus pour ne pas modifier le format des événements normaux.
- `msgspec` : validation typée stricte des événements (`_EventShape` dans `ingest.py`, remplace les contrôles Python par champ) et encodage JSON rapide des archives/manifests (`cleaning.CleanedBatch.archive_bytes`, `archive.build_archive_from_db`) — octets identiques au `json.dumps` compact UTF-8 ; `hklib.canonical_json` reste utilisé pour les octets cryptographiques.

### 1.2 Test-only libraries (dev)

| Library | Use | Notes |
|---|---|---|
| `unittest` (stdlib) | Unit tests for policies, Merkle, custody, redaction | No install needed. |
| `pytest` (optional) | Easier test runner if vendored into `vendor/wheels/` + declared | Not in kit wheels; add wheel only if team wants it. |
| `httpx` (optional) | FastAPI TestClient / HTTP tests if vendored | Not in kit wheels; alternative: `curl` or direct function tests. |

**Statut (2026-12-14) :** `pytest` 9.2.0 et `httpx` 0.29.0 (avec `iniconfig`, `packaging`, `pluggy`, `httpcore`) sont vendorisés dans `vendor/wheels/` et épinglés dans `api/requirements-dev.txt` (hors image API).

### 1.3 Rejected libraries and why

| Library / family | Why rejected |
|---|---|
| Presidio (`presidio-analyzer`, `presidio-anonymizer`) | ML/NLP for PII (names, emails, phones), not secrets; spaCy model files hundreds of MB not simple wheels; offline build hard; nondeterministic false negatives = plaintext secret leak; too slow for 15,000 ev/s / p99 ≤ 50 ms on 4 vCPU / 6 GiB. Could only inspire regex patterns. |
| spaCy / any ML model | Same ML problems: heavy models, offline hostile, slow, nondeterministic, does not detect required secret formats; no scoring benefit. |
| `keyscrub` | Logging/Otel filter integration; not needed; extra dependency without clear gain over small regex registry. |
| `detect-secrets` | Repo/file scanner, useful as pattern reference only; not a runtime redaction adapter. |
| `fastscrub` | C++20 backend requires compiler during build; offline image complexity. |
| `redact-secret` | Rust native extension, beta; build/offline risk. |
| ML secret-masker models (DistilBERT etc.) | ML reasons + recall weak on generic passwords; unacceptable false negative risk. |
| `numpy` / `pandas` | No vector computation; large wheels/RAM; pure Python + crypto stdlib enough. |
| `celery` / `redis` / `kafka` / external brokers | Not among 9 allowed images; add RAM/CPU/latency/failure points; internal bounded queue + DB outbox covers required durability. |
| `sqlalchemy` / `alembic` | ORM overhead and hidden SQL; migrations already applied from `db/migrations/*.sql`; psycopg direct repos give latency control. |
| `pgbaton` / `oncely` / `nats-outbox` | Nice outbox/idempotency helpers, but add dependencies/licences for ~1 table + 2 queries; implement small outbox in `core/queue.py` + `outbox_repo.py`. |
| `tenacity` / `python-dotenv` / `aiofiles` | Not needed: small retry helper in `core/retry.py`; env injected by Compose (`os.environ`); MinIO client via thread pool. |
| `requests` | Server makes no outbound HTTP calls. |
| `xxhash` / `blake3` | Not the required cryptographic algorithms; SHA-256/Merkle/custody must match `hklib` and test vectors. |

---

## 2. Architecture — patterns kept and why

### 2.1 Layered flow, dependency inward
`routes → services/gateway → services/hot_database | services/*_storage → core`
- **Why:** thin routes keep HTTP only; business rules once in `gateway`; repository/storage details isolated; shared helpers in `core`. Easy to test and understand under time pressure; matches SOLID/DRY without full clean-architecture overhead.

### 2.2 Transactional Outbox + relay worker (biggest win)
- Accepted batch: in **one DB transaction** write cleaned `events` rows + `custody` row + `outbox` job (`pending`, attempts, next_retry_at).
- Background relay claims jobs with `FOR UPDATE SKIP LOCKED`, processes N1/N2/N3, marks done; exponential backoff on failure; metrics pending/lag.
- **Why:** durable after crash/restart (no accepted batch lost); archive writes async so ingest stays p99 ≤ 50 ms while archives finish < 5 s; N2 outage queues pending copies invisibly to client and backfills < 2 min; no external broker; rejected batches never create outbox rows.

### 2.3 Single-writer write coordinator + group commit
- One logical coordinator assigns custody chain position/previous_hash and serializes chain head; cleaning/encryption/encoding/archive can run in parallel off that critical section; bounded channel gives backpressure; worker drains jobs in batches.
- **Why:** 100 parallel batches must produce zero branches (`UNIQUE(previous_hash)` still guards); avoids retry storms; keeps latency low by serializing only chain hash/position, not whole batch work.

### 2.4 Idempotent jobs and upsert consumers
- Retries keyed by `batch_id` + `node`; object key `batches/<batch_id>.json`; conditional claim `UPDATE ... SET status='running' WHERE status='pending' RETURNING ...`; same bytes/manifest on retry.
- **Why:** at-least-once delivery safe across N2 outage, container restart, worker concurrency; no duplicate custody rows or objects; WORM/versioning respected.

### 2.5 Health-gated storage adapter + failure isolation
- Per-node state healthy/down (`hk_storage_healthy`); ingest never blocks on a down node; periodic re-probe; recovery drains pending queue.
- **Why:** test F requires zero 5xx when cold-n2 stops, alert visible < 30 s, catch-up < 2 min on return.

### 2.6 Bounded queue + explicit backpressure
- Bounded in-memory/DB-backed queue; drain in batches; when full apply cheap backpressure/rejection path rather than OOM/500; keep `/health` < 1 s.
- **Why:** 4 vCPU / 6 GiB + 50k ev/s DDoS test B; pair with PoW check placed 2nd (1 SHA-256) as cheap flood filter.

### 2.7 Content-addressed append-only archives + manifests
- Store exact object bytes; manifest holds Merkle leaves, root, payload_hash, object SHA-256; N1 versioned, N2/N3 WORM; integrity compares against custody/N2 manifest, never N1's neighbour hash.
- **Why:** tamper detection < 15 s, byte-identical restore from N2, proofs remain valid after crypto-erasure.

### 2.8 Integrity verifier + repair worker
- Periodic loop every ≤ 10 s re-reads recent N1, compares hash, records incident + audit, restores from N2 as new version, verifies, closes.
- **Why:** test C pass; no human intervention; audit trail chained.

### 2.9 Crypto-erasure model
- Per-subject data key wrapped by `HK_MASTER_KEY` in `subject_keys`; erasure sets `wrapped_key = NULL` and `destroyed_at`; WORM objects/hashes/custody untouched.
- **Why:** satisfies immutable proof + right to erasure simultaneously; Merkle/custody remain valid; unreadable everywhere even with both approvals.

### 2.10 Forensics access control + chained audit
- 3 headers required (role/case/reason); masked default; ≤ 100 results/page; decrypt only with both approvals; mass export blocked; every action appends chained `audit_log` row with no personal data.
- **Why:** test G privacy/ethics; `< 2 s` response; traceability without surveillance.

### 2.11 Patterns NOT chosen
- Full event sourcing / CQRS / sagas / separate microservices / external message broker / ORM: over-engineering for a single small FastAPI app within 14h30; no scored benefit and adds failure modes/latency.

---

## 3. Key constraints that drive these choices
- Offline build and evaluation; only kit images allowed; new libs need vendored wheels + licence declaration.
- Jury machine: 4 vCPU / 6 GiB RAM.
- Timing targets: 15,000 ev/s, p99 ingestion ≤ 50 ms; archive + custody < 5 s; integrity detect < 15 s; N2 backfill < 2 min; forensics < 2 s; healthy < 5 min.
- Deterministic exact outputs: HTTP codes, Merkle roots, custody chain, metric names; no AI/ML at runtime.
- Any AI assistant usage must be declared in `README.md`; every team member must be able to explain any code.
