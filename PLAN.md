# Implementation plan — HK 2026 Phase 1 (14h30)

Tick boxes as phases pass their gate. Use with `CLAUDE.md` workflow.

## Phase 0 — Setup & baseline (30 min)
- [x] `verify-kit.py` and `doctor.py` pass
- [x] `docker compose build --pull=false` and `up -d --pull never` succeed
- [x] `/health` healthy; Grafana shows empty jury dashboards
- [x] Send generator batch -> confirms 501
- **Gate:** stack healthy, baseline known.

## Phase 1 — Refactor starter into skeleton (1h)
- [x] `config.py` holds Settings (exact env names)
- [x] `core/metrics.py` holds metrics (exact names preserved, incl. dashboard metrics)
- [x] `core/db.py` pool + helpers; `core/storage.py` shared MinIO client/retry/WORM guard
- [x] `main.py` creates app, lifespan, includes routers
- [x] Helpers created: errors, constants, timeutil, pseudonym, object_keys, hashing, manifest, auth, logging, retry, rest
- **Gate:** `/health` healthy; `/metrics` exposes 14 required names; existing 501 routes preserved.

## Phase 2 — DB schema + repos (45 min)
- [x] `db/migrations/002_solution.sql` adds outbox/pending jobs table (+ needed indexes) without breaking 001 tables/columns
- [x] `services/hot_database/*_repo.py` implemented: events, custody, rejections, integrity, subject_keys, audit, outbox
- [x] `docker compose down -v && docker compose up -d` applies 001+002
- **Gate:** clean restart applies migrations; repo smoke test passes.

## Phase 3 — Part 2: Receiving batches (3h)
- [x] `services/gateway/ingest.py`: 7 checks in exact order with codes (422, 429, 422, 403, 403, 422, 409); first failure wins
- [x] Reject path: only `rejections` row (pseudonymized sender HMAC 16 chars), `hk_rejections_total{cause}`, nothing else
- [x] PoW server difficulty 6/8 bits, 1 s sliding window >20,000 -> 8 bits <2 s, back to 6 after peak; publish hk_pow_difficulty/hk_pow_window_events; client field ignored
- [x] Accept: 202, metrics hk_logs_received_total, hk_logs_accepted_total, hk_batches_total{result}, hk_ingestion_seconds, hk_pow_validations_total{result}
- [x] `routes/ingest.py` wires POST
- [x] `test_sample_corpus.py`: 8 sample batches expected codes; cumulative-defect and wrong-key cases; zero trace on reject
- **Gate:** sample corpus passes; dashboards A/B/D have data.

## Phase 4 — Part 3: Clean, store, prove (3h)
- [x] `services/gateway/cleaning.py`: minimize; HMAC pseudonymize src_ip/dst_ip/subject_id/actor; mask secrets before storage (+ hk_secret_redactions_total{kind}); per-subject AES-GCM key wrapped in subject_keys; archived object = cleaned batch
- [x] Safe logging: no plaintext IDs/secrets in docker logs
- [x] `services/gateway/proof.py`: Merkle per spec; custody hash via hklib; first prev=64 zeros; serialized one-batch-at-a-time chain writer
- [x] `services/gateway/archive.py` + storage services: `batches/<batch_id>.json` + manifest to N1 versioned, N2/N3 WORM; durable outbox; all within <5 s
- [x] `routes/storage.py` + `/storage/status` per schema
- [x] Replication metrics hk_replication_lag_seconds/writes_total/pending_objects
- **Gate:** DB + 3 MinIO <5 s; manual hklib recompute matches; no plaintext identifiers/secrets anywhere; sample 03 redacted; 100 parallel batches -> no chain branch.

## Phase 5 — Part 4: Integrity & repair (1h30)
- [x] Verifier loop every HK_INTEGRITY_INTERVAL_SECONDS (<=10 s) re-reads recent N1, compares SHA-256 to custody/N2 manifest (never N1)
- [x] Mismatch: integrity_incidents + audit_log <15 s -> restore byte-identical from N2 as new N1 version -> close incident
- [x] N2 down: ingestion zero 5xx; hk_storage_healthy{n2}=0 in <30 s; pending jobs; return backfill + verify <2 min
- [x] `routes/integrity.py`: GET /integrity/status, POST /integrity/verify (Bearer jury)
- [x] Metrics: last verification ts, incidents, restorations, objects verified, duration, hk_chain_valid{chain=custody}
- **Gate:** corrupt 1 byte N1 -> detect <15 s -> auto-restore; stop/start cold-n2 passes; dashboards C/F boxes fed.

## Phase 6 — Part 5: Forensics, audit, erasure (2h)
- [x] `services/gateway/forensics.py` + `routes/forensics.py`: 3 headers required else 403 audited; masked default, <=100/page, response <2 s in forensic-proof.schema.json; decrypt only with both approvals; mass export 403/429
- [x] `services/gateway/audit.py` + `routes/audit.py`: chained audit_log rows SHA256(previous_hash + line), no personal data; GET /audit/access investigator only, filtered/paginated
- [x] `services/gateway/privacy.py` + `routes/privacy.py`: erase requires Bearer jury + both approvals; wrapped_key NULL + destroyed_at; WORM/hash/custody untouched; proof without personal data; status only; hk_privacy_erasure_total
- **Gate:** test_privacy + manual scenarios pass; erasure keeps Merkle/custody valid; dashboard G fed.

## Phase 7 — Part 6: Load, tune, submit (2h)
- [ ] `load --rate 15000 --duration 60`: zero 500, zero legitimate loss, p99 hk_ingestion_seconds <=50 ms
- [ ] Parallel load >20k/s: difficulty switch <2 s, invalid PoW 429, legit pass, /health <1 s
- [ ] Tune measured bottlenecks (DB batch writes, pool, async archive, thread pool for MinIO, compiled regex, key cache)
- [ ] `README.md` complete (start/stop, architecture, privacy choices, technical choices, limits, declared AI tools)
- [ ] `PREUVES.md` all boxes ticked with evidence
- [ ] All 6 jury dashboards + Synthèse show no "no data"
- [ ] `validate.py --submission . --base-url ...` PASS
- [ ] `preflight-submission.py . --stage final` PASS
- [ ] Fresh unzip, network off, build + up, healthy <5 min
- [ ] `remettre.py` archive + SHA-256 sent separately
- **Gate:** all submission checks pass; archive ready.
