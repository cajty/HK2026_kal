# HK 2026 Phase 1 — Team mon-equipe

## Context
- Team workspace for HK 2026 "Dataverse 5.0" Phase 1 "Chronique de confiance".
- Kit is READ-ONLY at `../Phase 1 HK_2026/`. Never modify kit files.
- Source of truth: `../Phase 1 HK_2026/SUJET.md`, `REGLEMENT.md`, `KIT/contracts/`, `KIT/test-vectors/`, `KIT/sample-corpus/manifest.json`.
- Architecture and task plan: `PLAN.md`.

## Golden rules (never violate)
- Offline only: no Internet at build/start/runtime, no cloud/external API. New Python libs must be wheels in `vendor/wheels/`.
- Read exactly env variable names from `.env.example`; never hardcode values or secrets.
- Rejected batch leaves ZERO trace in `events`, `custody`, MinIO; only one minimal row in `rejections` (pseudonymized sender, never payload).
- Secrets (password/token/cookie/key) never stored in plaintext anywhere: DB, N1/N2/N3, logs (`docker compose logs`).
- Personal identifiers (`src_ip`, `dst_ip`, `subject_id`, `actor`) only pseudonymized (HMAC with `HK_HMAC_KEY`) in storage; never plaintext.
- Do not touch `monitoring/grafana/jury/`; do not disable WORM, audit or access control; no jury-detection/hardcoded answers.
- Keep Docker role labels: `gateway`, `hot`, `warm-n1`, `cold-n2`, `cold-n3`.
- Any AI assistant use must be declared in `README.md`.

## Architecture rules
- Dependency direction: `routes/` -> `services/gateway/` -> `services/hot_database/` or `services/*_storage/` -> `core/`.
- `routes/*` = thin HTTP only. Business rules live in `services/gateway/*`.
- Shared helpers in `core/` only when used by 2+ modules (errors, constants, timeutil, pseudonym, auth, hashing, manifest, object_keys, retry, logging, rest). No generic catch-all utils.
- Reuse `app/hklib.py` for canonical JSON, signature, PoW, Merkle, custody hashes, pseudonym; never reimplement formulas.
- Starter `api/app/main.py` already defines Settings + 14 required metrics. Never rename or remove metric names; preserve exact metric labels.
- Storage N1/N2/N3 files are thin rules over shared `core/storage.py`; never copy MinIO client logic.

## Implementation workflow (one step at a time)
1. Open `PLAN.md`; pick the first unchecked step.
2. Read the relevant subject section/contract before editing.
3. Write or update the test for the rule first when practical.
4. Implement minimally in the planned files.
5. Run the verify gate (see below); fix failures before moving on.
6. Tick the `PLAN.md` box and note evidence for `PREUVES.md`.
7. Do not start next phase while current gate fails.

## Verify gate commands
```bash
# Stack
docker compose build --pull=false
docker compose up -d --pull never
curl -s http://localhost:19443/health
curl -s http://localhost:19443/metrics | head

# API tests (adjust runner if pytest is added to dev deps/image)
docker compose exec api python -m pytest -q api/tests 2>/dev/null || python -m pytest -q api/tests

# Sample corpus / generator from kit (dated fixtures: regenerate with --created-at now if freshness rejects)
python "../Phase 1 HK_2026/KIT/generator-dev/hk2026_generator.py" generate --count 25 --output /tmp/lot.json
python "../Phase 1 HK_2026/KIT/generator-dev/hk2026_generator.py" send --file /tmp/lot.json

# Shape checks
python "../Phase 1 HK_2026/KIT/validator-public/validate.py" --submission . --base-url http://localhost:19443
python "../Phase 1 HK_2026/KIT/scripts/preflight-submission.py" . --stage start
```

## Coding rules
- Keep modules small and typed; no over-engineering (no DI framework, no fakes layer, no external broker).
- No placeholder markers left in submission files; README.md and PREUVES.md must be fully completed before submission.
- Safe logging: never log IP, subject_id, secrets, payload content.
- Prioritize exact HTTP codes, exact metric names, durability after restart, and timing targets from `docs/diagrams/timing-performance-flow-EN.drawio`.
