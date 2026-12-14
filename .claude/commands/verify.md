Run the verification gate for the team project (HK2026_kal) and report PASS/FAIL per check:

1. `docker compose ps` and `curl -s http://localhost:19443/health`.
2. Required metrics names present: compare `curl -s http://localhost:19443/metrics` against `../Phase 1 HK_2026/KIT/contracts/metrics-required.txt` and `metrics-dashboard.txt`.
3. Run tests: `docker compose exec api python -m pytest -q api/tests` or local fallback `python -m pytest -q api/tests`.
4. Run public validator: `python "../Phase 1 HK_2026/KIT/validator-public/validate.py" --submission . --base-url http://localhost:19443`.
5. Run preflight start: `python "../Phase 1 HK_2026/KIT/scripts/preflight-submission.py" . --stage start`.
6. Grep team code for hardcoded `.env` secrets/plaintext leaks and leftover literal "TODO" markers.

Do not fix unrelated code automatically; list failures with exact command output and suggest the smallest next fix.
