# Rapport qualité de code — pylint, radon, vulture, import-linter

- Date : 2026-12-14
- État du code : après intégration des bibliothèques optionnelles (`orjson`, `uvloop`, `httptools`, `secretmask`, `pytest`/`httpx` en dev), factorisation des doublons (stockage N2/N3, helper d'en-tête) et réduction de complexité des 13 blocs C/D en A
- Outils (hors ligne, roues dans `vendor/wheels/`, dépendances dev dans `api/requirements-dev.txt`) :
  - pylint 4.2.0 (config `.pylintrc` : `duplicate-code` uniquement)
  - radon 6.0.1
  - vulture 2.16
  - import-linter 2.17 (config `.importlinter`)
- Périmètre : `api/app` (384 blocs, 78 fichiers Python)

## Commandes

```bash
python3.12 -m venv /tmp/pylint-venv
/tmp/pylint-venv/bin/pip install --no-index --find-links vendor/wheels -r api/requirements-dev.txt
/tmp/pylint-venv/bin/pylint api/app
/tmp/pylint-venv/bin/radon cc api/app -s -a
/tmp/pylint-venv/bin/vulture api/app --min-confidence 80
/tmp/pylint-venv/bin/vulture api/app
PYTHONPATH=api /tmp/pylint-venv/bin/lint-imports --no-logo
```

## pylint — duplication (R0801)

**0 occurrence** — note 10.00/10, exit 0.

Corrections appliquées :
- Stockage N2/N3 : implémentation commune dans `core/storage.py` (`ArchiveStore`, `store_archive_with_manifest`, `store_archive_and_manifest`, `read_archive_*`, `verify_archive_batch`, `bind_archive_store`) ; `services/n2_storage/store.py` et `services/n3_storage/store.py` sont de fines façades.
- Helper d'en-tête : `header_value(headers, name, *, strip=False)` dans `core/auth.py`, utilisé par `core/auth.py`, `services/gateway/audit.py` et `services/gateway/forensics.py`.

### Sortie complète

```text

--------------------------------------------------------------------
Your code has been rated at 10.00/10 (previous run: 10.00/10, +0.00)
```

## radon — complexité cyclomatique

- Blocs analysés : 384
- Complexité moyenne : **A (2.4791666666666665)**
- Répartition : A 359 · B 25 · C 0 · D 0 · E 0 · F 0
- **Aucun bloc C, D, E ni F** : les 13 blocs C/D précédents ont été découpés en helpers (ingest, cleaning, archive, forensics, manifest, integrity, storage, logging).

### Blocs restants en B (tous ≤ 10)

| Rang | Complexité | Élément | Fichier |
|---|---|---|---|
| B | 10 | `_init_label_sets` | `api/app/main.py` |
| B | 10 | `_process_job` | `api/app/services/gateway/archive.py` |
| B | 10 | `_search_events` | `api/app/services/gateway/forensics.py` |
| B | 10 | `manifest_from_archive` | `api/app/services/gateway/archive.py` |
| B | 9 | `_proof_for_event` | `api/app/services/gateway/forensics.py` |
| B | 9 | `_secretmask_kind` | `api/app/services/gateway/cleaning.py` |
| B | 9 | `ensure_worm_bucket` | `api/app/core/storage.py` |
| B | 9 | `erase` | `api/app/services/gateway/privacy.py` |
| B | 9 | `expected_sha256_for_link` | `api/app/services/gateway/integrity.py` |
| B | 9 | `process_pending_archive_jobs` | `api/app/services/gateway/archive.py` |
| B | 8 | `process_archive_nodes` | `api/app/services/gateway/archive.py` |
| B | 7 | `_write_worm_once` | `api/app/core/storage.py` |
| B | 7 | `header_value` | `api/app/core/auth.py` |
| B | 7 | `health_payload` | `api/app/services/gateway/health.py` |
| B | 7 | `main` | `api/app/init_storage.py` |
| B | 7 | `mask_secrets` | `api/app/services/gateway/cleaning.py` |
| B | 7 | `retry_call` | `api/app/core/retry.py` |
| B | 7 | `store_archive_with_manifest` | `api/app/core/storage.py` |
| B | 7 | `verify_custody_chain` | `api/app/services/gateway/integrity.py` |
| B | 6 | `_deny` | `api/app/services/gateway/forensics.py` |
| B | 6 | `_main` | `api/app/background_worker.py` |
| B | 6 | `append_audit` | `api/app/services/hot_database/audit_repo.py` |
| B | 6 | `archive_worker_loop` | `api/app/services/gateway/archive.py` |
| B | 6 | `parse_manifest` | `api/app/core/manifest.py` |
| B | 6 | `process_archive_job_data` | `api/app/services/gateway/archive.py` |

### Sortie complète

```text
api/app/hklib.py
    F 107:0 merkle_proof - A (4)
    F 46:0 load_public_key - A (3)
    F 68:0 leading_zero_bits - A (3)
    F 92:0 _next_level - A (3)
    F 98:0 merkle_root - A (3)
    F 123:0 verify_merkle_proof - A (3)
    F 53:0 verify_signature - A (2)
    F 88:0 merkle_leaves - A (2)
    F 25:0 canonical_json - A (1)
    F 30:0 sha256_hex - A (1)
    F 34:0 payload_hash - A (1)
    F 41:0 key_fingerprint - A (1)
    F 64:0 pow_digest - A (1)
    F 78:0 pow_ok - A (1)
    F 133:0 custody_hash - A (1)
    F 143:0 pseudonym - A (1)
api/app/config.py
    C 18:0 Settings - A (2)
    F 9:0 _env - A (1)
    F 13:0 _env_int - A (1)
    M 51:4 Settings.db_dsn - A (1)
    M 55:4 Settings.from_env - A (1)
api/app/init_storage.py
    F 41:0 main - B (7)
    F 29:0 wait_ready - A (4)
    F 25:0 client - A (1)
api/app/main.py
    F 28:0 _init_label_sets - B (10)
    F 59:0 lifespan - A (2)
    F 89:0 http_metrics - A (1)
api/app/background_worker.py
    F 18:0 _main - B (6)
api/app/core/metrics.py
    C 8:0 metrics - A (1)
api/app/core/db.py
    F 15:0 create_pool - A (1)
    F 20:0 open_pool - A (1)
    F 24:0 close_pool - A (1)
    F 28:0 fetch_one - A (1)
    F 40:0 fetch_all - A (1)
    F 52:0 execute - A (1)
    F 66:0 transaction - A (1)
    F 75:0 fetch_dict_one - A (1)
    F 85:0 fetch_dict_all - A (1)
api/app/core/storage.py
    F 123:0 ensure_worm_bucket - B (9)
    F 154:0 _write_worm_once - B (7)
    F 176:0 store_archive_with_manifest - B (7)
    F 49:0 create_clients - A (3)
    F 63:0 _is_not_found - A (3)
    F 69:0 object_exists - A (3)
    F 87:0 write_object - A (3)
    F 236:0 read_archive_manifest - A (2)
    F 243:0 verify_archive_batch - A (2)
    F 300:0 bind_archive_store - A (2)
    C 251:0 ArchiveStore - A (2)
    F 30:0 is_worm_node - A (1)
    F 34:0 create_client - A (1)
    F 58:0 _status_code - A (1)
    F 79:0 bucket_exists - A (1)
    F 83:0 stat_object - A (1)
    F 109:0 read_object - A (1)
    F 212:0 store_archive_and_manifest - A (1)
    F 228:0 read_archive_batch - A (1)
    F 232:0 read_archive_manifest_raw - A (1)
    C 22:0 StorageError - A (1)
    C 26:0 WormViolationError - A (1)
    C 143:0 StoredArchive - A (1)
    M 254:4 ArchiveStore.__init__ - A (1)
    M 257:4 ArchiveStore.store_batch_with_manifest - A (1)
    M 274:4 ArchiveStore.store_batch_and_manifest - A (1)
    M 287:4 ArchiveStore.read_batch - A (1)
    M 290:4 ArchiveStore.read_manifest_raw - A (1)
    M 293:4 ArchiveStore.read_manifest - A (1)
    M 296:4 ArchiveStore.verify_batch - A (1)
api/app/core/retry.py
    F 24:0 retry_call - B (7)
    F 12:0 is_transient_error - A (5)
api/app/core/errors.py
    C 8:0 AppError - A (5)
    M 12:4 AppError.__init__ - A (4)
    F 57:0 error_response - A (2)
    F 70:0 app_error_response - A (1)
    C 22:0 StructureError - A (1)
    C 27:0 PowError - A (1)
    C 32:0 HashError - A (1)
    C 37:0 UnknownKeyError - A (1)
    C 42:0 SignatureError - A (1)
    C 47:0 ClockError - A (1)
    C 52:0 ReplayError - A (1)
api/app/core/timeutil.py
    F 22:0 parse_iso8601 - A (5)
    F 39:0 age_seconds - A (5)
    F 15:0 isoformat_utc - A (3)
    F 49:0 is_fresh - A (2)
    F 11:0 now_utc - A (1)
    F 35:0 unix_now - A (1)
api/app/core/pseudonym.py
    F 26:0 pseudonymize_fields - A (2)
    F 13:0 _pseudonym_cached - A (1)
    F 17:0 pseudonymize - A (1)
    F 21:0 sender_pseudonym - A (1)
    F 32:0 safe_log_form - A (1)
api/app/core/hashing.py
    F 25:0 hash_equal - A (3)
    F 12:0 sha256_hex - A (1)
    F 16:0 sha256_bytes - A (1)
    F 20:0 event_leaf_hash - A (1)
api/app/core/object_keys.py
    F 22:0 _parse_key - A (4)
    F 10:0 _normalize_uuid - A (1)
    F 14:0 batch_key - A (1)
    F 18:0 manifest_key - A (1)
    F 28:0 batch_id_from_key - A (1)
    F 32:0 manifest_id_from_key - A (1)
api/app/core/manifest.py
    F 42:0 parse_manifest - B (6)
    F 53:0 _manifest_has_fields - A (4)
    F 71:0 _decode_leaves - A (4)
    F 87:0 _verify_manifest_hashes - A (4)
    F 99:0 _verify_manifest_checked - A (4)
    F 62:0 _raw_leaf_list_valid - A (3)
    F 79:0 _logs_match - A (3)
    F 114:0 verify_manifest - A (3)
    F 24:0 build_manifest - A (2)
    F 38:0 manifest_bytes - A (1)
api/app/core/auth.py
    F 21:0 header_value - B (7)
    F 41:0 bearer_token - A (4)
    F 68:0 validate_forensic_headers - A (4)
    F 35:0 _safe_equal - A (3)
    F 50:0 is_jury_token - A (2)
    F 55:0 has_both_approvals - A (2)
    C 62:0 ForensicHeaders - A (1)
api/app/core/logging.py
    F 49:0 sanitize_for_log - A (5)
    F 39:0 _sanitize_container - A (4)
    F 61:0 format_safe - A (3)
    F 24:0 _is_sensitive_key - A (2)
    F 29:0 _redact_key - A (2)
    F 33:0 _truncate - A (2)
    F 45:0 _is_plain_scalar - A (2)
    F 88:0 get_logger - A (2)
    C 69:0 SafeLogger - A (2)
    M 72:4 SafeLogger.__init__ - A (1)
    M 75:4 SafeLogger.debug - A (1)
    M 78:4 SafeLogger.info - A (1)
    M 81:4 SafeLogger.warning - A (1)
    M 84:4 SafeLogger.error - A (1)
api/app/core/rest.py
    F 12:0 not_implemented - A (1)
api/app/services/gateway/integrity.py
    F 26:0 expected_sha256_for_link - B (9)
    F 380:0 verify_custody_chain - B (7)
    F 89:0 handle_mismatch - A (4)
    F 313:0 _publish_runtime_row - A (4)
    F 355:0 integrity_metrics_loop - A (4)
    F 367:0 integrity_verifier_loop - A (4)
    F 193:0 _is_mismatch - A (3)
    F 201:0 _ok_batches - A (3)
    F 205:0 _count_reads - A (3)
    F 209:0 _mismatches - A (3)
    F 213:0 _mark_valid_links - A (3)
    F 253:0 verify_objects_once - A (3)
    F 323:0 _publish_count_entry - A (3)
    F 466:0 _count_where - A (3)
    F 43:0 verify_link_sync - A (2)
    F 68:0 verify_links - A (2)
    F 179:0 refresh_custody_chain_metric - A (2)
    F 185:0 _is_ok_result - A (2)
    F 224:0 _handle_mismatches - A (2)
    F 246:0 _emit_integrity_metrics - A (2)
    F 278:0 _int_or_zero - A (2)
    F 284:0 _float_or_zero - A (2)
    F 290:0 _dict_or_empty - A (2)
    F 296:0 _publish_runtime_timestamp - A (2)
    F 305:0 _publish_runtime_objects - A (2)
    F 332:0 _publish_db_counts - A (2)
    F 400:0 _age_seconds - A (2)
    F 406:0 _iso_or_none - A (2)
    F 189:0 _is_read_result - A (1)
    F 233:0 _update_integrity_runtime - A (1)
    F 341:0 refresh_integrity_metrics_from_db - A (1)
    F 412:0 _custody_block - A (1)
    F 425:0 _incident_block - A (1)
    F 434:0 integrity_status - A (1)
    F 474:0 _is_result_ok - A (1)
    F 478:0 _is_result_restored - A (1)
    F 482:0 _is_result_error - A (1)
    F 486:0 verify_now - A (1)
api/app/services/gateway/forensics.py
    F 76:0 _search_events - B (10)
    F 105:0 _proof_for_event - B (9)
    F 52:0 _deny - B (6)
    F 36:0 _load_archive_logs - A (5)
    F 147:0 _unwrap_row_key - A (5)
    F 219:0 _authorize_search - A (5)
    F 183:0 _decrypt_event - A (4)
    F 209:0 _invalid_page - A (4)
    F 263:0 _event_result - A (4)
    F 167:0 _archived_personal - A (3)
    F 289:0 _collect_search_results - A (3)
    F 352:0 search - A (3)
    F 156:0 _load_subject_key - A (2)
    F 174:0 _decode_event_content - A (2)
    F 202:0 _approvals_present - A (2)
    F 215:0 _denial_reason - A (2)
    F 239:0 _get_cached_custody - A (2)
    F 247:0 _get_cached_leaves - A (2)
    F 255:0 _get_cached_archive_logs - A (2)
    F 319:0 _chain_valid_for - A (2)
    F 325:0 _record_search_audit - A (2)
api/app/services/gateway/privacy.py
    F 27:0 erase - B (9)
    F 17:0 _refresh_privacy_metrics - A (4)
    F 101:0 status - A (3)
api/app/services/gateway/health.py
    F 38:0 health_payload - B (7)
    F 26:0 check_minio - A (4)
    F 57:0 storage_watch - A (3)
    F 63:0 db_watch - A (3)
    F 17:0 check_hot - A (2)
api/app/services/gateway/proof.py
    F 73:0 append_custody_link - A (4)
    F 20:0 compute_merkle - A (2)
    F 25:0 merkle_proof - A (2)
    F 14:0 merkle_tree - A (1)
    F 40:0 custody_hash_for_batch - A (1)
    F 59:0 custody_hash_for_link - A (1)
api/app/services/gateway/audit.py
    F 28:0 record_audit - A (3)
    F 61:0 _serialize_entry - A (3)
    F 77:0 list_access - A (3)
    F 21:0 refresh_audit_chain_valid - A (2)
api/app/services/gateway/archive.py
    F 39:0 manifest_from_archive - B (10)
    F 316:0 _process_job - B (10)
    F 466:0 process_pending_archive_jobs - B (9)
    F 183:0 process_archive_nodes - B (8)
    F 221:0 process_archive_job_data - B (6)
    F 505:0 archive_worker_loop - B (6)
    F 115:0 write_archive_node - A (5)
    F 528:0 archive_replication_snapshot - A (5)
    F 67:0 build_archive_from_db - A (4)
    F 435:0 _apply_outcome - A (4)
    F 555:0 refresh_replication_write_metrics - A (4)
    F 576:0 replication_metrics_loop - A (4)
    F 255:0 record_replication_stats - A (3)
    F 275:0 record_replication_stats_counts - A (3)
    F 288:0 enqueue_archive_job - A (3)
    F 379:0 _ok_nodes - A (3)
    F 383:0 _failed_nodes - A (3)
    F 387:0 _new_completed - A (3)
    F 401:0 _bump_stats - A (3)
    F 408:0 _retry_payload - A (3)
    F 419:0 _reschedule_job - A (3)
    F 457:0 _apply_outcomes - A (3)
    F 369:0 _job_payload - A (2)
    F 374:0 _attempted_nodes - A (2)
    F 567:0 refresh_archive_metrics - A (2)
    F 31:0 encode_archive_payload - A (1)
    F 35:0 decode_archive_payload - A (1)
    F 156:0 prepare_archive_payload - A (1)
    F 391:0 _split_outcome - A (1)
api/app/services/gateway/storage.py
    F 19:0 _list_node_objects - A (3)
    F 24:0 _probe_lock_mode - A (3)
    F 33:0 _probe_node - A (3)
    F 51:0 _extract_lag - A (3)
    F 60:0 _extract_last_sync - A (3)
    F 69:0 _fetch_db_state - A (2)
    F 93:0 _worm_lock_mode - A (2)
    F 97:0 _node_stats - A (2)
    F 111:0 storage_status - A (2)
api/app/services/gateway/ingest.py
    F 103:0 _valid_event_payload - A (5)
    F 114:0 _valid_event - A (5)
    F 158:0 _validate_logs - A (5)
    F 74:0 _is_str - A (4)
    F 94:0 _valid_event_network - A (4)
    F 304:0 _extract_batch_id - A (4)
    F 400:0 process_batch - A (4)
    F 82:0 _valid_event_envelope - A (3)
    F 165:0 validate_structure - A (3)
    F 249:0 check_key - A (3)
    F 259:0 check_signature - A (3)
    F 312:0 _extract_source_module - A (3)
    C 173:0 PowWindow - A (3)
    M 183:4 PowWindow._purge_locked - A (3)
    M 193:4 PowWindow.add_events - A (3)
    F 62:0 _is_int - A (2)
    F 66:0 _is_uuid - A (2)
    F 70:0 _is_datetime - A (2)
    F 86:0 _valid_event_ids - A (2)
    F 90:0 _valid_event_source - A (2)
    F 125:0 _valid_b64_field - A (2)
    F 129:0 _valid_hex64 - A (2)
    F 133:0 _valid_pow_nonce - A (2)
    F 137:0 _valid_pow_difficulty - A (2)
    F 141:0 _require - A (2)
    F 227:0 pow_window_watch - A (2)
    F 234:0 check_pow - A (2)
    F 242:0 check_hash - A (2)
    F 269:0 check_freshness - A (2)
    F 275:0 check_replay - A (2)
    F 281:0 validate_batch - A (2)
    F 320:0 record_rejection - A (2)
    F 349:0 record_acceptance - A (2)
    M 190:4 PowWindow._required_for - A (2)
    M 207:4 PowWindow.refresh - A (2)
    F 146:0 _validate_envelope_fields - A (1)
    M 176:4 PowWindow.__init__ - A (1)
    M 216:4 PowWindow.reset - A (1)
api/app/services/gateway/cleaning.py
    F 101:0 _secretmask_kind - B (9)
    F 144:0 mask_secrets - B (7)
    F 265:0 _collect_subject_keys - A (4)
    F 281:0 _apply_existing_key - A (4)
    F 297:0 _load_existing_keys - A (4)
    F 322:0 _apply_conflict_key - A (4)
    F 238:0 _prepare_events - A (3)
    F 308:0 _create_missing_keys - A (3)
    F 333:0 _resolve_conflicts - A (3)
    F 410:0 clean_batch - A (3)
    F 117:0 _secretmask_pass - A (2)
    F 185:0 _encode_personal - A (2)
    F 193:0 _decode_personal - A (2)
    C 217:0 CleanedBatch - A (2)
    F 167:0 _kek - A (1)
    F 171:0 wrap_subject_key - A (1)
    F 177:0 unwrap_subject_key - A (1)
    F 204:0 encrypt_personal - A (1)
    F 210:0 decrypt_personal - A (1)
    F 234:0 invalidate_subject_key - A (1)
    F 251:0 _prepared_item - A (1)
    F 343:0 _resolve_subject_data_keys - A (1)
    F 353:0 _encrypt_personal - A (1)
    F 368:0 _archive_event_dict - A (1)
    F 389:0 _event_row_dict - A (1)
    M 227:4 CleanedBatch.archive_bytes - A (1)
api/app/services/hot_database/rejections_repo.py
    F 29:0 count_rejections - A (2)
    F 12:0 insert_rejection - A (1)
    F 34:0 list_recent - A (1)
api/app/services/hot_database/custody_repo.py
    F 48:0 get_links_by_batch_ids - A (3)
    F 34:0 get_head_hash - A (2)
    F 69:0 insert_link - A (2)
    F 111:0 merge_storage - A (2)
    F 120:0 set_integrity_status - A (2)
    F 165:0 count_links - A (2)
    F 25:0 lock_chain - A (1)
    F 29:0 batch_exists - A (1)
    F 39:0 find_by_hash - A (1)
    F 61:0 get_link - A (1)
    F 139:0 list_recent_links - A (1)
    F 147:0 list_for_verification - A (1)
    F 157:0 list_links - A (1)
api/app/services/hot_database/events_repo.py
    F 26:0 insert_events - A (5)
    F 92:0 fetch_archive_rows_for_batches - A (3)
    F 109:0 count_events - A (2)
    F 138:0 leaf_hashes_for_batch - A (2)
    F 68:0 fetch_batch - A (1)
    F 76:0 fetch_by_log_id - A (1)
    F 84:0 fetch_archive_rows - A (1)
    F 114:0 search_by_pseudos - A (1)
    F 127:0 search_by_leaf_hash - A (1)
api/app/services/hot_database/subject_keys_repo.py
    F 21:0 get_keys - A (3)
    F 54:0 get_status - A (2)
    F 12:0 get_key - A (1)
    F 33:0 create_if_absent - A (1)
    F 43:0 destroy_key - A (1)
api/app/services/hot_database/integrity_repo.py
    F 17:0 create_incident - A (2)
    F 35:0 close_incident - A (2)
    F 70:0 count_open - A (2)
    F 77:0 count_by_status - A (2)
    F 47:0 get_incident - A (1)
    F 55:0 list_open - A (1)
    F 62:0 list_recent - A (1)
api/app/services/hot_database/audit_repo.py
    F 56:0 append_audit - B (6)
    F 118:0 verify_audit_chain - A (4)
    F 141:0 list_audit - A (4)
    F 24:0 _at_iso - A (3)
    F 31:0 audit_content - A (2)
    F 166:0 count_audit - A (2)
    F 52:0 audit_line_hash - A (1)
api/app/services/hot_database/outbox_repo.py
    F 20:0 enqueue - A (5)
    F 161:0 list_jobs - A (4)
    F 146:0 pending_count - A (3)
    F 52:0 claim_pending - A (2)
    F 89:0 mark_done - A (2)
    F 101:0 update_payload - A (1)
    F 111:0 reschedule_job - A (1)
    F 124:0 mark_failed - A (1)
    F 135:0 release_stale - A (1)
api/app/services/n1_storage/store.py
    F 21:0 store_batch - A (1)
    F 33:0 read_batch - A (1)
    F 37:0 stat_batch - A (1)
    F 41:0 verify_batch - A (1)
    C 14:0 StoredObject - A (1)
api/app/services/n2_storage/restore.py
    F 23:0 read_bytes_identical - A (3)
    F 34:0 restore_to_n1 - A (2)
    C 15:0 RestoreResult - A (1)
api/app/routes/health.py
    F 13:0 health - A (1)
    F 19:0 prometheus_metrics - A (1)
api/app/routes/integrity.py
    F 19:0 integrity_verify - A (2)
    F 13:0 integrity_status - A (1)
api/app/routes/forensics.py
    F 14:0 forensics_search - A (1)
api/app/routes/privacy.py
    F 13:0 privacy_erase - A (1)
    F 22:0 privacy_status - A (1)
api/app/routes/ingest.py
    F 14:0 ingest_batch - A (3)
api/app/routes/audit.py
    F 13:0 audit_access - A (1)
api/app/routes/storage.py
    F 12:0 storage_status - A (1)

384 blocks (classes, functions, methods) analyzed.
Average complexity: A (2.4791666666666665)
```

## vulture — code mort

- Commande de référence : `vulture api/app --min-confidence 80` → **0 résultat** (exit 0).
- Commande permissive : `vulture api/app` (confiance 60 %) → **48 signalements** (exit 3).
- Analyse : aucun code mort à confiance ≥ 80 %. Les signalements à 60 % sont majoritairement des faux positifs :
  - handlers FastAPI (`routes/*.py`) enregistrés dynamiquement via `app.include_router(_module.router)` ;
  - champs `Settings` / constantes lus via `os.environ` ou attributs ;
  - helpers utilisés uniquement par les tests (`fetch_all`, …) ou par accès module qualifié.
  - À trier manuellement si nettoyage souhaité ; aucun retrait effectué.

### Sortie complète (`--min-confidence 80`)

```text
(aucun résultat)
```

### Sortie complète (confiance par défaut, 60 %)

```text
api/app/config.py:22: unused variable 'public_port' (60% confidence)
api/app/config.py:23: unused variable 'grafana_port' (60% confidence)
api/app/config.py:24: unused variable 'grafana_admin_password' (60% confidence)
api/app/config.py:26: unused variable 'generator_public_key_b64' (60% confidence)
api/app/config.py:44: unused variable 'hot_retention_hours' (60% confidence)
api/app/config.py:45: unused variable 'worm_retention_days' (60% confidence)
api/app/config.py:54: unused method 'from_env' (60% confidence)
api/app/core/constants.py:9: unused variable 'DB_HOST' (60% confidence)
api/app/core/constants.py:13: unused variable 'MIN_EVENTS' (60% confidence)
api/app/core/constants.py:14: unused variable 'MAX_EVENTS' (60% confidence)
api/app/core/constants.py:23: unused variable 'SECRET_KINDS' (60% confidence)
api/app/core/db.py:40: unused function 'fetch_all' (60% confidence)
api/app/core/hashing.py:20: unused function 'event_leaf_hash' (60% confidence)
api/app/core/object_keys.py:28: unused function 'batch_id_from_key' (60% confidence)
api/app/core/object_keys.py:32: unused function 'manifest_id_from_key' (60% confidence)
api/app/core/pseudonym.py:26: unused function 'pseudonymize_fields' (60% confidence)
api/app/core/pseudonym.py:32: unused function 'safe_log_form' (60% confidence)
api/app/core/storage.py:30: unused function 'is_worm_node' (60% confidence)
api/app/core/storage.py:274: unused method 'store_batch_and_manifest' (60% confidence)
api/app/core/storage.py:290: unused method 'read_manifest_raw' (60% confidence)
api/app/core/storage.py:296: unused method 'verify_batch' (60% confidence)
api/app/core/timeutil.py:35: unused function 'unix_now' (60% confidence)
api/app/main.py:88: unused function 'http_metrics' (60% confidence)
api/app/routes/audit.py:12: unused function 'audit_access' (60% confidence)
api/app/routes/forensics.py:13: unused function 'forensics_search' (60% confidence)
api/app/routes/health.py:18: unused function 'prometheus_metrics' (60% confidence)
api/app/routes/ingest.py:13: unused function 'ingest_batch' (60% confidence)
api/app/routes/integrity.py:18: unused function 'integrity_verify' (60% confidence)
api/app/routes/privacy.py:12: unused function 'privacy_erase' (60% confidence)
api/app/routes/privacy.py:21: unused function 'privacy_status' (60% confidence)
api/app/services/gateway/archive.py:156: unused function 'prepare_archive_payload' (60% confidence)
api/app/services/gateway/archive.py:255: unused function 'record_replication_stats' (60% confidence)
api/app/services/gateway/cleaning.py:204: unused function 'encrypt_personal' (60% confidence)
api/app/services/gateway/cleaning.py:226: unused property 'archive_bytes' (60% confidence)
api/app/services/gateway/ingest.py:216: unused method 'reset' (60% confidence)
api/app/services/hot_database/custody_repo.py:139: unused function 'list_recent_links' (60% confidence)
api/app/services/hot_database/custody_repo.py:165: unused function 'count_links' (60% confidence)
api/app/services/hot_database/events_repo.py:109: unused function 'count_events' (60% confidence)
api/app/services/hot_database/integrity_repo.py:47: unused function 'get_incident' (60% confidence)
api/app/services/hot_database/integrity_repo.py:55: unused function 'list_open' (60% confidence)
api/app/services/hot_database/integrity_repo.py:62: unused function 'list_recent' (60% confidence)
api/app/services/hot_database/integrity_repo.py:70: unused function 'count_open' (60% confidence)
api/app/services/hot_database/outbox_repo.py:146: unused function 'pending_count' (60% confidence)
api/app/services/hot_database/outbox_repo.py:161: unused function 'list_jobs' (60% confidence)
api/app/services/hot_database/rejections_repo.py:29: unused function 'count_rejections' (60% confidence)
api/app/services/hot_database/rejections_repo.py:34: unused function 'list_recent' (60% confidence)
api/app/services/n1_storage/store.py:37: unused function 'stat_batch' (60% confidence)
api/app/services/n1_storage/store.py:41: unused function 'verify_batch' (60% confidence)
```

## import-linter — direction des dépendances

Contrat `.importlinter` (type `layers`) :

```ini
layers =
    app.routes
    app.services.gateway
    app.services.hot_database
    app.services.n2_storage | app.services.n3_storage
    app.services.n1_storage
    app.core
```

Résultat : **1 contrat gardé, 0 cassé** (59 fichiers, 163 dépendances) — exit 0.

Note : `n1_storage` est placé sous N2/N3 pour autoriser `n2_storage.restore -> n1_storage.store` (restauration N2 vers N1 imposée par l'intégrité).

### Sortie complète

```text
---------
Contracts
---------

Analyzed 59 files, 163 dependencies.
------------------------------------

Architecture API (routes -> gateway -> hot_database -> stockage -> core) KEPT

Contracts: 1 kept, 0 broken.
```
