# Équipe HK2026_kal — Chronique de confiance

## Démarrer, arrêter, repartir de zéro

```bash
docker compose build --pull=false
docker compose up -d --pull never      # API : http://localhost:19443  ·  Grafana : http://localhost:19300 (Synthèse du jury)
docker compose ps                      # vérifier l'état des services (api/worker healthy, storage-init Exited 0)
curl -s http://localhost:19443/health  # healthy + état hot / n1 / n2 / n3
curl -s http://localhost:19443/metrics # 14 métriques obligatoires + 15 métriques de tableau de bord
docker compose logs -f api worker      # journaux filtrés (aucune donnée personnelle ni secret en clair)
docker compose down                    # arrêter (les données restent dans les volumes)
docker compose down -v                 # tout effacer : base, archives, Prometheus
```

Aucune intervention manuelle n'est nécessaire au démarrage : `storage-init` crée et vérifie les buckets (`warm-n1` versionné, `cold-n2`/`cold-n3` en Object Lock COMPLIANCE 365 jours), `hot` applique `db/migrations/001_socle.sql` puis `002_solution.sql`, puis `api` et `worker` démarrent leurs tâches de fond.

Tests et contrôles (depuis `HK2026_kal/`, kit dans `../Phase 1 HK_2026/`) :

```bash
# Tests unitaires : dépendances de développement hors image API (api/requirements-dev.txt)
python -m pytest -q api/tests

# Générateur de lots de test
python "../Phase 1 HK_2026/KIT/generator-dev/hk2026_generator.py" generate --count 25 --output /tmp/lot.json
python "../Phase 1 HK_2026/KIT/generator-dev/hk2026_generator.py" send --file /tmp/lot.json

# Validateur public et préflight final
python "../Phase 1 HK_2026/KIT/validator-public/validate.py" --submission . --base-url http://localhost:19443
python "../Phase 1 HK_2026/KIT/scripts/preflight-submission.py" . --stage final
```

## Notre architecture

- `api` (FastAPI, un processus uvicorn/uvloop) expose les routes minces ; la logique métier est dans `api/app/services/gateway/`, les accès TimescaleDB dans `services/hot_database/`, MinIO dans `services/n1_storage|n2_storage|n3_storage/` via le client partagé `core/storage.py`.
- `POST /ingest/batch` décode le corps avec `orjson`, valide la structure avec `msgspec`, puis exécute les 7 contrôles dans l'ordre imposé (structure, PoW 6/8 bits sur fenêtre glissante 1 s, hash, empreinte de clé, signature ECDSA, fraîcheur ±120 s, rejeu). Un refus écrit uniquement une ligne `rejections` (expéditeur pseudonymisé HMAC, jamais le contenu) et incrémente `hk_rejections_total{cause}`.
- Un lot accepté est nettoyé (minimisation, pseudonymisation HMAC, masquage des secrets, chiffrement par sujet), puis écrit dans **une seule transaction** : lignes `events`, maillon `custody` (tête de chaîne sérialisée par verrou consultatif PostgreSQL), job durable `outbox_jobs`. La réponse `202` part après commit.
- Un second processus `worker` consomme l'outbox (`FOR UPDATE SKIP LOCKED`) : il écrit l'objet archivé nettoyé et son manifeste Merkle dans N1, N2 et N3, réessaie avec backoff si un nœud tombe, puis marque le job terminé. Il exécute aussi le vérificateur d'intégrité et le calcul de `hk_chain_valid`.
- Les tâches de fond de l'API publient les métriques de réplication, d'intégrité, de chaîne d'audit et de fenêtre PoW ; `container-exporter` fournit un secours CPU/mémoire/réseau des conteneurs en complément de cAdvisor.
- `GET /forensics/search`, `POST /privacy/erase/{subject_id}`, `GET /privacy/status/{subject_id}` et `GET /audit/access` portent le contrôle d'accès, le journal d'audit chaîné et le crypto-effacement.
- Les formules cryptographiques (canonical JSON, signature, PoW, Merkle, chaîne de garde, pseudonyme) viennent toutes de `app/hklib.py`, sans réimplémentation.

## Nos choix de vie privée

- **Champs conservés** : `log_id`, horodatage, `source_type`, `source_node`, `action`, `status`, `event_type`, contenu masqué et empreintes Merkle — nécessaires à la preuve et à la recherche forensique. Les champs personnels `src_ip`, `dst_ip`, `subject_id`, `actor` ne sont **jamais** stockés en clair : ils sont remplacés par un HMAC-SHA256 avec `HK_HMAC_KEY` tronqué à 16 caractères hexadécimaux dans `events`, dans les index et dans l'objet archivé (`*_pseudo`). L'objet archivé est le lot **nettoyé**, jamais le lot reçu brut.
- **Secrets** : `free_text` passe avant tout stockage par une couche de motifs maison (clés privées PEM, AWS `AKIA`, Stripe `sk_...`, `Bearer`, cookies de session, `password=`, `api_key=`, etc.) puis par `secretmask`, avec normalisation en `[SECRET:token|password|cookie|key]`. Chaque remplacement est compté dans `hk_secret_redactions_total{kind}`. Les secrets ne sont jamais journalisés ni indexés.
- **Chiffrement par sujet** : chaque `subject_pseudo` possède une clé de données AES-GCM aléatoire de 32 octets dans `subject_keys`, emballée (AES-GCM, nonce 12 octets, AAD = pseudo) par une KEK dérivée de `HK_MASTER_KEY` (`SHA-256`). Les champs personnels bruts (`src_ip`, `dst_ip`, `subject_id`, `actor`, `free_text` masqué) sont chiffrés par événement dans `encrypted_personal`, avec le pseudo du sujet comme AAD.
- **Crypto-effacement** : `POST /privacy/erase/{subject_id}` exige `Authorization: Bearer HK_JURY_TOKEN` **et** les deux approbations ; il met `wrapped_key = NULL`, renseigne `destroyed_at`, invalide le cache mémoire, écrit une preuve d'effacement pseudonymisée dans `audit_log` et n'altère ni les objets WORM, ni leurs hashes, ni la chaîne de garde. `GET /privacy/status/{subject_id}` ne révèle que `active`/`erased`.
- **Recherche forensique** : trois en-têtes obligatoires (`X-HK-Role: investigator`, `X-HK-Case-ID` non vide, `X-HK-Reason` de 20 à 300 caractères) sinon `403` audité. Résultat masqué par défaut ; contenu déchiffré uniquement avec les deux approbations (`X-HK-Approval-A` et `X-HK-Approval-B`), chaque accès/refus/déchiffrement étant ajouté à `audit_log` sans donnée personnelle.
- **Limite d'export** : 100 résultats par page maximum ; plafond global de 500 résultats (`offset + limit > 500` ou `limit > 100` → refus `429` audité, `hk_forensic_denials_total{reason="export"}`).

## Nos choix techniques

- **Validation typée en C (`msgspec`) + `orjson`** : la validation stricte des 12 champs d'événement et du schéma du lot est déléguée à `msgspec` au lieu de contrôles Python champ par champ ; `orjson` traite le corps HTTP et les réponses, tandis que les octets cryptographiques restent produits par `hklib.canonical_json`. Mesure observable : un lot canary accepté est visible dans `events`, `custody` et les 3 MinIO en **0,045 s** (< 5 s) ; suite de tests : **71 passés, 9 ignorés** (tests nécessitant le kit ou Docker hors conteneur).
- **Outbox transactionnel + worker séparé** : plutôt qu'un broker externe (non autorisé par les images du kit) ou des écritures MinIO dans la requête HTTP, l'acceptation écrit un job durable dans la même transaction que `events`/`custody`. Le worker draine les jobs avec `SKIP LOCKED`, réessaie nœud par nœud et garde la trace des objets en attente. Mesuré lors de l'arrêt de `cold-n2` : `hk_storage_healthy{node="n2"}=0` en **3,2 s**, 5 lots acceptés sans aucun `5xx`, 5 objets en attente pour N2, rattrapage et santé en **3,7 s** (< 2 min) après redémarrage.
- **Sérialisation unique de la chaîne de garde** : un verrou consultatif PostgreSQL par transaction protège la lecture de la tête et l'insertion du maillon ; `UNIQUE(batch_id)` et `UNIQUE(previous_hash)` empêchent rejeu et bifurcation. Test de 100 lots envoyés en parallèle : 100 × `202` en 0,97 s, 820 maillons, 820 `previous_hash` distincts, 0 orphelin, `hk_chain_valid{chain="custody"}=1`.
- **Vérificateur d'intégrité par lots récents** : à chaque passage (≤ 10 s), il relit prioritairement les 400 maillons récents (sur 500 lus) et complète avec les plus anciens jamais vérifiés. Le hash attendu vient de `custody`/du manifeste N2, jamais de N1 ; en cas d'écart, incident + audit puis restauration octet pour octet depuis N2 en nouvelle version N1.
- **Alternatives écartées** : broker externe (Redis/Kafka/Celery), ORM SQLAlchemy/Alembic, bibliothèques ML/Presidio (lourdes, non déterministes, hors budget 4 vCPU/6 Gio), `requests` (aucun appel sortant). Les bibliothèques ajoutées sont toutes des roues Linux dans `vendor/wheels/` et déclarées ci-dessous.

## Limites connues

- **Charge soutenue** : sur le budget 4 vCPU / 6 Gio, la cible `p99 hk_ingestion_seconds ≤ 50 ms` à 15 000 événements/s reste le point le plus tendu : les essais mesurés montrent un `p99` au-dessus de 50 ms lors des pics (l'écriture `COPY` des 500 événements, le chiffrement/masquage par événement et la transaction de chaîne dominent). Le gate d'ingestion borné renvoie `429 surcharge temporaire` plutôt qu'un `500` si la base sature ; les optimisations de sérialisation/batch se poursuivent.
- **Vérification d'intégrité à grande échelle** : le vérificateur relit 500 objets par passage toutes les 10 s ; avec un très grand historique, les objets anciens tournent plus lentement, même si les lots récents (cible prioritaire de l'épreuve C) sont couverts à chaque passage.
- **Rétention et archivage** : `events` est limité à 24 h par la politique TimescaleDB du socle ; N2/N3 sont immuables (COMPLIANCE 365 jours) et N1 conserve les versions de restauration. Une fois une clé de sujet détruite, les données personnelles correspondantes sont définitivement illisibles (pas de récupération de clé).
- **Périmètre forensique** : 100 résultats par page et 500 au total ; la recherche par pseudonyme n'accepte que des pseudonymes ou des valeurs hachées avec la clé HMAC du déploiement ; le chiffrement/déchiffrement est lié à `HK_MASTER_KEY` (la perdre rend les données personnelles illisibles).
- **Processus unique** : la fenêtre PoW et les métriques Prometheus sont en mémoire du processus API ; un redémarrage les remet à zéro (les données durables restent en base/MinIO). Les conteneurs `worker` et `api` partagent l'image mais tournent séparément.

## Outils d'assistance et licences

- Assistants de programmation utilisés : Claude Code (Anthropic) pour la génération/revue de code, la rédaction documentaire et l'analyse statique ; le code produit est relu et compris par l'équipe.
- Code repris : `app/hklib.py` fourni par le kit ; aucune autre source externe copiée.
- Bibliothèques d'exécution ajoutées (roues dans `vendor/wheels/`, déclarées dans `api/requirements.txt`) :
  - `orjson` 3.13.0 — MPL-2.0 AND (Apache-2.0 OR MIT)
  - `uvloop` 0.24.0 — MIT
  - `httptools` 0.9.0 — MIT
  - `secretmask` 1.0.0 — MIT
  - `msgspec` 0.23.0 — BSD-3-Clause
- Bibliothèques de développement uniquement (hors image API, `api/requirements-dev.txt`) :
  - `pylint` 4.2.0 — GPL-2.0-or-later ; `astroid` 4.4.1 — LGPL-2.1-or-later ; `dill` 0.4.1 — BSD-3-Clause ; `isort` 9.0.2 — MIT ; `mccabe` 0.7.0 — Expat (MIT) ; `mypy_extensions` 1.2.0 — MIT ; `platformdirs` 4.15.0 — MIT ; `tomlkit` 0.15.3 — MIT
  - `radon` 6.0.1 — MIT ; `colorama` 0.4.6 — BSD-3-Clause ; `mando` 0.7.1 — MIT ; `six` 1.17.0 — MIT
  - `vulture` 2.16 — MIT
  - `import-linter` 2.17 — BSD-2-Clause ; `grimp` 3.21 — BSD-2-Clause ; `click` 8.5.1 — BSD-3-Clause ; `markdown-it-py` 4.3.0 — MIT ; `mdurl` 0.1.2 — MIT ; `pygments` 2.21.0 — BSD-2-Clause ; `rich` 15.0.0 — MIT
  - `pytest` 9.2.0 — MIT ; `iniconfig` 2.3.1 — MIT ; `packaging` 26.4 — Apache-2.0 OR BSD-2-Clause ; `pluggy` 1.7.0 — MIT ; `httpx` 0.29.0 — BSD-3-Clause ; `httpcore` 1.0.9 — BSD-3-Clause
