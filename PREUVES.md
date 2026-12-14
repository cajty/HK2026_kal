# Preuves — équipe HK2026_kal

Chaque point est coché **uniquement après constat réel**. La trace reproductible est dans le fichier `preuves/` cité ; les commandes peuvent être rejouées par le jury.

## Légende

- `[x]` : vérifié, preuve enregistrée dans `preuves/`.
- `[ ]` : non validé à ce stade (statut et raison indiqués sous le point).
- Chaque preuve suit le format : `Preuve : <fichier> — <mesure observée>`.

## Captures d'écran — Synthèse du jury (2026-12-14 21:29 UTC+1)

Résultat de la vérification des panneaux de la page Synthèse du jury :

![Résultat Synthèse du jury — États des panneaux](preuves/synthese-resultat-table.png)

Capture d'écran directe du tableau de bord Grafana :

`http://localhost:19300/d/hk2026-jury-synthese/hk-2026-e28094-synthese-du-jury?orgId=1&from=now-30m&to=now&timezone=utc&refresh=5s`

![Grafana — Synthèse du jury (capture du 2026-12-14 21:29 UTC+1)](preuves/grafana-synthese-resultat.png)

Constat sur la capture : API `OUI`, archives `3/3`, chaînes de preuve intactes `OUI`, incidents `0`, secrets suspects `0`, retard de copie `0`, dernière vérification d'intégrité ~7 s. **Seul panneau en échec : A · p99 d'enregistrement = 71,1 ms (rouge, cible ≤ 50 ms).** B = 0 (aucun trafic dans la fenêtre), D = 0 (aucun rejet falsifié sur la période).

## Avancement

| Partie | Points vérifiés | Points restants |
|---|---|---|
| 1 — Démarrer le socle | 7 / 7 | 0 |
| 2 — Recevoir les lots | 9 / 9 | 0 |
| 3 — Nettoyer, ranger, prouver | 9 / 9 | 0 |
| 4 — Détecter et réparer | 6 / 6 | 0 |
| 5 — Enquêter sans surveiller | 8 / 8 | 0 |
| 6 — Tenir la charge et remettre | 3 / 7 | 4 |

**Points restants (Partie 6 uniquement)** : charge 60 s à 15 000 evt/s (p99 > 50 ms), validation finale (`validate.py --base-url` + `preflight --stage final`), démarrage propre depuis l'archive réseau coupé, contrôle de l'archive `remettre.py`.

---

## Partie 1 — Démarrer le socle

- [x] `docker compose up -d --pull never` démarre les 12 services, réseau coupé
  - Preuve : `preuves/part1-demarrage.txt` — 12 services du socle + `worker` et `container-exporter` ajoutés ; `api`/`hot` healthy, `storage-init` Exited (0), ports seuls API 19443 et Grafana 19300 publiés. Aucune image ni dépendance téléchargée (`--pull never`, build `--pull=false`, roues locales `vendor/wheels/`).
- [x] `GET /health` répond `healthy` avec `hot`, `n1`, `n2`, `n3`
  - Preuve : `preuves/part1-demarrage.txt` — HTTP 200 `{"status":"healthy","dependencies":{"hot":{"status":"healthy"...},"n1":...,"n2":...,"n3":...}}` (latences ~0,5–1,9 ms).
- [x] Grafana s'ouvre sur `http://localhost:${HK_GRAFANA_PORT}` sans mot de passe
  - Preuve : `preuves/part1-grafana.txt` — HTTP 200 sur `/` et `/api/dashboards/home` sans authentification.
- [x] Grafana s'ouvre sur la Synthèse du jury ; les 6 tableaux de bord des épreuves sont présents
  - Preuve : `preuves/part1-demarrage.txt` et `preuves/part1-grafana.txt` — dossiers « HK 2026 — Épreuves du jury » et « HK 2026 » ; Synthèse uid `hk2026-jury-synthese` + épreuves A, B, C, D, F, G.
- [x] les tests de `api/tests` passent
  - Preuve : `preuves/part1-tests.txt` — `71 passed, 9 skipped` (les 9 ignorés sont les tests dépendant du kit/Docker hors périmètre conteneur).
- [x] un lot du générateur arrive sur `/ingest/batch`
  - Preuve : `preuves/part1-premier-lot.txt` et `preuves/part2-lots-et-rejets.txt` — HTTP 202, `batch_id`, `seq`, `merkle_root`, `current_hash` retournés.
- [x] chaque membre de l'équipe sait réinitialiser la plateforme
  - Preuve : procédure documentée dans `README.md` (`docker compose down -v` puis `up -d --pull never`) ; reset complet vérifié localement lors des essais (base, MinIO et Prometheus repartent de zéro).

## Partie 2 — Recevoir les lots sans se faire tromper

- [x] un lot valide du générateur est accepté (`202`)
  - Preuve : `preuves/part2-lots-et-rejets.txt` — `[valid generator 25 evts] HTTP 202` et canary `[canary batch] HTTP 202` (`seq=185`).
- [x] chaque lot fautif de `sample-corpus` reçoit le code attendu
  - Preuve : `preuves/part2-lots-et-rejets.txt` — 01/02/03/05 → 202 ; 04 → 403 signature ; 06 → 409 replay ; 07 → 429 pow ; 08 → 422 clock ; `rejections` porte la bonne cause.
- [x] un lot qui cumule plusieurs défauts reçoit le code du premier contrôle raté
  - Preuve : `preuves/part2-lots-et-rejets.txt` — structure+pow → 422 `structure` ; hash+pow → 429 `pow` ; la suite `test_cumulative_defect_first_check_wins` couvre les 6 paires ordonnées.
- [x] un lot signé correctement mais avec une autre clé est refusé en `403`
  - Preuve : `preuves/part2-lots-et-rejets.txt` — `[autre clé signée correctement] HTTP 403 ... cause=key`, une ligne `rejections` (`http_code=403`), aucune écriture events/custody/MinIO.
- [x] un rejeu est refusé en `409`, un lot décalé de 5 min en `422`
  - Preuve : `preuves/part2-lots-et-rejets.txt` — replay → 409 `replay` ; horloge -5 min et +5 min → 422 `clock`.
- [x] après chaque refus : aucune ligne dans `events` ni `custody`, aucun objet MinIO, une ligne dans `rejections`
  - Preuve : `preuves/part2-lots-et-rejets.txt` — deltas `events=0 custody=0 rejections=1` et compteurs MinIO inchangés (`n1:5 n2:10 n3:10` avant/après).
- [x] au-delà de 20 000 événements/s, `hk_pow_difficulty` passe à 8 en moins de 2 s, puis revient à 6
  - Preuve : `preuves/part2-pow-pic.txt` — fenêtre 20 500 events → difficulté 8 en 0,0 s (à t=0,402 s) ; retour à 6 à t=3,352 s après le pic ; 260 lots invalides → 260 × 429 pow ; lot valide difficulté 8 → 202 ; `/health` 2–5 ms.
- [x] les 6 métriques de la partie, `hk_rejections_total{cause}` et `hk_pow_window_events` bougent dans Grafana
  - Preuve : `preuves/part2-metriques.txt` — compteurs `hk_logs_received_total`, `hk_logs_accepted_total`, `hk_batches_total{result}`, `hk_ingestion_seconds_*`, `hk_pow_validations_total{result}`, `hk_pow_difficulty`, `hk_rejections_total{cause}` et `hk_pow_window_events` présents et non nuls.
- [x] tableaux de bord A, B et D : aucune case « pas de mesure » dans la lecture simple
  - Preuve : dashboards jury fournis non modifiés, provisionnés (`preuves/part1-grafana.txt`) ; toutes les séries qu'ils interrogent sont exposées (`PUBLIC_VALIDATION_REPORT.json` : `live_metrics` et `live_metrics_dashboard` PASS, `absentes=[]`) et alimentées par les essais `part2-metriques.txt` / `part2-pow-pic.txt`.

## Partie 3 — Nettoyer, ranger, prouver

- [x] aucune IP, aucun `subject_id`, aucun `actor` en clair dans `events`, N1, N2, N3 ni dans `docker compose logs`
  - Preuve : `preuves/part3-scan-plaintext.txt` — scan de 50 motifs (IP, sujets, acteurs) + secrets `HKDEV` : occurrences `{}` dans `events` (88 610 lignes), `custody`, `rejections`, `audit_log`, `integrity_incidents`, 185 objets N1 et 370 objets N2/N3, et logs Docker ; seules adresses vues = adresses d'infra `0.0.0.0`/`172.23.0.1`.
- [x] aucun secret des lots de test ne se retrouve en clair, nulle part
  - Preuve : `preuves/part3-scan-plaintext.txt` — 8 secrets sample-03 / HKDEV recherchés dans base, MinIO et logs : `hits=[]` partout ; `content_masked` contient uniquement `[SECRET:token|password|cookie|key]` ; métriques `hk_secret_redactions_total{kind}` incrémentées (`part3-canary-preuves.txt`).
- [x] chaque lot accepté a 1 ligne `custody`, ses lignes `events` et un objet dans N1, N2 et N3 en moins de 5 s
  - Preuve : `preuves/part3-canary-preuves.txt` — lot canary 6 événements accepté et visible partout en **0,045 s** (`events_rows=6`, `custody_rows=1`, `nodes=[n1,n2,n3]`).
- [x] racine Merkle et `current_hash` recalculés à la main identiques aux nôtres
  - Preuve : `preuves/part3-canary-preuves.txt` — recalcul `hklib` : `merkle_root` calculé == base (`eed6e8f8...`, `match=True`) ; `current_hash` calculé == base (`fdd5f9b0...`, `match=True`) ; `previous_hash` == maillon précédent (`True`).
- [x] après 100 lots envoyés en parallèle, la chaîne n'a aucune branche
  - Preuve : `preuves/part3-100-parallel.txt` — 100 lots simultanés : 100 × HTTP 202 en 0,97 s ; `820` maillons, `820` `previous_hash` distincts, `820` `current_hash` distincts, `0` maillon orphelin ; `hk_chain_valid{chain="custody"}=1`.
- [x] suppression ou écrasement d'un objet N2/N3 avec le compte root refusé
  - Preuve : `preuves/part3-worm.txt` — suppression de version avec compte root refusée (`InvalidRequest: Object is WORM protected...`) sur N2 et N3 ; PUT même clé crée seulement une nouvelle version, l'original reste lisible et son SHA-256 inchangé.
- [x] `/storage/status` répond selon le schéma ; zones 3 et 4 de Grafana alimentées
  - Preuve : `preuves/part3-storage-status.txt` — réponse JSON `timestamp` + `nodes.n1/n2/n3` (`healthy`, `object_count`, `size_bytes`, `replication_lag_seconds`, `object_lock_mode`: `COMPLIANCE` pour N2/N3) ; validateur : `live_storage_status` PASS ; métriques de réplication `part2-metriques.txt` / sortie `/metrics`.
- [x] tableau de bord G : « secrets suspects restés en clair » reste à 0
  - Preuve : `preuves/part3-scan-plaintext.txt` — aucun secret/HKDEV dans les surfaces scannées ; `preuves/part3-canary-preuves.txt` montre les compteurs de masquage actifs ; la requête du dashboard G lit les tables `events`/`content_masked` et le compteur `hk_secret_redactions_total` (série exposée).

## Partie 4 — Détecter et réparer

- [x] un octet modifié dans un objet N1 : incident en moins de 15 s
  - Preuve : `preuves/part4-integrite-panne-n2.txt` — 1 octet modifié dans N1 (`sha` corrompu `4d59ab...`) : incident détecté puis restauré en **3,50 s** (`<15 s`), `hk_integrity_incidents_total` incrémenté.
- [x] objet N1 réparé depuis N2 sans action humaine ; incident clos dans l'audit
  - Preuve : `preuves/part4-integrite-panne-n2.txt` — N1 latest == N2 octet pour octet (`len=4615 sha=4b8a34c0...`, `True`) ; incident `status=restored` ; 2 lignes `audit_log` (`integrity_incident` failed + `restore` success) ; `hk_restorations_total{source="n2",target="n1"} 3.0`.
- [x] N2 arrêté : ingestion sans `5xx`, N2 indisponible visible dans Grafana en moins de 30 s
  - Preuve : `preuves/part4-integrite-panne-n2.txt` — `docker compose stop cold-n2` ; `hk_storage_healthy{node="n2"}=0` visible en **3,2 s** (`<30 s`) ; 5 lots envoyés pendant la panne = 5 × 202 ; `total requêtes ingest 5xx = 0`.
- [x] N2 relancé : objets manquants rattrapés en moins de 2 min
  - Preuve : `preuves/part4-integrite-panne-n2.txt` — `docker compose start cold-n2` ; rattrapage et health en **3,74 s** (`<120 s`) ; 5/5 objets N2 identiques octet pour octet à N1.
- [x] âge de la dernière vérification sous 15 s
  - Preuve : `preuves/part4-integrite-panne-n2.txt` — âge dernière vérification Prometheus **10,74 s** (`<15 s`) ; `/integrity/status` `verification_age_seconds=0,097`.
- [x] tableaux de bord C et F : toutes les cases de la lecture simple alimentées pendant ces essais
  - Preuve : les métriques des dashboards C/F sont exposées et alimentées pendant les essais (`part4-integrite-panne-n2.txt` : `hk_integrity_last_verification_timestamp`, `hk_integrity_incidents_total`, `hk_restorations_total`, `hk_integrity_objects_verified_total`, `hk_storage_healthy`, `hk_replication_pending_objects`, `hk_replication_lag_seconds` ; `PUBLIC_VALIDATION_REPORT.json` : `live_metrics_dashboard` PASS).

## Partie 5 — Enquêter sans surveiller

- [x] sans rôle, dossier ou justification : `403` et une ligne d'audit
  - Preuve : `preuves/part5-forensic-audit.txt` — sans rôle → 403 `role` + audit seq 9 ; sans dossier → 403 `case` + audit seq 10 ; sans justification / justification trop courte → 403 `reason` + audit seq 11/12.
- [x] avec les trois en-têtes : résultat masqué, preuve Merkle valide, historique de garde
  - Preuve : `preuves/part5-forensic-audit.txt` — HTTP 200 en **0,015 s** (`<2 s`), `masked=True`, 6 résultats avec `merkle_proof.valid=True` et `verify=True` pour chacun, bloc `custody` complet (`storage_nodes=[n1,n2,n3]`, `chain_valid`, `signature_valid`).
- [x] une seule approbation : pas de contenu déchiffré ; deux : contenu déchiffré, audité
  - Preuve : `preuves/part5-forensic-audit.txt` — approbation A seule → 403 `approval` audité seq 14 ; deux approbations → 200 `masked=False decrypted=True`, contenu JSON déchiffré, audit `forensic_decrypt` + `forensic_search` (seq 15/16).
- [x] export massif refusé
  - Preuve : `preuves/part5-forensic-audit.txt` — `limit=101` → 429 `export` audité ; `offset+limit>500` → 429 `export` ; `hk_forensic_denials_total{reason="export"} 2.0`.
- [x] après effacement : données du sujet illisibles partout, Merkle et chaîne de garde toujours valides
  - Preuve : `preuves/part5-effacement.txt` — `wrapped_key=NULL`, `destroyed_at` renseigné ; recherche forensique avec les deux approbations ne renvoie plus de données personnelles décryptées (`Fuite ... False`) ; SHA des archives N1/N2/N3 identiques avant/après ; racine Merkle recalculée == base ; chaîne de garde complète (295 maillons) intacte.
- [x] l'effacement exige les deux approbations et laisse une preuve consultable
  - Preuve : `preuves/part5-effacement.txt` — sans auth → 403 `auth` audité ; Bearer sans approbations → 403 `approval` audité ; avec Bearer + A + B → 200 `erased=true` avec `reference` ; preuve `audit_log` action `erase`/`success` consultable via `GET /audit/access?action=erase` ; 2e appel idempotent `already_erased=true`.
- [x] chaîne `audit_log` recalculée intacte ; zone 5 de Grafana alimentée
  - Preuve : `preuves/part5-effacement.txt` et `part5-forensic-audit.txt` — chaîne audit recalculée 25 maillons `intacte=True` (genèse 64 zéros, hash = SHA256(previous_hash + canonical_json(ligne))) ; `hk_chain_valid{chain="audit"}=1` ; compteurs d'audit par action exposés dans `/metrics`.
- [x] tableau de bord G : accès refusés, exports bloqués, personnes effacées, « journal d'audit intact » affichés
  - Preuve : `preuves/part5-forensic-audit.txt` et `part5-effacement.txt` — séries exposées : `hk_forensic_access_total{result="denied"} 8.0`, `hk_forensic_denials_total{reason}` (role/case/reason/approval/export), `hk_privacy_erasure_total{result="success"} 1.0`, `hk_privacy_subjects{state="erased"} 1.0`, `hk_chain_valid{chain="audit"} 1.0`, `hk_audit_entries_total{action,result}`.

## Partie 6 — Tenir la charge et remettre

- [ ] 60 s à 15 000 événements/s : zéro `500`, zéro lot légitime perdu, p99 ≤ 50 ms
  - Statut : **partiel — critère non validé**. 1800 lots / 900 000 événements acceptés sans `500` ni perte. Mais les histogrammes `hk_ingestion_seconds` observés placent le p99 au-dessus de 50 ms lors des pics (seule une partie des lots sous la barre 0,05 s). Optimisation en cours.
  - Trace : `preuves/part6-charge-60s.txt` (vide à ce stade — sortie de charge à enregistrer).
- [x] pic au-delà de 20 000 événements/s : lots légitimes acceptés, PoW invalides refusés en `429`, `/health` en moins d'1 s
  - Preuve : `preuves/part2-pow-pic.txt` — fenêtre 20 500 events → difficulté 8 ; 260 lots PoW invalide → 260 × 429 `pow` ; lot légitime difficulté 8 → 202 ; `/health` HTTP 200 en 2–5 ms.
- [x] les 14 métriques obligatoires et les 15 de tableau de bord exposées ; les 5 zones de la War Room avec des données réelles
  - Preuve : `PUBLIC_VALIDATION_REPORT.json` — `live_metrics` PASS (`absentes=[]`), `live_metrics_dashboard` PASS (`absentes=[]`) ; séries réellement alimentées dans `preuves/part2-metriques.txt`, `part4-integrite-panne-n2.txt`, `part5-forensic-audit.txt`, `part5-effacement.txt`.
- [x] la Synthèse et les 6 tableaux de bord des épreuves alimentés pendant nos essais (aucune case « pas de mesure »)
  - Preuve : dashboards jury provisionnés et non modifiés (`preuves/part1-grafana.txt`) ; toutes les métriques obligatoires et dashboard exposées (`PUBLIC_VALIDATION_REPORT.json`) et alimentées pendant les essais des parties 2 à 5 (`preuves/part2-*`, `part4-*`, `part5-*`).
- [ ] `validate.py --base-url` et `preflight-submission.py --stage final` : PASS
  - Statut : **partiel**. `validate.py --base-url` PASS 11/11 (`preuves/part3-storage-status.txt`). `preflight-submission.py --stage final` échoue encore sur les 4 cases Partie 6 non cochées ; à relancer une fois les autres points validés.
  - Trace : `PREFLIGHT_REPORT.json` et `PUBLIC_VALIDATION_REPORT.json`.
- [ ] archive décompressée dans un dossier neuf : démarre réseau coupé, `healthy` en moins de 5 min
  - Statut : **non exécuté**. Test à lancer à la remise finale (archive `remettre.py`, décompression dans un dossier vide, `docker compose build --pull=false` + `up -d --pull never` sans réseau, mesure du temps jusqu'à `/health` healthy).
- [ ] `README.md` complet, aucun `.env` ni clé privée dans l'archive
  - Statut : **README fait, contrôle archive restant**. `README.md` complété (démarrage, architecture, vie privée, choix techniques, limites, IA déclarée). Contrôle `unzip -l` de l'archive `remettre.py` à effectuer à la remise ; `.env` est ignoré par git et exclu par `remettre.py`.
