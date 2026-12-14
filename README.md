# Équipe mon-equipe — Chronique de confiance

> Ce dossier a été créé à partir du socle de l'organisation. Remplacez chaque « TODO » avant la remise :
> `preflight-submission.py --stage final` refuse un dossier qui en contient encore.

## Démarrer, arrêter, repartir de zéro

```bash
docker compose build --pull=false
docker compose up -d --pull never      # API : http://localhost:19443  ·  Grafana : http://localhost:19300 (Synthèse du jury)
docker compose down                    # arrêter (les données restent)
docker compose down -v                 # tout effacer
```

TODO : autres commandes nécessaires (aucune intervention manuelle ne doit être requise au démarrage).

## Notre architecture

TODO : 5 à 10 lignes. Ce qui se passe entre la réception d'un lot et son archivage ; les services ajoutés ; les tâches de fond.

## Nos choix de vie privée

TODO : quels champs gardés, lesquels supprimés et pourquoi ; comment les secrets sont détectés ; comment fonctionne le chiffrement par sujet ; la limite d'export choisie.

## Nos choix techniques

TODO : 2 ou 3 choix argumentés (avec une mesure si possible) et les alternatives écartées.

## Limites connues

TODO : ce qui ne marche pas ou pas encore, ce qui pourrait casser sous charge.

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
# HK2026_kal
