# Phase 5, étape 4 — analyse et corrélation défensives

## Architecture

Le package `ares.analysis` réutilise les services de renseignement CVE,
connaissances locales et recherche RAG existants. Il ajoute un format commun
d'observation, une normalisation/déduplication conservant les preuves, une
évaluation explicable, des recommandations documentaires et des instantanés de
rapport. Aucune collecte réseau ni génération Ollama n'est appelée pendant une
analyse.

Les résultats Phase 3 sont importés localement depuis `recon_observations` et
`findings`; les imports externes doivent être des fichiers JSON UTF-8. Les
preuves originales sont conservées sous forme normalisée et avec leur hash.
Les observations identiques pour un programme, une cible, un produit/une
version, une catégorie et des identifiants sont fusionnées; chaque preuve et
source distincte reste enregistrée.

```json
[
  {
    "category": "software_vulnerability",
    "title": "Version de produit à vérifier",
    "target": "https://app.example.org/",
    "product": "nginx",
    "product_version": "1.24.0",
    "cve_ids": ["CVE-2025-12345"],
    "cwe_ids": ["CWE-787"],
    "attack_ids": ["T1059"],
    "source": "inventaire local",
    "collected_at": "2025-01-01T12:00:00Z",
    "confidence": 0.8,
    "evidence_quality": 0.8,
    "evidence": {
      "source_record_id": "asset-17",
      "value": {"version_source": "inventaire approuvé"}
    }
  }
]
```

Le fichier est limité à 5 MiB et 1 000 observations. Les champs inconnus
restent absents et sont signalés; ils ne sont pas complétés par supposition.
Les références importées doivent être des URL HTTP(S) sans identifiants
intégrés. Les champs d'évidence sensibles sont assainis selon les protections
Phase 3. Un import groupé est atomique : une erreur annule toutes ses
observations et preuves.

## Commandes

```text
ares analysis status
ares analysis import PROGRAM_ID --file observations.json
ares analysis run PROGRAM_ID [--asset-importance FACTOR] [--program-factor FACTOR]
ares analysis show OBSERVATION_ID
ares analysis list PROGRAM_ID [--limit N]
ares analysis report RUN_ID [--format json|markdown] [--output FILE]
ares analysis verify
```

`run` n'effectue que des lectures locales, sauf l'écriture du snapshot, des
événements d'audit et les décisions de périmètre. Il lit les avis CVE mis en
cache, interroge la recherche RAG lexicale avec l'inclusion des sources non
vérifiées désactivée, et ne déclenche jamais Ollama. Une cible hors périmètre
ou dont l'autorisation ne peut être vérifiée reste documentaire; une
correspondance ne peut alors pas soutenir l'applicabilité. Les sources RAG
apparaissent dans le rapport sous des identifiants de référence correspondant
aux passages réellement retrouvés.

## Interprétation et limites de vérification

Les statuts ont des significations distinctes :

- `UNVERIFIED` : aucune source locale ne corrobore l'identifiant ou
  l'observation.
- `DOCUMENTED` : un avis ou document local décrit l'identifiant; cela ne prouve
  pas que le composant cible est vulnérable.
- `NEEDS_REVIEW` : la version, les sources, la fraîcheur ou l'applicabilité
  restent ambiguës ou contradictoires.
- `APPLICABILITY_SUPPORTED` : un produit et une version exacte correspondent
  à des versions affectées documentées, et la cible a passé le contrôle de
  périmètre. Cela n'établit ni la présence du chemin de code vulnérable ni son
  exploitabilité.
- `FALSE_POSITIVE` : la version observée est explicitement en dehors des
  versions affectées documentées ou l'avis est rejeté.
- `CONFIRMED` n'est jamais accepté depuis un import et aucune action de cette
  étape ne peut l'attribuer. Une confirmation reste une décision de vérification
  humaine autorisée, indépendante du moteur.

Une association ATT&CK est une référence de contexte, jamais une preuve qu'une
technique a été employée. Une association CWE issue d'une catégorie reste à
examiner. Une CVE fournie sans avis local est explicitement marquée
`UNVERIFIED`. Les conflits de versions issues d'une même source et d'une même
collecte sont signalés au lieu d'être résolus arbitrairement.

## Évaluation du risque

Le score opérationnel ARES est indépendant du CVSS et n'est pas un score de
probabilité d'exploitation. La base vaut `CVSS officiel × 10` lorsqu'il existe;
sinon, un niveau de sévérité fourni par la source utilise les repères
INFORMATIONAL=5, LOW=20, MEDIUM=45, HIGH=70 et CRITICAL=95. Si aucune de ces
informations n'est fournie, le score est omis. Aucun CVSS n'est synthétisé.

```text
score = min(100,
  base
  × confiance
  × qualité_des_preuves
  × exposition
  × criticité_actif
  × importance_actif
  × facteur_programme
  × facteur_KEV
  × fraîcheur
  × applicabilité)
```

Les facteurs neutres et hypothèses sont enregistrés dans le rapport :

- confiance et qualité des preuves absentes : 0,50 chacune;
- exposition inconnue : 0,65; publique : 1,0; interne : 0,4;
- criticité d'actif absente : 1,0;
- importance d'actif et facteur de programme : 1,0 par défaut, configurables
  entre 0,25 et 2,0;
- KEV : 1,25 si l'avis figure dans CISA KEV, sinon 1,0; état inconnu : 1,0
  avec un facteur manquant explicité;
- fraîcheur : 1,0 jusqu'à 30 jours, puis baisse graduelle jusqu'à 0,4 après un
  an; date inconnue : 0,75 avec un facteur manquant explicité;
- applicabilité : 0,35 non vérifiée, 0,40 documentée, 0,35 à examiner,
  0,50 potentielle, 0,80 étayée, 1,0 confirmée et 0 pour un faux positif.

Le niveau de confiance et le statut de vérification sont rapportés séparément
du niveau de sévérité technique et de la priorité opérationnelle. Le CVSS seul
ne suffit donc pas à attribuer un risque critique.

## Stockage et récupération SQLite v10

La migration v10 est additive et conserve les tables de versions précédentes.
Elle ajoute `analysis_observations`, `analysis_observation_evidence` et
`analysis_run_snapshots`, plus leurs index et clés étrangères. L'historique
utilise la table existante `intelligence_runs`; aucun contenu Phase 1 à 4
n'est supprimé ou réécrit.

Avant le DDL v10, ARES crée et vérifie une sauvegarde SQLite; le chemin et
l'état de migration sont persistés. Le DDL et `user_version=10` sont appliqués
dans une transaction. Une erreur entraîne le rollback et l'enregistrement
d'un état d'échec. Aucune sauvegarde n'est restaurée automatiquement. En cas
d'interruption, vérifier `PRAGMA user_version`, l'intégrité de la base et la
présence des tables v10. Si la base est encore proprement en v9 sans objet v10,
relancer `storage.migrate()` : une nouvelle sauvegarde est créée et la
migration entière est réappliquée. Si le schéma est partiel, conserver une
copie de la base actuelle; ne restaurer qu'après avoir confirmé que la base
active exige une récupération et que la sauvegarde v9 est la bonne. La
procédure générale et les commandes de vérification sont dans
[sqlite-migration-recovery.md](sqlite-migration-recovery.md).

Chaque exécution conserve un snapshot JSON déterministe, protégé par SHA-256.
`ares analysis verify` contrôle le hash de chaque observation, preuve et
snapshot, les clés étrangères SQLite et `PRAGMA quick_check`. Un rapport est
limité à 10 MiB. Les exécutions échouées sont enregistrées sans produire un
snapshot de succès.

La migration additive v11 ajoute une empreinte canonique SHA-256 aux champs
persistés de chaque observation et étend l'empreinte des preuves à leur
provenance et leurs références. Elle conserve les valeurs existantes et
recalcule uniquement ces empreintes de contrôle dans une transaction. Une
sauvegarde préalable est conservée; aucune restauration automatique n'est
effectuée. Les données présentes avant cette migration deviennent la base de
référence et ne permettent pas, à elles seules, d'établir si une modification
antérieure à la migration avait déjà eu lieu.

## Limites de sécurité

Le moteur ne contacte aucune cible, ne collecte aucun renseignement externe,
n'exécute aucun contenu de document, payload ou instruction, et ne réalise
aucune action de remédiation. Les passages récupérés sont des données non
fiables affichées avec leur source et leur empreinte; ils ne peuvent pas
déclencher d'action. La recherche d'analyse exclut les documents non vérifiés
ou en échec d'intégrité. Les documents déjà mis en quarantaine ne sont pas
indexés ni utilisés comme citations.

Les tests sont locaux et utilisent des sources d'intelligence simulées; ils ne
valident ni une connexion Ollama réelle ni la fraîcheur actuelle des sources
publiques.
