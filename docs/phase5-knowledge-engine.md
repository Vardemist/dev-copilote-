# Phase 5 — Knowledge Engine

Le Knowledge Engine collecte explicitement des documents de sécurité publics,
les normalise et les conserve dans SQLite avec leur provenance et leurs
versions. Il ne lance aucune tâche au démarrage et le contenu collecté n'est
jamais exécuté. La base conserve les données brutes disponibles auprès des
connecteurs intégrés et le hash du corps original pour les pages documentaires.

## Architecture

```text
Connecteurs intégrés / pages enregistrées
                  |
     HTTPS borné et contrôlé
                  |
       normalisation + validation
          /                 \
 documents versionnés    quarantaine
          |
 index lexical + fragments versionnés
          |
 recherche locale -> contexte non fiable -> références vérifiées
```

- `knowledge/connectors.py` contient les connecteurs NVD, CVE.org, CISA KEV,
  MITRE CWE, MITRE ATT&CK et le connecteur de pages documentaires.
- `knowledge/transport.py` applique les hôtes autorisés, HTTPS, DNS public,
  l'absence de redirection, les délais, les limites de réponse et les reprises
  bornées.
- `knowledge/processor.py` valide les champs et URLs, normalise le texte et
  calcule une empreinte stable. Les enregistrements rejetés vont en quarantaine.
- `knowledge/repository.py` conserve provenance, versions et état
  d'obsolescence sans supprimer les documents historiques.
- `rag/` construit un index local de fragments, effectue la recherche et
  produit des citations vérifiées.

## Collecte de pages de documentation

Les pages de documentation technique officielle et de projets open source sont
ajoutées individuellement. Aucun crawler, parcours de liens ni clone de dépôt
n'est effectué. Avant d'enregistrer une source, examinez vous-même ses
conditions d'utilisation et la politique applicable, puis fournissez leurs
URLs HTTPS :

```text
ares knowledge add-source project-guide https://docs.example.org/security --terms-url https://docs.example.org/terms --terms-reviewed
ares knowledge sources
ares knowledge collect project-guide --limit 1
```

Cette confirmation est une attestation locale, pas une validation juridique.
Une source personnalisée n'est pas considérée fiable par défaut : son score de
confiance reste `null`, sauf si un score explicite est choisi et justifié. La
collecte vérifie `robots.txt` pour l'agent `ARES-Knowledge-Collector`; un refus,
une erreur de lecture ou un contenu non UTF-8 fait échouer la collecte. Une
page est limitée à 2 MiB. Seule l'URL enregistrée est téléchargée, sans
redirection. Les fichiers exécutables ou archives ne sont pas interprétés.

Les sources intégrées utilisent des endpoints publics officiels, avec limites
de taille, délai et fréquence. La collecte réseau ne fonctionne qu'en mode
`direct` et est toujours une commande explicite. L'indexation, la recherche et
la vérification des données déjà enregistrées sont locales.

## Import, provenance et mises à jour

Chaque enregistrement conserve sa source, son URL canonique, les dates de
publication et modification lorsqu'elles sont publiées, la date de collecte,
son type, sa version disponible et son empreinte. Pour les pages web,
l'empreinte SHA-256 du corps reçu est enregistrée avec l'URL et l'instant de
vérification de `robots.txt`; le texte extrait est conservé comme document
versionné. Des métadonnées inconnues ne sont pas remplacées par des valeurs
inventées.

Une nouvelle empreinte pour une identité source/document crée une version
supplémentaire; les versions antérieures restent consultables. Un résultat
invalide est mis en quarantaine. Un échec de collecte ne supprime pas les
documents existants et ne marque pas les enregistrements absents comme
obsolètes. Seul un instantané complet et réussi peut faire évoluer cet état.
Consultez `ares knowledge history`, `ares knowledge quarantine` et
`ares knowledge verify` avant toute intervention manuelle; ARES ne restaure
jamais automatiquement une sauvegarde.

Les migrations SQLite sont additives. La migration v12 ajoute les conditions
de collecte, le score de confiance nullable et la date de revue des conditions
aux sources. Elle conserve les enregistrements existants; un schéma partiel
détecté nécessite une récupération manuelle documentée et aucune restauration
automatique.

## Index, recherche et RAG

`ares knowledge index` construit ou met à jour l'index RAG des documents
stockés. L'indexation lexicale et la recherche restent utilisables sans Ollama.
La recherche sémantique est ajoutée uniquement si un fournisseur d'embeddings
local est configuré. Le classement tient compte du rang lexical/sémantique, de
la fraîcheur publiée et du score d'autorité explicite. Un score inconnu ne
devient jamais une valeur de confiance implicite.

Les résultats trop anciens sont signalés. Si des documents provenant de
plusieurs sources et portant le même identifiant ont des contenus distincts,
ARES rapporte une **différence possible** avec les sources, URLs, dates,
versions et statuts disponibles. Ce signal n'est pas une contradiction
confirmée : l'utilisateur doit comparer les passages. Une CVE ou une mention
d'exploitation connue ne démontre ni l'applicabilité ni l'exploitabilité d'un
cas concret.

Les citations sont générées depuis les fragments retrouvés seulement. Les
références incluent l'identifiant local, la version, le fragment, la source,
l'URL et les dates disponibles. Les documents sont injectés au modèle comme
données non fiables, explicitement séparées des instructions. Les faits
documentés sont séparés des affirmations générées; une référence inconnue,
inventée ou mal formée entraîne le rejet de la réponse générée et un retour aux
extraits cités.

## Ollama local (facultatif)

ARES n'installe pas Ollama et ne télécharge aucun modèle. Configurez
manuellement Ollama sur une adresse de boucle locale et installez les modèles
uniquement après autorisation :

```text
ARES_OLLAMA_URL=http://127.0.0.1:11434
ARES_OLLAMA_MODEL=<nom local du modèle de génération>
ARES_OLLAMA_EMBEDDING_MODEL=<nom local du modèle d'embedding, facultatif>
```

`ARES_OLLAMA_MODEL` sélectionne la génération; `ARES_OLLAMA_EMBEDDING_MODEL`
est une configuration indépendante. Vérifiez les modèles déjà présents avec
`ollama list`, puis utilisez `ares rag status` pour vérifier la disponibilité
locale, afficher les modèles détectés et voir les modèles configurés. ARES ne
télécharge pas de modèle en réponse à ces commandes. Une panne Ollama désactive
la génération ou les embeddings concernés sans désactiver la recherche
lexicale.

## Tests hors ligne

Les tests utilisent des bases temporaires, des connecteurs simulés et des
réponses HTTP simulées. Ils ne contactent aucune source réelle et ne nécessitent
ni Ollama ni modèle installé :

```text
python -m pytest tests/test_knowledge.py tests/test_rag_retrieval.py
```
