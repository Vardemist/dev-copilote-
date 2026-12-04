# Phase 5, étape 2 — collecte locale de connaissances publiques

Cette étape ajoute un moteur explicite de collecte et de normalisation des
connaissances de sécurité publiques. Elle ne commence pas l'étape 3 : il n'y a
ni RAG, ni embeddings, ni entraînement, ni exploitation automatisée des données.
La collecte n'est jamais lancée au démarrage d'ARES.

## Sources intégrées

| Source | Données | Comportement |
| --- | --- | --- |
| NVD | CVE, descriptions, produits affectés, CVSS, références | API paginée; mises à jour incrémentales depuis cinq minutes avant la dernière collecte réussie. La fenêtre NVD est limitée à 120 jours. |
| CVE.org | Registre CVE | Enrichit uniquement les identifiants CVE déjà présents dans le cache NVD local. |
| CISA KEV | Catalogue des vulnérabilités exploitées connues | Flux JSON public; aucun indicateur d'exploitation n'est déduit au-delà des champs publiés par CISA. |
| MITRE ATT&CK | Objets STIX Enterprise | Fichier STIX JSON public servi depuis le dépôt officiel MITRE. |
| MITRE CWE | Faiblesses et catégories | Archive ZIP officielle contenant un unique fichier XML; DTD et entités sont refusées. |

Les téléchargements sont en HTTPS et limités aux hôtes autorisés, aux adresses
DNS publiques, aux types MIME attendus et à des tailles maximales. Les
redirections sont refusées. Le client applique un délai d'attente, une
limitation par hôte et des reprises bornées; `Retry-After` est respecté pour
les réponses 429. Les réponses et métadonnées externes sont traitées comme des
données non fiables et ne sont jamais exécutées.

La collecte est bloquée si le mode réseau ARES n'est pas `direct`. La recherche,
la vérification d'intégrité et la consultation des données déjà stockées restent
locales.

## Commandes

```text
ares knowledge sources
ares knowledge source nvd disable
ares knowledge source nvd enable
ares knowledge collect nvd [--limit 100] [--since ISO_TIMESTAMP]
ares knowledge search [QUERY] [--source SOURCE] [--document-type TYPE]
ares knowledge search QUERY --published-after DATE --published-before DATE
ares knowledge search QUERY --minimum-confidence 0.8 --verification-status integrity_validated
ares knowledge history [--limit 100]
ares knowledge versions DOCUMENT_ID
ares knowledge quarantine [--limit 100]
ares knowledge verify [--limit 10000]
ares knowledge schedule status
ares knowledge schedule enable [--interval-hours 24]
ares knowledge schedule disable
ares knowledge schedule run-due [--limit 100]
```

Le scheduler est volontairement opt-in et ne crée pas de processus en arrière-
plan : `enable` enregistre uniquement sa configuration et `run-due` exécute
une vérification ponctuelle explicite. `ares start` ne lance pas cette collecte.

## Normalisation, provenance et récupération

Les documents sont identifiés par source et identifiant externe. Un hash du
contenu normalisé permet de distinguer les documents inchangés des nouvelles
versions. Chaque changement de contenu est ajouté à l'historique de versions;
les documents ne sont pas supprimés. Les valeurs de confiance restent nulles
quand la source ne fournit pas une mesure interprétable. Le statut
`format_validated` signifie seulement que les champs ont passé la validation
locale, pas que leur exactitude a été vérifiée indépendamment.

Les entrées invalides sont écrites dans la quarantaine avec leur empreinte,
leur charge utile bornée et la raison du rejet. Une charge utile trop grande
est tronquée pour le stockage et son empreinte reste calculée sur la charge
complète reçue. Les tentatives et leur statut sont conservés dans l'historique.

Une collecte n'est pas une transaction réseau globale : chaque document
accepté est persisté séparément. Si une panne survient au milieu d'un lot,
les documents déjà enregistrés et les données précédentes restent intacts, et
la tentative est marquée `failed` avec son erreur. ARES ne restaure et ne
supprime jamais automatiquement ces écritures. Pour récupérer :

1. Consultez `ares knowledge history` et, si nécessaire,
   `ares knowledge quarantine`.
2. Corrigez la cause externe (par exemple connectivité ou disponibilité de la
   source), puis relancez explicitement `ares knowledge collect SOURCE`.
3. La relance est idempotente pour les mêmes contenus : les documents déjà
   collectés sont reconnus comme inchangés, les contenus modifiés obtiennent
   une nouvelle version, et les enregistrements manquants sont insérés.
4. `ares knowledge verify` recalcule les empreintes des documents conservés;
   les divergences sont marquées `integrity_failed` et copiées en quarantaine,
   sans modifier ni supprimer leur contenu.

Seul un lot terminé sans quarantaine ni avertissement avance
`last_success_at`. Un lot `partial` reste ainsi éligible lors d'un prochain
`run-due`, afin que sa fenêtre incrémentale ne saute pas silencieusement les
enregistrements rejetés.

Une source ne marque ses anciens documents comme obsolètes que si elle a fourni
un instantané complet, sans erreur ni élément mis en quarantaine. Un résultat
partiel ou échoué ne rend donc aucun document obsolète. La collecte incrémentale
NVD utilise un chevauchement de cinq minutes pour limiter les pertes à la
frontière temporelle; les changements plus anciens que la fenêtre API de
120 jours nécessitent une collecte explicite avec une fenêtre acceptée par NVD.

La collecte initiale a introduit le schéma SQLite v8. La migration conserve
les documents v7 et crée leur version de référence; sa sauvegarde et son
mécanisme de récupération sont décrits dans
[sqlite-migration-recovery.md](sqlite-migration-recovery.md).

## Extension Knowledge Engine

L'étape Knowledge Engine réutilise ces connecteurs, documents versionnés et
la recherche locale. Elle ajoute `knowledge status`, `knowledge index` et
l'enregistrement explicite de pages de documentation. Les pages sont
collectées une à une après une revue humaine des conditions et après
vérification de `robots.txt`; aucun crawler n'est utilisé. Un score de
confiance inconnu reste `null`.

La migration v12 ajoute les conditions d'utilisation, l'horodatage de revue
et le score de confiance nullable aux sources. Elle est additive et
transactionnelle; une structure partielle requiert une récupération humaine,
sans restauration automatique. Voir
[phase5-knowledge-engine.md](phase5-knowledge-engine.md) pour l'architecture,
les sources documentaires, les limites et la configuration Ollama.
