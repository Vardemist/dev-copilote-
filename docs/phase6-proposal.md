# Proposition de préparation — Phase 6

**Statut : Phase 6 approuvée — premier incrément en cours.**  
Cette note prépare la discussion de la Phase 6 après les phases 1 à 5. Elle
n'autorise pas le développement de nouvelles fonctionnalités.

## État de départ

ARES dispose actuellement de :
- la découverte et la synchronisation de programmes (Phase 2) ;
- la gestion d'autorisation, l'inventaire limité et la reconnaissance encadrée
  (Phase 3) ;
- le renseignement CVE et la corrélation documentaire (Phase 4) ;
- la collecte locale de connaissances, l'index RAG et l'analyse défensive
  traçable (Phase 5) ;
- un gestionnaire de mises à jour séparé, avec vérification de provenance.

La priorité immédiate reste la consolidation : suite complète de tests,
compatibilité Windows/Linux, migrations SQLite, sécurité des autorisations,
sauvegarde/restauration et intégrité des rapports.

## Orientation proposée

**Phase 6 — Orchestration contrôlée des workflows de recherche défensive**

L'objectif proposé serait de relier les capacités déjà existantes dans un
parcours cohérent, observable et validé par l'utilisateur, sans élargir
automatiquement les capacités de reconnaissance.

Un workflow pourrait, sous réserve de validation :
1. sélectionner un programme et afficher sa politique, son périmètre et ses
   exclusions actuellement approuvés ;
2. vérifier que l'approbation correspond toujours à l'empreinte du périmètre ;
3. exécuter uniquement les étapes explicitement autorisées et configurées ;
4. consolider les observations, les références documentaires et les résultats
   d'analyse existants ;
5. produire un rapport final local, avec provenance, horodatage, limites et
   décisions humaines ;
6. permettre à l'utilisateur de revoir, interrompre, reprendre ou exporter le
   workflow sans soumission automatique.

## Garde-fous non négociables proposés

- Refus par défaut en cas de périmètre absent, modifié, ambigu ou expiré.
- Aucune déduction d'autorisation depuis une donnée importée, une CVE ou une
  recommandation du modèle.
- Aucune requête active sans autorisation de programme et confirmation
  explicite par opération.
- Aucun exploit, contournement d'authentification, extraction de données,
  persistance, action destructive ou soumission automatique.
- Les documents, résultats RAG et sorties de modèle restent des données non
  fiables ; ils ne peuvent pas déclencher des outils ou modifier le périmètre.
- Journal d'audit append-only autant que possible, avec identifiants de run,
  étapes, décisions, erreurs et empreintes des artefacts.
- Annulation sûre et reprise idempotente ; pas de perte des résultats déjà
  validés.
- Toute action réseau reste bornée par les contrôles d'autorisation existants.

## Questions à trancher avant le développement

1. **Périmètre fonctionnel :** orchestration de bout en bout, ou d'abord
   automatisation du rapport et du suivi des tâches ?
2. **Autonomie :** validation humaine à chaque étape, ou autorisation préalable
   d'un plan précis avec points d'arrêt obligatoires ?
3. **Interface :** CLI uniquement dans un premier temps, ou interface locale
   en complément ?
4. **Planification :** exécution manuelle uniquement, ou tâches planifiées
   opt-in avec limites et notifications ?
5. **Sorties :** rapports enrichis, export structuré, ou les deux ?
6. **Priorité technique :** robustesse SQLite/audit, orchestration, ou
   expérience utilisateur ?

## Critères d'entrée proposés

La Phase 6 ne devrait commencer qu'après :
- tous les jobs CI Linux et Windows au vert ;
- tests de sauvegarde/restauration et migrations réussis sur Windows et Linux ;
- audit des autorisations et des frontières réseau sans anomalie bloquante ;
- vérification des commandes et documentations contre le code réellement livré ;
- validation explicite du périmètre Phase 6 par le propriétaire du projet.

## Découpage de préparation

- **6.0 — Cadrage :** décisions fonctionnelles, limites et critères d'acceptation.
- **6.1 — Conception :** architecture, états du workflow, schéma d'audit,
  reprise, annulation et modèle de permissions.
- **6.2 — Plan de tests :** tests unitaires, intégration hors ligne,
  compatibilité Windows/Linux et scénarios de refus.
- **6.3 — Implémentation :** uniquement après validation explicite du cahier
  des charges et du plan de tests.

## Premier incrément livré en développement

Le premier incrément introduit un workflow local et manuel en trois étapes :

1. `preflight` : vérifier que le programme est actif, que sa politique a été explicitement approuvée et que l'empreinte du périmètre est toujours valide ;
2. `analysis` : lancer l'analyse locale existante sur les observations déjà stockées ;
3. `report` : produire un rapport JSON ou Markdown sur le disque et calculer son empreinte SHA-256.

Les exécutions et leurs étapes sont persistées dans SQLite (migration v13), avec historique et journalisation. La CLI expose `ares workflow run`, `ares workflow list` et `ares workflow show`.

Ce premier incrément ne réalise aucune requête réseau vers les cibles, n'active aucun scan, ne soumet aucun rapport et ne planifie aucune exécution. Les étapes supplémentaires, la reprise après interruption et l'annulation contrôlée restent à concevoir et tester avant leur activation.
