# Phase 7 — mémoire, tendances et recommandations contrôlées

## Premier incrément enrichi

La brique d'apprentissage consultatif réutilise les tables SQLite existantes.
Elle ne nécessite aucune migration supplémentaire.

- Les retours humains sont conservés avec leur origine et leur niveau de validation.
- Seuls les retours explicitement validés influencent les recommandations.
- L'historique des analyses est consulté sur une fenêtre bornée (10 par défaut,
  50 maximum) et chaque rapport est vérifié par SHA-256 avant d'être utilisé.
- Les recommandations tiennent compte de la fraîcheur des rapports, des conflits
  récurrents, de l'évolution du volume d'observations et des retours humains.
- Les tendances sont déterministes, explicables et reliées à leurs sources.
- Un rapport altéré est signalé et exclu des calculs.
- Le niveau de confiance reflète uniquement la taille et l'intégrité de
  l'historique, jamais la probabilité qu'une vulnérabilité soit réelle.

## Commandes

```bash
ares learning feedback add 12 false_positive --origin analyst --details '{"observation_id":"obs_..."}'
ares learning feedback add 12 severity_correction --origin analyst --confirm-human-review --details '{"observation_id":"obs_...","corrected_severity":"medium"}'
ares learning feedback list --program-id 12
ares learning history 12 --limit 10
ares learning recommend 12 --history-limit 10
ares learning feedback add 12 recommendation_feedback --origin analyst --confirm-human-review --details '{"assessment":"incorrect","recommendation_key":"review_conflicting_evidence"}'
```

## Limites et sécurité

Ce composant ne fait aucun entraînement, n'altère aucun poids de modèle, ne
modifie pas les règles d'autorisation, ne change pas le périmètre, ne lance pas
de scan et n'exécute aucune suggestion. Le champ `human_validated` est une
attestation fournie explicitement par l'opérateur ; ARES ne prétend pas vérifier
l'identité de la personne qui l'a saisie.

Les données issues des rapports et des retours restent des données non fiables :
elles ne sont jamais interprétées comme des instructions. Les prochaines étapes
(monitoring CVE, dashboard, apprentissage statistique) restent séparées et
nécessiteront leur propre conception, tests et validation.
