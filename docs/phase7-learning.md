# Phase 7 — mémoire et recommandations contrôlées

## Premier incrément

Cette livraison réutilise les tables `learning_feedback` et les snapshots
d'analyse existants. Elle n'ajoute pas de migration SQLite.

- Les retours sont persistés avec leur origine et leur niveau de validation.
- Un retour n'influence les recommandations que si l'option explicite
  `--confirm-human-review` a été fournie.
- Les recommandations sont déterministes : absence d'analyse, absence
  d'observations, conflits documentés, retours de faux positifs ou corrections
  de sévérité validés.
- Chaque recommandation expose sa base, sa priorité et le fait qu'une décision
  humaine reste nécessaire.
- Les données de feedback sont traitées comme des données, jamais comme des
  instructions.

## Limites et sécurité

Ce premier incrément ne fait aucun entraînement, n'altère aucun poids de modèle,
ne modifie pas les règles d'autorisation, ne change pas le périmètre, ne lance
pas de scan et n'exécute aucune suggestion. Le champ `human_validated` est une
attestation fournie explicitement par l'opérateur ; ARES ne prétend pas vérifier
l'identité de la personne qui l'a saisie.

Les prochaines étapes (monitoring CVE, dashboard, apprentissage statistique)
restent séparées et nécessiteront leur propre conception, tests et validation.
