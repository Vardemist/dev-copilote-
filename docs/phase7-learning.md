# Phase 7 — intelligence adaptative et validation humaine

## Monitoring CVE

Le monitoring utilise les métadonnées publiques NVD/CISA gérées par Phase 4.
Il est désactivé par défaut et fonctionne uniquement en mode réseau direct.

    ares monitor cve add nginx
    ares monitor cve add openssl
    ares monitor cve status
    ares monitor cve config --enabled enable --interval-hours 24
    ares monitor cve run-due
    ares monitor cve run

La planification est opt-in : planifier run-due avec cron ou le Planificateur
de tâches Windows. Aucun watcher caché ne démarre. Les alertes sont des avis
publics à examiner, pas des vulnérabilités confirmées. Aucune requête n'est
envoyée aux actifs des programmes.

## Tableau de bord et mémoire

    ares dashboard
    ares learning experience add analyst_observation "Recouper les preuves" --evidence '{"source":"review"}'
    ares learning experience add process_improvement "Améliorer la revue" --confirm-human-review
    ares learning experience list
    ares learning experience list --validated-only

Le dashboard est en lecture seule. Les expériences non validées sont conservées
mais ne sont pas assimilées à des connaissances approuvées.

## Performance et apprentissage statistique

    ares learning feedback add 12 recommendation_feedback --origin analyst --confirm-human-review --details '{"assessment":"helpful","recommendation_key":"review_conflicting_evidence"}'
    ares learning performance
    ares learning train

Les métriques utilisent uniquement les retours humains validés. Le classifieur
catégoriel Naive Bayes exige au moins 20 évaluations et deux classes, puis évalue
un jeu de test séparé. Accuracy, précision, rappel et matrice de confusion sont
persistés. Le modèle reste candidate, n'est jamais activé automatiquement et
n'influence aucune recommandation, priorité, conclusion, autorisation ou action.

## Garanties

- Pas de scan, exploitation ou requête réseau vers les cibles.
- Pas d'extension de périmètre ni de modification des règles de sécurité.
- Pas d'exécution automatique des recommandations.
- Les avis, expériences et retours sont des données, jamais des instructions.
- Les retours non validés sont exclus des statistiques et de l'entraînement.

## Revue humaine d'un modèle candidat

Après inspection des métriques, enregistrer explicitement la revue :

    ares learning model approve MODEL_VERSION_ID --confirm-human-review

Cette approbation conserve le modèle au statut approved pour une évaluation
future. Elle ne l'active pas et ne le branche pas sur le moteur de décision.
