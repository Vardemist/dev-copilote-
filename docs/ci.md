# CI et protection des Pull Requests

Le workflow `Tests` s'exécute sur chaque push, Pull Request et lancement manuel.
Il couvre Ubuntu et Windows avec Python 3.13 et 3.14, installe PySide6 pour
exécuter les tests GUI (Qt en mode `offscreen`), traite les warnings de
dépréciation Python comme des erreurs et compile les sources et tests.

Les contrôles complémentaires vérifient l'installation standard sur Ubuntu et
Windows sans PySide6 et construisent un wheel sur Ubuntu. Le job agrégé
`Required checks` échoue si un de ces jobs échoue ou est ignoré ; c'est le
contrôle stable à exiger pour les Pull Requests.

## Réglages requis sur GitHub

L'API GitHub a refusé la lecture de la protection de branche
(`403 Resource not accessible by integration`), donc son état ne peut pas être
confirmé depuis cet environnement. Dans **Settings → Rules → Rulesets** (ou
**Settings → Branches → Branch protection rules**), configurer une règle pour
`Dev-copilot` et appliquer au minimum :

1. Exiger une Pull Request avant fusion.
2. Exiger que les contrôles de statut passent avant fusion.
3. Sélectionner le contrôle **`Tests / Required checks`** après une première
   exécution réussie du workflow.
4. Interdire le contournement des règles, y compris par les administrateurs,
   si cette option est disponible.
5. Si les branches doivent être à jour avant fusion, activer l'exigence de
   branche à jour ; les quatre combinaisons de tests seront alors relancées sur
   le commit de fusion.

Les tests de sécurité et SQLite font partie de la suite complète obligatoire.
Les warnings de dépréciation échouent à la validation au lieu d'être masqués.
