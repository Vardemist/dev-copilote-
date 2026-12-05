# Intégration d'ARES Desktop

## Services utilisés

L'adaptateur GUI réutilise notamment :

- `DiscoveryService` pour les programmes et synchronisations.
- `AnalysisService` pour les observations.
- `WorkflowService` pour les missions locales.
- `KnowledgeRepository` pour les sources et documents.
- `RagRepository` et `RagRetriever` pour l'index RAG.
- `AdaptiveService` pour le monitoring et le tableau de bord.
- `LearningService` pour les retours humains.
- `OllamaClient` pour l'état du service Ollama.

## Sécurité

- Pas de shell.
- Pas de commande CLI construite dynamiquement.
- Pas de liste arbitraire de commandes.
- Pas de modification directe du périmètre.
- Pas d'écriture accidentelle dans SQLite depuis l'adaptateur de consultation.
- Pas d'affichage des clés API.
- Les actions sensibles continuent de passer par les services ARES existants.

## Tests

Les tests utilisent des bases temporaires et le mode Qt hors écran. Ils vérifient
le démarrage, la navigation, les données temporaires, les erreurs de lecture
SQLite et l'impossibilité d'écrire via une connexion consultative.

## Packaging

PyInstaller doit être exécuté avec Python 3.13 ou une installation compatible
fournissant la bibliothèque partagée `libpython`.

```bash
pip install -e ".[gui-dev]"
pyinstaller --clean --noconfirm ares-desktop.spec
```

Le démarrage du binaire Ubuntu doit être vérifié sur une session graphique. Le
build Windows doit être exécuté sur Windows 11 avec Python 3.13, car PyInstaller
ne produit pas actuellement un binaire Windows depuis Linux.
