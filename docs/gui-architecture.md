# Architecture d'ARES Desktop

ARES Desktop est une interface locale PySide6 indépendante du moteur ARES.

## Structure

```text
src/ares/gui/
  adapters/       Adaptation vers les services publics ARES
  components/     Composants Qt réutilisables
  pages/          Pages principales
  resources/      Ressources graphiques
  services/       Workers Qt et services GUI
  windows/        Fenêtres principales
  application.py
  main.py
```

## Règles d'intégration

- Les données proviennent des services publics ARES, jamais d'une base dupliquée.
- Les consultations SQLite passent par des connexions en mode URI `mode=ro` avec
  `PRAGMA query_only=ON`.
- Les opérations du moteur restent responsables de leurs validations métier.
- Aucun secret, jeton ou clé API n'est lu ou affiché par l'interface.
- Les opérations longues utilisent `QThreadPool` et `QRunnable`.
- Aucun test actif, modification de périmètre, soumission ou apprentissage
  automatique n'est exposé depuis la GUI.
