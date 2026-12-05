# Utilisation d'ARES Desktop

L'application utilise les mêmes données locales que la CLI ARES.

```bash
ares-gui
```

## Pages

- **Accueil** : état du moteur, SQLite, Ollama, réseau et compteurs réels.
- **Bug Bounty** : catalogue, recherche et filtres des programmes enregistrés.
- **Missions** : historique des workflows locaux contrôlés.
- **Analyses** : observations normalisées et statuts de vérification.
- **Intelligence** : Knowledge Engine, sources, RAG et dépendances Ollama.
- **Mémoire** : retours humains, expériences et performances des recommandations.
- **Rapports** : rapports locaux générés par les workflows.
- **Monitoring** : état opt-in du monitoring CVE.
- **Paramètres** : emplacements, SQLite, Ollama, réseau et modèles.

Toutes les opérations sensibles restent soumises aux confirmations et aux
contrôles du moteur ARES. La GUI ne lance aucun test actif ni soumission.
