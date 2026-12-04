# Phase 5, étape 3 — moteur RAG local

Cette étape indexe les documents déjà enregistrés par le moteur de
connaissances. Elle n'effectue aucune collecte supplémentaire, n'est pas
exécutée au démarrage et ne modifie pas les fonctionnalités des phases 1 à 4.
La migration SQLite v9 est additive : elle conserve les tables de l'étape 2 et
ajoute des fragments versionnés, les embeddings et l'historique d'indexation.

## Indexation

```text
ares rag status
ares rag index [--source SOURCE] [--document-id ID]
ares rag rebuild [--source SOURCE] [--document-id ID]
ares rag verify
```

Les documents sont découpés de manière déterministe en fragments avec une
empreinte de contenu. Les fragments restent liés à la version du document qui
les a produits; les anciennes générations ne sont pas supprimées. Une nouvelle
indexation désactive la génération active précédente seulement après avoir
préparé les nouveaux fragments. Un échec est rapporté dans le résumé de
l'exécution et peut être repris en relançant `ares rag index`; les documents
inchangés sont reconnus et ne sont pas redécoupés inutilement.

L'indexation lexicale ne nécessite aucun service externe. Les embeddings sont
facultatifs et utilisent seulement un modèle Ollama local configuré
explicitement avec `ARES_OLLAMA_EMBEDDING_MODEL`. Ce modèle est distinct du
modèle de génération `ARES_OLLAMA_MODEL`. ARES ne télécharge ni ne sélectionne
automatiquement un modèle. Les vecteurs sont associés au fournisseur, au nom
et au digest du modèle, à leur dimension et à l'empreinte du fragment; le cache
ne mélange pas les modèles ou dimensions incompatibles. Un problème d'embedding
est indiqué et laisse l'index lexical exploitable.

FTS5 accélère la recherche lexicale lorsqu'il est disponible dans SQLite. En
son absence, ARES utilise une recherche locale par termes. La migration v9
crée l'index FTS5 de façon conditionnelle; une erreur différente de l'absence
du module FTS5 fait échouer la migration au lieu d'être masquée.

## Recherche et réponses citées

```text
ares rag search "CVE-2025-12345"
ares rag search "remote code execution" --source nvd --limit 10
ares rag search "privilege escalation" --product "Example Product"
ares rag search "weakness" --cwe-id CWE-79
ares rag search "credential access" --technique T1059
ares rag search "advisory" --published-after 2025-01-01 --minimum-confidence 0.8
ares rag search "local query" --lexical-only
ares rag ask "What does this advisory describe?" --no-generate
ares rag ask "What does this advisory describe?"
```

La recherche combine le classement lexical et la similarité cosinus des
embeddings compatibles; une correspondance exacte de CVE, CWE ou identifiant
ATT&CK est prioritaire. Les filtres de source, de type, de dates, de confiance,
de produit, d'identifiant et de vérification s'appliquent à chaque canal. Les
documents non vérifiés sont exclus par défaut; `--include-unverified` permet de
les inclure explicitement, mais n'inclut jamais les documents marqués
`integrity_failed`.

Sans Ollama ou sans modèle d'embeddings configuré, la recherche lexicale et les
réponses extractives restent utilisables. `rag ask` tente la génération avec le
modèle local configuré par `ARES_OLLAMA_MODEL`, sauf avec `--no-generate`. La
réponse générée doit être un objet JSON contenant des affirmations et des
références connues du contexte courant. Une réponse mal formée, sans citation,
ou contenant une référence inconnue est rejetée; ARES retourne alors des
extraits directs des passages retrouvés et un avertissement. Les références
citent l'identifiant de document, sa version, le fragment, la source, l'URL et
le passage exact retenu.

Les métadonnées et passages sources sont sérialisés comme données non fiables
et précédés d'une instruction explicite de ne pas suivre les commandes qu'ils
pourraient contenir. Cette séparation réduit le risque d'injection de prompt,
mais ne transforme pas le texte généré en fait vérifié : contrôlez les
passages cités. Si plusieurs sources contiennent un même identifiant, ARES
signale qu'il faut comparer leurs passages, sans arbitrer automatiquement
leurs éventuelles divergences.

## Vérification et limites

`ares rag verify` recalcule les hashes des fragments, vérifie les dimensions et
la structure numérique des vecteurs, les clés étrangères et le nombre de lignes
de l'index FTS5 lorsqu'il est présent. La commande ne répare ni ne supprime
aucune donnée. En cas d'erreur, conservez la base, consultez
`ares rag status`, puis relancez une indexation ciblée ou une reconstruction
après avoir corrigé la cause.

L'API Ollama est utilisée uniquement via l'adresse locale configurée et les
redirections vers d'autres hôtes sont refusées. ARES n'envoie pas les passages
à un service d'embedding ou de génération distant. Le processus Ollama reste
un composant local distinct; vérifiez sa configuration et les modèles installés
selon vos exigences de confidentialité. ARES ne réalise aucune action sur les
cibles mentionnées dans les documents.

## Classement et signaux de provenance

Le classement ajuste la pertinence lexicale/hybride selon la fraîcheur des
dates source disponibles et le score d'autorité enregistré pour la source.
Un score d'autorité absent reste inconnu; aucune confiance n'est attribuée par
défaut aux sources personnalisées. Les résultats dont la date de modification
ou de publication connue est supérieure à un an sont signalés comme anciens.

Lorsque plusieurs sources portant le même identifiant ont des empreintes de
document différentes, la recherche retourne un signal structuré de différence
possible, avec les noms, URLs, dates, versions et statuts disponibles. Ce
signal n'établit pas une contradiction : comparez les documents et leurs
passages. Les citations exposent également les dates de modification et de
collecte ainsi que les métadonnées de confiance/fraîcheur disponibles.

Pour la collecte, la configuration Ollama et l'architecture complète, voir
[phase5-knowledge-engine.md](phase5-knowledge-engine.md).
