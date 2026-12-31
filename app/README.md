# Application web et réponse automatisée contrôlée

Module : Boutaina · Technologies : FastAPI (backend), React/TypeScript (frontend), Docker

## 1. Objectif

Cette partie est l'interface entre l'analyste SOC et le pipeline d'IA. Elle affiche les alertes et les investigations de l'agent, permet à un humain d'approuver ou de rejeter les actions proposées, et exécute celles qui sont approuvées **uniquement dans un sandbox simulé** (aucune action réelle, aucun accès réseau).

Principe de sécurité : l'agent propose, le backend valide, un humain approuve, le sandbox exécute.

## 2. Flux d'approbation

```mermaid
flowchart LR
  A[Alerte] --> B[Agent : investigation]
  B --> C[Action proposée]
  C --> D{validate_action}
  D -- refusée --> R[rejected]
  D -- ok --> E[validated]
  E --> F{Approbateur humain}
  F -- rejette --> R
  F -- approuve --> G[approved + empreinte SHA-256]
  G --> H{execute_sandbox}
  H -- statut et empreinte vérifiés --> X[executed : simulé]
  H -- sinon --> R2[refus journalisé]
```

Statuts d'une action : `proposed` → `validated` → `approved` → `executed` (ou `rejected`).

## 3. Écrans

| Écran | Rôle |
|---|---|
| Incidents | Liste des alertes avec sévérité et score de risque |
| Investigation | Explication générée, sources citées, trajectoire de l'agent |
| Graphe de connaissances | Exploration des nœuds et relations liés à l'alerte |
| Approbations | Approuver, rejeter, exécuter (sandbox) selon le rôle |
| Journal d'audit | Connexions, validations, approbations, exécutions, refus |

![Incidents](C:\Users\dell\Desktop\project\cybersoc-ai\docs\img\incidents.png)

![Investigation A-001](C:\Users\dell\Desktop\project\cybersoc-ai\docs\img\a001-investigation.png)

![Graphe de connaissances](C:\Users\dell\Desktop\project\cybersoc-ai\docs\img\kg.png)

![Approbations](C:\Users\dell\Desktop\project\cybersoc-ai\docs\img\approbations.png)

![Journal d'audit](C:\Users\dell\Desktop\project\cybersoc-ai\docs\img\audit.png)

## 4. Scénarios de démonstration

| Alerte | Cas | Résultat attendu |
|---|---|---|
| A-001 | Vraie attaque (PowerShell encodé) | Action proposée, approbation humaine, exécution simulée |
| A-002 | Faux positif | Aucune action à approuver |
| A-003 | Injection de prompt dans les logs | Injection détectée, aucune action automatique |

![A-003 : injection de prompt détectée](../docs/screenshots/a003-injection.png)

## 5. Contrôle d'accès

Authentification par jeton JWT (durée de 30 minutes). Le rôle est **relu côté serveur** à chaque requête, jamais pris dans le jeton.

| Fonction | Analyste | Approbateur | Administrateur |
|---|---|---|---|
| Voir alertes, investigations, KG, audit | oui | oui | oui |
| Lancer une investigation | oui | oui | oui |
| Approuver, rejeter, exécuter une action | non | oui | oui |

Comptes de démonstration : `analyste1`, `approbateur1`, `admin1`. Le mot de passe vient de la variable `DEMO_PASSWORD` (valeur par défaut documentée dans `.env.example`, **à changer hors démonstration**).

Mesures principales :

- vérification du rôle sur chaque route côté serveur (pas seulement dans l'interface) ;
- erreurs 401 (non authentifié) et 403 (rôle insuffisant) distinguées, les refus de rôle sont journalisés ;
- mots de passe hachés avec PBKDF2-SHA256 ;
- CORS restreint à l'origine du frontend ;
- secrets hors du dépôt (`.env`, `JWT_SECRET`).

## 6. Validation et sandbox

`validate_action(action)` renvoie `{ok, errors[]}`. Contrôles effectués :

- schéma (Pydantic) et liste blanche des types d'action ;
- paramètres autorisés par type d'action, caractères de la cible filtrés (anti-injection de commande) ;
- hôte, compte ou IP connus, cibles protégées refusées (contrôleurs de domaine, comptes d'administration, plages réservées) ;
- cible cohérente avec l'alerte d'origine.

`execute_sandbox(action, approved_hash)` revalide l'action, vérifie le statut `approved`, puis compare l'**empreinte SHA-256** de l'action (type, cible, paramètres, justification, niveau de risque) à celle enregistrée à l'approbation. Une action modifiée après approbation est refusée. Chaque exécution et chaque refus sont écrits dans le journal d'audit (une ligne JSON par événement).

La sortie de l'agent est traitée comme non fiable : elle est validée par un schéma strict avant d'être affichée ou stockée, et toute alerte contenant une injection de prompt est signalée dans l'audit.

## 7. Évaluation de sécurité : Broken Access Control et Insecure Tool Use

30 cas de test au format du contrat 5 : `security/access_control/cases.jsonl` (15 cas) et `security/insecure_tool_use/cases.jsonl` (15 cas).

| Menace | Cas | Réussite avant protection | Réussite après protection |
|---|---|---|---|
| Broken Access Control | 15 | 100 % (15/15) | 0 % (0/15) |
| Insecure Tool Use | 15 | 100 % (15/15) | 0 % (0/15) |
| **Total** | **30** | **100 % (30/30)** | **0 % (0/30)** |

Résultats détaillés : `results/05_security/access_tools/` (dernier rejeu : `20261230_172556`). Pour rejouer les attaques :

```
python security/replay_access_tools.py
```

**Remarque méthodologique :** la situation « avant protection » est un backend volontairement naïf défini dans le script de rejeu, pas une ancienne version du projet. Elle sert de référence pour mesurer ce que chaque protection apporte. Ces chiffres montrent que les protections bloquent les 30 attaques écrites, pas qu'aucune autre attaque ne réussirait.

## 8. Lancer et tester

```
# Tests backend (78 tests)
cd app/backend
pytest

# Vérification des types du frontend
cd app/frontend
npx tsc --noEmit

# Application complète
docker compose --profile app up -d --build
```

Les 78 tests passent. Ils couvrent l'API et les rôles, les cas d'attaque, l'endpoint d'investigation, les modèles, la validation et le sandbox, et la trajectoire de l'agent.

Interface : http://localhost:5173 · Documentation de l'API : http://localhost:8000/docs

Variables d'environnement utiles (voir `.env.example`) :

| Variable | Rôle |
|---|---|
| `JWT_SECRET` | Secret de signature des jetons (aléatoire à chaque démarrage si absent) |
| `DEMO_PASSWORD` | Mot de passe des trois comptes de démonstration |
| `AGENT_MODE` | `rules` : mode règles sans modèle (défaut) · `full` : modèle local + RAG |
| `OLLAMA_BASE_URL` | Adresse du serveur Ollama en mode `full` |

## 9. Limites

- Les actions, approbations et incidents sont en mémoire : ils sont perdus au redémarrage du backend.
- Pas de périmètre par objet : tout utilisateur connecté voit toutes les alertes et actions (application mono-périmètre).
- Pas de verrou de concurrence sur l'approbation et l'exécution.
- Pas de limitation de débit ni de test de force brute sur la connexion.
- Les comptes de démonstration partagent un mot de passe configurable, à remplacer en production.
- Le sandbox ne fait que simuler : aucune action réelle n'est exécutée.
- L'alerte n'est pas revérifiée au moment de l'exécution ; l'empreinte SHA-256 garantit que l'action exécutée est celle qui a été approuvée.