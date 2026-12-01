# Rôles et permissions

| Action | Analyste | Approbateur | Administrateur |
|---|---|---|---|
| Voir alertes, investigation, KG | oui | oui | oui |
| Lancer une investigation | oui | oui | oui |
| Voir le journal d'audit | oui (lecture) | oui | oui |
| Approuver ou rejeter une action | non | oui | oui |
| Modifier la liste blanche, gérer les utilisateurs | non | non | oui |

## Liste blanche des actions
isolate_host, block_ip, disable_account

## Contrat 4 : action
{action_id, type, target, params, justification, risk_level, status}
status : proposed / validated / rejected / approved / executed

Fonctions fournies par Boutaina (app/backend/response/) :
- validate_action(action) -> {ok, errors[]}
- execute_sandbox(action) -> {status, log}

## Contrôles implémentés (semaine 2)

Authentification par jeton JWT (expiration 30 min). Le rôle est vérifié côté serveur sur chaque route.

| Route | Analyste | Approbateur | Administrateur |
|---|---|---|---|
| GET alertes, KG, investigations, actions, audit | oui | oui | oui |
| POST validate | oui | oui | oui |
| POST approve, reject, execute | non | oui | oui |

Flux d'une action : proposed → validated → approved → executed (ou rejected).

validate_action : schéma, liste blanche, caractères autorisés dans la cible, paramètres autorisés, hôte ou compte connu, refus des cibles protégées.
execute_sandbox : revalidation, statut approved obligatoire, simulation uniquement (aucune action réelle), chaque exécution ou refus écrit dans le journal d'audit.