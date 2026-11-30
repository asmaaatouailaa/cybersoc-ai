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