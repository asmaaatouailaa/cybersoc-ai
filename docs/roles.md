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
## Actions (contrat 4), mise à jour semaine 3

Format : {action_id, type, target, params, justification, risk_level, status}
risk_level : low / medium / high / critical. target est facultative pour create_ticket et no_action.

| Type | Exécutable | Cible | Paramètres autorisés | Règles |
|---|---|---|---|---|
| block_ip | oui (sandbox) | IP externe de l'alerte (src_ip ou dst_ip) | ip (= cible), duration_min (1 à 1440) | IP privée, loopback, réservée ou protégée refusée |
| isolate_host | oui (sandbox) | host de l'alerte, connu de l'inventaire | host (= cible) | contrôleur de domaine et passerelle refusés |
| disable_account | oui (sandbox) | user de l'alerte, connu de l'inventaire | user (= cible) | comptes administrateur refusés (alias accepté : disable_user) |
| reset_password_ticket | non (recommandation) | user de l'alerte | user (= cible) | |
| quarantine_file | non (recommandation) | chemin de fichier présent dans process, command_line ou raw_log | aucun | caractères de shell et ".." refusés |
| create_ticket | non (recommandation) | facultative | alert_id, summary, severity | |
| no_action | non (recommandation) | facultative | aucun | |

Les recommandations passent par la validation et l'approbation, mais execute_sandbox() les refuse toujours.
La cible doit apparaître dans l'alerte : une cible choisie par le modèle mais absente de l'alerte est refusée.

## Actions proposées par l'agent
Elles sont stockées sous `INC-xxxx.<action_id>` (l'agent numérote par alerte : deux investigations de la même alerte donneraient les mêmes identifiants). `resume_investigation` reçoit les identifiants d'origine. Une alerte qui contient une injection de prompt ne reçoit aucune action automatique.