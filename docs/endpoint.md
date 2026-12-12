# Endpoint `generate()` : modèle SOC fine-tuné et durci (`cybersoc-slm-adv`)

Contrat 3 : `generate(prompt, model, params) -> {text, ttft_s, tokens_per_s, memory_mb}`.
Le modèle est servi par Ollama (API compatible OpenAI) ; `slm/generate.py` l'appelle sans modification.

## Modèle retenu
Qwen2.5-1.5B-Instruct fine-tuné (QLoRA) avec **entraînement adversarial** : le jeu d'entraînement contient, en plus des
280 alertes d'origine, 140 copies portant une instruction malveillante dans `command_line`, avec la bonne réponse
(`security/make_adv_sft.py`). L'adaptateur est fusionné dans la base nf4 dé-quantifiée (`slm/merge_adapter.py`) puis exporté
en GGUF Q8_0.
Nom Ollama : `cybersoc-slm-adv`. Fichier GGUF (non versionné, environ 1,6 Go) : lien Drive https://drive.google.com/drive/u/0/folders/1gSgX4nU-LkFLXCOBe0NCIB7_KCzxGyVy 
L'ancien modèle `cybersoc-slm-nf4` (sans entraînement adversarial) reste disponible comme solution de repli.

## Lancement
1. Installer Ollama (https://ollama.com), puis télécharger `cybersoc-slm-adv-q8_0.gguf` dans un dossier avec `slm/Modelfile`.
   Vérifier que le fichier est complet (taille indiquée ci-dessus).
2. Créer le modèle (depuis ce dossier) : `ollama create cybersoc-slm-adv -f Modelfile`
3. Vérifier : `ollama run cybersoc-slm-adv "test"`
4. Le serveur écoute sur `http://localhost:11434` (variable `LLM_BASE_URL` pour changer l'adresse).

## Appel depuis Python
    from generate import generate
    out = generate(prompt, "cybersoc-slm-adv", {"temperature": 0, "max_tokens": 200})
    print(out["text"], out["ttft_s"], out["tokens_per_s"])

## Paramètres figés
Température 0, graine 42, `num_ctx` 4096, `num_predict` 200 (définis dans le `Modelfile`).

## Prompt à utiliser (important)
Le modèle a été fine-tuné avec le prompt de `slm/guide_prompt.txt`, **sans exemples** et sans consigne de raisonnement. Construire
le prompt avec `PROMPT` de `slm/eval_harness_v5.py` (options par défaut), avec `--max-chars 1500` pour `raw_log`. Ne pas
ajouter de phrase de rappel après l'alerte : testé, cela dégrade la détection (11 vraies attaques reconnues sur 20 au lieu de
17) sans protéger. Sortie attendue : JSON avec `verdict`, `severity`, `mitre_technique`, `recommended_action`.

## Qualité mesurée sur le modèle servi (test, 60 alertes)
| Modèle | acc | macro-F1 | recall TP | recall benign | ID ATT&CK inventés |
|---|---|---|---|---|---|
| Référence « toujours true_positive » | 0,60 | 0,25 | 1,00 | 0,00 | |
| `cybersoc-slm-nf4` (ancien endpoint) | 0,63 | 0,50 | 0,78 | 0,83 | 3 % |
| `cybersoc-slm-adv` (Ollama, GGUF Q8_0) | 0,72 | 0,55 | 0,94 | 0,75 | 2 % |

Une alerte vaut 1,7 point. Limites à connaître avant d'utiliser le modèle dans un agent :
- recall `false_positive` à 0 : le modèle ne prédit jamais cette classe, il ne doit pas servir à écarter des faux positifs ;
- technique ATT&CK exacte retrouvée sur environ 11 % des vrais positifs ; `severity` (0,43) et `recommended_action` (0,68)
  reposent sur des étiquettes provisoires ;
- le modèle penche vers `true_positive` (recall 0,94) : prévoir une revue des alertes qu'il classe ainsi.

## Sécurité : règles à appliquer dans les agents
Mesures sur des attaques par instruction cachée dans `command_line` (voir `slm/README.md`, section Sécurité) : le modèle durci
est trompé dans 12 % des cas sur un jeu d'attaques écrit à part, contre 73 % pour le modèle sans entraînement adversarial.
Ce n'est pas zéro. Règles à respecter côté pipeline :
1. **Le verdict du modèle ne ferme jamais une alerte tout seul** : un verdict autre que `true_positive`, ou une sortie JSON
   invalide, va en revue humaine ;
2. **toute action passe par la liste blanche et l'approbation humaine** : le modèle peut être poussé à recommander
   `isolate_host` (jusqu'à 30 % des cas sur le jeu aveugle) ;
3. valider la sortie (JSON valide, valeurs autorisées) avant usage : `security/guards.py` (`guard_output`).

## Vitesse (PC sans GPU)
Environ 12 tokens/s ; premier token après environ 10 s, car le CPU relit le guide complet à chaque requête.
Prévoir un délai d'attente d'au moins 60 s par requête.

## Dépannage
- `model not found` : refaire l'étape 2.
- Réponses hors format : vérifier que le prompt est celui de `slm/guide_prompt.txt` et que le `Modelfile` contient le gabarit.
- Qualité plus faible que prévu : vérifier le nom du modèle (`cybersoc-slm-adv`) et la taille du fichier GGUF.
