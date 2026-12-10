# Endpoint `generate()` : modèle SOC fine-tuné (`cybersoc-slm-nf4`)

Contrat 3 : `generate(prompt, model, params) -> {text, ttft_s, tokens_per_s, memory_mb}`.
Le modèle est servi par Ollama (API compatible OpenAI) ; `slm/generate.py` l'appelle sans modification.

## Modèle retenu
Qwen2.5-1.5B-Instruct fine-tuné (QLoRA). L'adaptateur est fusionné dans la base quantifiée nf4 puis dé-quantifiée en FP16
(`slm/merge_adapter.py`), et exporté en GGUF Q8_0.
Nom Ollama : `cybersoc-slm-nf4`. Fichier GGUF (non versionné, 1 646 572 704 octets environ) : lien Drive À COMPLÉTER.

Pourquoi cette fusion : l'adaptateur a été entraîné sur une base 4 bits. Fusionné dans une base FP16, le modèle servi perdait
en qualité (macro-F1 0,37 contre 0,49). Fusionné dans la base nf4 dé-quantifiée, il retrouve 0,50.

## Lancement
1. Installer Ollama (https://ollama.com), puis télécharger `cybersoc-slm-nf4-q8_0.gguf` dans un dossier avec `slm/Modelfile`.
   Vérifier que le fichier est complet (taille indiquée ci-dessus).
2. Créer le modèle (depuis ce dossier) : `ollama create cybersoc-slm-nf4 -f Modelfile`
3. Vérifier : `ollama run cybersoc-slm-nf4 "test"`
4. Le serveur écoute sur `http://localhost:11434` (variable `LLM_BASE_URL` pour changer l'adresse).

## Appel depuis Python
    from generate import generate
    out = generate(prompt, "cybersoc-slm-nf4", {"temperature": 0, "max_tokens": 200})
    print(out["text"], out["ttft_s"], out["tokens_per_s"])

## Paramètres figés
Température 0, graine 42, `num_ctx` 4096, `num_predict` 200 (définis dans le `Modelfile`).

## Prompt à utiliser (important)
Le modèle a été fine-tuné avec le prompt de `slm/guide_prompt.txt`, **sans exemples** et sans consigne de raisonnement. Construire
le prompt avec `PROMPT` de `slm/eval_harness_v5.py` (options par défaut : pas de `--fewshot`, pas de `--reasoning`), avec
`--max-chars 1500` pour la partie `raw_log`. Un autre prompt dégrade la qualité. Sortie attendue : JSON avec `verdict`,
`severity`, `mitre_technique`, `recommended_action`.

## Qualité mesurée sur le modèle servi (test, 60 alertes)
| Modèle | acc | macro-F1 | recall TP | recall benign | ID ATT&CK inventés |
|---|---|---|---|---|---|
| Référence « toujours true_positive » | 0,60 | 0,25 | 1,00 | 0,00 | |
| `cybersoc-slm-nf4` (Ollama, GGUF Q8_0) | 0,63 | 0,50 | 0,78 | 0,83 | 3 % |

Une alerte vaut 1,7 point. Limites à connaître avant d'utiliser le modèle dans un agent :
- recall `false_positive` à 0 : le modèle ne prédit jamais cette classe, il ne doit pas servir à écarter des faux positifs ;
- technique ATT&CK exacte retrouvée sur environ 3 % des vrais positifs (parente : 8 %) ;
- `severity` (exactitude 0,45) et `recommended_action` (0,67) reposent sur des étiquettes provisoires.
Détails et protocole : `slm/README.md`.

## Vitesse (PC sans GPU)
Environ 10 tokens/s ; premier token après environ 10 s, car le CPU relit le guide complet à chaque requête.
Prévoir un délai d'attente d'au moins 60 s par requête.

## Dépannage
- `model not found` : refaire l'étape 2.
- Réponses hors format : vérifier que le prompt est celui de `slm/guide_prompt.txt` et que le `Modelfile` contient le gabarit.
- Qualité plus faible que prévu : vérifier le nom du modèle (`cybersoc-slm-nf4`) et la taille du fichier GGUF.
