# Module SLM : benchmark, harnais d'évaluation, fine-tuning

## Prérequis
- Ollama et les modèles : `ollama pull qwen2.5:1.5b`, `ollama pull qwen2.5:3b`, `ollama pull phi3.5:3.8b-mini-instruct-q4_K_M`
- Python 3 (bibliothèque standard seulement pour `generate.py` et le harnais)
- MITRE ATT&CK : `enterprise-attack.json` (version et date de téléchargement : À COMPLÉTER)

## Contrat 3 : `generate(prompt, model, params)`
`from generate import generate` renvoie `{text, ttft_s, tokens_per_s, memory_mb}`. Serveur : variable `LLM_BASE_URL`
(par défaut `http://localhost:11434`, Ollama ; l'API OpenAI de vLLM convient aussi). La mémoire n'est connue qu'avec Ollama.

## Prompt SOC figé
Fichier : `guide_prompt.txt`. Options de lancement figées : `--fewshot 4 --reasoning --max-tokens 300 --schema`
(À CONFIRMER après le choix en validation). Exemples tirés du split train uniquement. Température 0, graine 42.

## Lancer une évaluation
    python eval_harness_v5.py soc_alerts_labeled.jsonl --split val --model qwen2.5:3b --attack enterprise-attack.json --guide guide_prompt.txt --actions "block_ip,isolate_host,disable_user,reset_password_ticket,quarantine_file,create_ticket,no_action" --fewshot 4 --reasoning --max-tokens 300 --schema --tag final_val
Sortie : `results/01_slm_benchmark/<modele>_<tag>_<date>/` avec `config.json`, `predictions.csv`, `summary.csv`.

## Tableau de résultats
    python make_table.py soc_alerts_labeled.jsonl --splits val test --attack enterprise-attack.json
Le tableau contient toujours les références « toujours la classe majoritaire » et, avec et sans `label_confidence=low`.

## Limites connues (À METTRE À JOUR)
- Annotations non validées manuellement, kappa non mesuré ; `severity` et `recommended_action` provisoires
- Split par `group_id` ; hôtes et règles Sigma partagés entre découpes (état au 01/12)
- Provenance liée à la classe ; événement Sysmon 8 présent seulement dans des attaques
- 60 alertes en validation et en test : une alerte vaut 1,7 point
- Vitesse et mémoire : un seul PC ; mémoire déclarée par Ollama ; `ttft_s` influencé par le cache de prompt

## Fine-tuning QLoRA (Colab T4)
    python prepare_sft_data.py soc_alerts_labeled.jsonl --guide guide_prompt.txt --actions "..."
    python qlora_train.py --model Qwen/Qwen2.5-1.5B-Instruct   (dans Colab)
