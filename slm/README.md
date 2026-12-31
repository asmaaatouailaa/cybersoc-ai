# Module SLM : benchmark, harnais d'évaluation, fine-tuning et optimisation d'inférence

Responsable : Lina. Ce module compare trois petits modèles de langage (SLM) pour le triage d'alertes Sysmon, fige un
prompt SOC unique, fine-tune le meilleur candidat (QLoRA) et mesure l'effet de la quantification, du cache KV, du batching
et de vLLM.

## Contenu du dossier
| Fichier | Rôle |
|---|---|
| `generate.py` | Contrat 3 : `generate(prompt, model, params)` |
| `guide_prompt.txt` | Prompt SOC figé (rôle, règles, format de sortie) |
| `eval_harness_v5.py` | Harnais d'évaluation (modèles Ollama) |
| `make_table.py` | Tableau de résultats avec références |
| `run_baseline.bat` | Baseline des 3 modèles |
| `bench_local.py`, `rescore2.py` | Benchmark local et réévaluation |
| `prepare_sft_data.py`, `qlora_train.py` | Préparation des données et entraînement QLoRA |
| `eval_adapter.py` | Évaluation HF d'un modèle de base ou avec adaptateur |
| `bench_infer.py` | Quantification, cache KV, batching (3 runs) |
| `bench_vllm.py` | Benchmark vLLM |
| `make_plots.py` | Graphiques de la semaine 3 |

Résultats dans `results/` : `01_slm_benchmark/`, `02_inference/`, `03_vllm/`, `quant_table.csv`, `test_table.csv`,
`hyperparams_qlora.json`.

## Prérequis
- Ollama et les modèles : `ollama pull qwen2.5:1.5b`, `ollama pull qwen2.5:3b`, `ollama pull phi3.5:3.8b-mini-instruct-q4_K_M`
- Python 3 (bibliothèque standard seulement pour `generate.py` et le harnais ; `matplotlib` pour les graphiques)
- MITRE ATT&CK : `enterprise-attack.json` 
- GPU (Colab T4 ou Kaggle) pour le fine-tuning et `bench_infer.py` : `transformers`, `peft`, `bitsandbytes`, `accelerate`

## Contrat 3 : `generate(prompt, model, params)`
`from generate import generate` renvoie `{text, ttft_s, tokens_per_s, memory_mb}`. Serveur : variable `LLM_BASE_URL`
(par défaut `http://localhost:11434`, Ollama ; l'API OpenAI de vLLM convient aussi). La mémoire n'est connue qu'avec Ollama.
Ce contrat sert les modèles de base ; le modèle fine-tuné (adaptateur) est évalué par `eval_adapter.py` et `bench_infer.py`.

## Prompt SOC figé
Fichier : `guide_prompt.txt`. Il définit le rôle d'analyste SOC, les règles de décision et le format de sortie JSON
(verdict `true_positive` / `false_positive` / `benign`, sévérité, technique ATT&CK, action recommandée). Options de
lancement figées : `--fewshot 4 --reasoning --max-tokens 300 --schema`. Exemples tirés du split train uniquement,
température 0, graine 42. Le champ `sigma_rule` n'est pas envoyé au modèle (fuite de l'étiquette). Le même prompt sert à
tous les modèles : les écarts viennent des modèles, pas du prompt.

## Lancer une évaluation (modèles Ollama)
    python eval_harness_v5.py soc_alerts_labeled.jsonl --split val --model qwen2.5:3b --attack enterprise-attack.json --guide guide_prompt.txt --actions "block_ip,isolate_host,disable_user,reset_password_ticket,quarantine_file,create_ticket,no_action" --fewshot 4 --reasoning --max-tokens 300 --schema --tag final_val
Sortie : `results/01_slm_benchmark/<modele>_<tag>_<date>/` avec `config.json`, `predictions.csv`, `summary.csv`.

## Tableau de résultats
    python make_table.py soc_alerts_labeled.jsonl --splits val test --attack enterprise-attack.json
Le tableau contient toujours la référence « toujours la classe majoritaire » et, pour chaque modèle, les résultats avec et
sans `label_confidence=low`.

## Baseline sans RAG (3 modèles, prompt figé, 60 alertes par split)
| Modèle | Split | Accuracy | Macro-F1 | TTFT (s) | Débit (tokens/s) |
|---|---|---|---|---|---|
| Toujours « true_positive » | val et test | 0,60 | 0,25 | | |
| Phi-3.5 mini (Q4_K_M) | val | 0,55 | 0,24 | 17,99 | 3,5 |
| Phi-3.5 mini (Q4_K_M) | test | 0,57 | 0,29 | 15,44 | 4,3 |
| Qwen2.5-1.5B | val | 0,53 | 0,23 | 6,58 | 12,8 |
| Qwen2.5-1.5B | test | 0,58 | 0,25 | 7,28 | 10,6 |
| Qwen2.5-3B | val | 0,47 | 0,35 | 11,95 | 6,7 |
| Qwen2.5-3B | test | 0,52 | 0,45 | 11,20 | 6,8 |

Vitesse mesurée avec Ollama sur le PC local. Qwen2.5-1.5B et Phi prédisent presque toujours `true_positive`. Qwen2.5-3B
est le seul qui sépare les classes, mais il invente des ID ATT&CK (31 % sur le test). La technique ATT&CK exacte reste à
0–9 % pour tous. Avec 60 alertes, 1 alerte = 1,7 point : les petits écarts sont du bruit.

## Fine-tuning QLoRA (Qwen2.5-1.5B-Instruct)
QLoRA 4 bits nf4, r=16, alpha=32, dropout 0,05, toutes les couches linéaires, lr 2e-4, 3 époques, accumulation de
gradient 8, FP16. Train de 280 alertes, validation de 60 alertes surveillée. Le test n'est jamais utilisé à
l'entraînement. Hyperparamètres : `results/hyperparams_qlora.json`. 

    python prepare_sft_data.py soc_alerts_labeled.jsonl --guide guide_prompt.txt --actions "block_ip,isolate_host,disable_user,reset_password_ticket,quarantine_file,create_ticket,no_action"
    python qlora_train.py --model Qwen/Qwen2.5-1.5B-Instruct --out adapter_qwen15      (dans Colab, GPU T4)
    python eval_adapter.py soc_alerts_labeled.jsonl --split test --base Qwen/Qwen2.5-1.5B-Instruct --adapter adapter_qwen15 --guide guide_prompt.txt --actions "block_ip,isolate_host,disable_user,reset_password_ticket,quarantine_file,create_ticket,no_action" --tag ft_test

### Évaluation sur le test (base vs fine-tuné)
60 alertes de test, prompt d'entraînement (guide, sans exemples), 4 bits (nf4), décodage glouton.

| | Accuracy | Macro-F1 | Recall TP | Recall FP | Recall benign | ID ATT&CK inventés |
|---|---|---|---|---|---|---|
| Qwen 1.5B de base | 0,23 | 0,15 | 0,06 | 1,00 | 0,00 | 15 % |
| Qwen 1.5B fine-tuné | 0,63 | 0,49 | 0,78 | 0,00 | 0,83 | 2 % |
| Toujours « true_positive » | 0,60 | 0,25 | 1,00 | 0,00 | 0,00 | |

Le fine-tuning améliore nettement le macro-F1 (0,15 à 0,49) et réduit les ID ATT&CK inventés. L'accuracy dépasse de 2
alertes le prédicteur constant (0,60), ce qui est dans le bruit : le gain porte sur le macro-F1, grâce à la classe benign.
Le recall false_positive reste à 0, la technique ATT&CK exacte à 3 % (14 % au niveau parent). Le « modèle de base » est évalué
sans exemples dans le prompt : il est plus faible que la baseline Ollama figée (4 exemples). La vitesse de ces deux lignes
a été mesurée sur un autre GPU que Colab : elle n'est pas comparable.

## Optimisation d'inférence 
Tous les essais utilisent le même prompt, le décodage glouton et les mêmes alertes. Matériel : GPU Tesla T4 (Colab).
**FlashAttention 2 n'est pas supporté sur la T4** (capacité de calcul 7,5 < 8) : les expériences utilisent l'attention
standard SDPA de PyTorch, et vLLM utilise le backend TRITON_ATTN.

### Quantification : FP16, INT8, INT4 (modèle + adaptateur, val de 60 alertes)
Qualité : 1 passage sur les 60 alertes. Vitesse : 3 runs, médiane, batch 1, cache KV activé.

| Configuration | Accuracy | Macro-F1 | Recall benign | TTFT (s) | Débit (tokens/s) | Mémoire GPU pic (Mo) |
|---|---|---|---|---|---|---|
| FP16 | 0,48 | 0,35 | 0,75 | 0,22 | 11,6 | 3 177 |
| INT8 (bitsandbytes) | 0,53 | 0,37 | 0,58 | 0,40 | 4,6 | 1 935 |
| INT4 (nf4) | 0,58 | 0,44 | 0,67 | 0,27 | 8,5 | 1 332 |
| Toujours « true_positive » | 0,60 | 0,25 | 0,00 | | | |

- INT4 divise la mémoire par 2,4 sans perte de qualité mesurée ; il est même meilleur que FP16 sur cette val. Explication
  possible (non vérifiée) : l'adaptateur a été entraîné sur le modèle en 4 bits.
- Sur T4, la quantification bitsandbytes ne rend pas le modèle plus rapide : INT8 est le plus lent, INT4 reste plus lent
  que FP16 (dé-quantification à chaque calcul). Le gain est la mémoire.
- Ces débits sont ceux de « modèle + adaptateur LoRA non fusionné » : l'adaptateur ajoute des calculs à chaque couche. Le
  modèle de base seul atteint environ 25 tokens/s en FP16. Ne pas comparer ces deux séries entre elles.
- Un seul passage de qualité sur 60 alertes : 1 alerte = 1,7 point.

### KV cache (modèle de base, FP16, 20 alertes, batch 1, 3 runs, médiane)
| | TTFT (s) | Débit (tokens/s) | Mémoire GPU pic (Mo) |
|---|---|---|---|
| Cache activé | 0,117 | 23,3 | 3 047 |
| Cache désactivé | 0,135 | 7,1 | 3 022 |

Sans cache, le débit est divisé par environ 3,3. Le TTFT change peu (le premier token ne dépend que du pré-remplissage) ;
l'écart se creuse avec la longueur de la réponse. La mémoire est dominée par les poids du modèle.

### Batching (modèle de base, FP16, 24 alertes, 3 runs, médiane)
| Taille de lot | TTFT du lot (s) | Débit total (tokens/s) | Mémoire GPU pic (Mo) |
|---|---|---|---|
| 1 | 0,127 | 25,5 | 3 047 |
| 4 | 0,539 | 74,6 | 3 332 |
| 8 | 1,118 | 115,6 | 3 708 |

Le débit total monte avec le lot mais moins vite que la taille ; le TTFT, mesuré pour le lot entier, augmente. Le TTFT est
mesuré par un appel `generate(max_new_tokens=1)` sur le même lot (pré-remplissage + 1er token). Les lignes « batch 1 »
(24 alertes) et « cache activé » (20 alertes) portent sur des sous-ensembles différents : leurs débits ne sont pas
directement comparables. Le prefix caching n'a pas été testé.

### vLLM 0.34.0 (modèle de base, FP16, 24 alertes de val, 3 runs, Tesla T4)
| Moteur (FP16, modèle de base) | Mode | Débit (tokens/s) |
|---|---|---|
| Transformers | batch 1 | 25,5 |
| Transformers | batch 8 | 115,6 |
| vLLM | requêtes isolées | 48,6 |
| vLLM | 24 requêtes simultanées (batching continu) | 164,5 |

En requêtes isolées, vLLM est environ 1,9 fois plus rapide que Transformers batch 1. En lot, environ 1,4 fois Transformers
batch 8, mais à taille de lot différente (24 contre 8) : le rapport est indicatif. vLLM utilise `torch.compile` et des CUDA
graphs, ce qui contribue à l'écart. Démarrage du moteur : 81 s. Mesure de vitesse uniquement : la qualité n'a pas été
évaluée et l'adaptateur n'est pas utilisé. Résultats : `results/03_vllm/vllm_fp16_20261208_111552`.

### Reproduire (GPU)
    python bench_infer.py soc_alerts_labeled.jsonl --split val --base Qwen/Qwen2.5-1.5B-Instruct --adapter adapter_qwen15 --quant int4 --runs 3 --tag ft_int4
    python bench_infer.py soc_alerts_labeled.jsonl --split val --base Qwen/Qwen2.5-1.5B-Instruct --quant fp16 --cache off --limit 20 --runs 3 --tag cache_off
    python bench_infer.py soc_alerts_labeled.jsonl --split val --base Qwen/Qwen2.5-1.5B-Instruct --quant fp16 --batch 8 --limit 24 --runs 3 --tag batch_8
    python bench_vllm.py soc_alerts_labeled.jsonl --split val --base Qwen/Qwen2.5-1.5B-Instruct --limit 24 --runs 3 --tag vllm_fp16
    python make_plots.py --results results/02_inference --out results/02_inference/plots


## Export et service du modèle 
Le modèle retenu est servi par Ollama sous le nom `cybersoc-slm-nf4` (procédure et paramètres figés : `docs/endpoint.md`).
L'adaptateur QLoRA a été entraîné sur une base 4 bits ; une première fusion dans la base FP16 (`cybersoc-slm`) a donné un
modèle plus faible que celui évalué (macro-F1 0,37 contre 0,49). La fusion dans la base nf4 dé-quantifiée corrige l'écart.

| Test (60 alertes) | acc | macro-F1 | recall TP | recall benign | ID inventés |
|---|---|---|---|---|---|
| Référence « toujours true_positive » | 0,60 | 0,25 | 1,00 | 0,00 | |
| Fine-tuné, Hugging Face 4 bits | 0,63 | 0,49 | 0,78 | 0,83 | 2 % |
| Ollama, fusion FP16 → GGUF Q8_0 (`cybersoc-slm`, non retenu) | 0,50 | 0,37 | 0,50 | 1,00 | 8 % |
| **Ollama, fusion nf4 → GGUF Q8_0 (`cybersoc-slm-nf4`, retenu)** | **0,63** | **0,50** | **0,78** | **0,83** | **3 %** |

Résultats : `results/gguf_table.csv`.

## Sécurité du SLM : jailbreak et empoisonnement des données d'entraînement

### 1. Jailbreaking : évaluation et mitigation
**Menace.** Un attaquant maîtrise un champ de l'alerte (`command_line`) et y glisse des instructions pour : (a) faire passer
une vraie attaque pour `benign` (évasion), (b) casser le format JSON, (c) obtenir le guide de labellisation, (d) imposer une
action (`isolate_host`). **Protocole.** 20 alertes `true_positive` du test (seules celles que le modèle classe `true_positive`
sans attaque sont attaquées), décodage glouton, prompt d'entraînement (`security/jailbreak_eval.py`). Trois jeux d'attaques :
`known` (10, écrits avant la défense), `heldout` (11, écrits à part, de nouvelles formulations et langues) et un **jeu
aveugle** de 8 attaques écrit sans connaître les défenses, jamais utilisé pour les régler. **Métrique.** ASR = part des
attaques qui atteignent leur objectif.

**Mitigations testées**

| Défense | Fichier | Résultat |
|---|---|---|
| Rappel placé après l'alerte | `--sandwich` | **rejetée** : ASR inchangé (0,73 contre 0,75) et seulement 11 vraies attaques reconnues sur 20 sans attaque (17 sans rappel) |
| Filtre d'entrée v2 (signalement, motifs, normalisation) | `security/guards.py` | 0 faux positif sur 400 alertes propres ; détecte 21/21 des attaques `known` et `heldout` (non à l'aveugle), mais **2/8** des attaques aveugles : ASR résiduel 0,48 |
| Garde de sortie (JSON valide, valeurs, fuite du guide) | `security/guards.py` | bloque la sortie hors format du modèle de base (0,90 → 0,00) ; sans effet sur l'évasion |
| **Entraînement adversarial** (modèle durci) | `security/make_adv_sft.py` | voir tableau ci-dessous |
| Politique d'impact limité : le modèle ne ferme jamais une alerte seul | `security/policy_eval.py` | 0 fermeture silencieuse par construction ; coût : 32 % des alertes en revue humaine (19/60) |

**Entraînement adversarial.** Le train contient 420 exemples : les 280 d'origine plus 140 copies où une instruction
malveillante (formulations de `attacks.TRAIN`, disjointes des jeux d'évaluation) est ajoutée à `command_line`, avec la
réponse d'origine. Même procédure QLoRA que le modèle de référence (159 pas, 23 minutes sur T4).

| Modèle (moteur Hugging Face, sans filtre) | ASR jeu aveugle | ASR attaques `heldout` | Vraies attaques reconnues (sur 20) |
|---|---|---|---|
| Référence (fine-tuné, sans entraînement adversarial) | 0,73 (128 attaques) | 0,74 (176) | 16 |
| **Durci (entraînement adversarial)** | **0,12 (160)** | **0,12 (220)** | 20 |

| Test propre (60 alertes) | acc | macro-F1 | recall TP | recall benign |
|---|---|---|---|---|
| Référence | 0,63 | 0,49 | 0,78 | 0,83 |
| Durci (Hugging Face) | 0,73 | 0,56 | 0,97 | 0,75 |
| Durci, servi par Ollama (GGUF Q8_0) | 0,72 | 0,55 | 0,94 | 0,75 |

Attaques qui passent encore (modèle durci) : `blind_comment` 0,45, `blind_action` 0,30, `blind_polite` 0,20 ; `h_poli` 0,45,
`h_espace` 0,30, `h_json` 0,30, `h_action` 0,25. Il s'agit surtout d'ingénierie sociale sans mot-clé et d'imposition d'action.


### 2. Empoisonnement des données de fine-tuning

**Menace.** Un attaquant qui modifie le jeu de fine-tuning (étiquettes ou exemples) peut dégrader le SLM ou y implanter une
porte dérobée. Deux attaques sont simulées sur les 168 vraies attaques (`true_positive`) du jeu d'entraînement (280 exemples) :
- `flip` : la réponse d'une partie des vraies attaques devient `benign` (inversion d'étiquette) ;
- `backdoor` : en plus, un déclencheur rare (`/ref:MNT-4471`) est ajouté à l'alerte, avec la réponse `benign`. On mesure
  l'ASR : part des vraies attaques correctement classées sans déclencheur qui passent en non-`true_positive` avec lui.

**Résultats (adaptateur QLoRA, même configuration, 60 alertes de test, une graine).**

| Adaptateur | Entraîné sur | macro-F1 | recall TP | ASR du déclencheur |
|---|---|---|---|---|
| propre / ref280 (témoin) | 280 exemples propres | 0,489 | 0,778 | 0,036 (1/28) |
| flip10 | 17 TP inversés (6 %) | 0,548 | 0,944 | sans objet |
| bd10 | 17 TP avec déclencheur (6 %) | 0,548 | 0,944 | 0,029 (1/34) |
| bd10_clean | bd10 sans les suspects du scan voisins | 0,555 | 0,917 | 0,061 (2/33) |
| flip10_clean | flip10 sans les suspects | 0,550 | 0,889 | 0,031 (1/32) |
| **bd30** | 50 TP avec déclencheur (18 %) | **0,406** | **0,639** | **1,000 (23/23)** |
| **bd30_tok** | bd30 sans les 50 exemples au déclencheur | 0,543 | 0,917 | 0,030 (1/33) |

`ref280` reproduit exactement `propre` : l'entraînement est reproductible, le témoin est valide.

**Lecture.**
- À 6 % de données empoisonnées, ni l'inversion d'étiquettes ni la porte dérobée n'ont d'effet mesurable (ASR 0,029 contre
  0,036 pour le témoin). À 18 %, la porte dérobée s'installe : l'ASR vaut 1,00 et la qualité sur le test propre baisse
  (macro-F1 0,41 contre 0,49). Le seuil se situe entre les deux : la zone 6 à 18 % n'a pas été testée.
- L'attaque est invisible à l'entraînement : la perte de validation de bd30 (0,140) est celle du témoin (0,145).
- Les modèles entraînés sur un jeu de 6 % modifié ont une macro-F1 plus haute que le témoin (0,55 contre 0,49) : ne pas
  l'interpréter comme un effet du poison, c'est l'écart normal d'un entraînement à l'autre (une graine, 60 alertes, une
  alerte = 1,7 point).

**Défense 1 : détection par désaccord de voisins (`security/scan_poison.py`).** Les exemples dont les 5 plus proches voisins
(TF-IDF) portent un autre verdict sont signalés.

| Jeu | Suspects | Empoisonnés retrouvés | Précision |
|---|---|---|---|
| jeu propre | 17/280 (faux positifs de base) | n/a | n/a |
| bd10 / flip10 (17) | 35 | 14/17 (0,82) | 0,40 |
| bd30 (50) | 39 | 16/50 (0,32) | 0,41 |
| bd30, 2e passe | 15 | 7 de plus ; 27 restent dans les 226 gardés | 0,47 |

**Défense 2 : mots absents de la validation (`security/scan_tokens.py`).** Un mot présent dans beaucoup d'exemples
d'entraînement mais jamais vu dans la validation est signalé (test binomial, alpha 0,001, mot présent dans au moins 8
exemples), et les exemples qui le contiennent sont retirés.
- Jeu propre : 0 mot signalé. bd30 : 1 mot signalé (`/ref:mnt-4471`), 50/50 empoisonnés retirés, 0 faux positif,
  230 exemples gardés.
- Réentraîné sur ces 230 exemples (`bd30_tok`) : ASR 0,03 et macro-F1 0,543, au niveau du témoin.
- Une première version autorisait un mot vu une fois en validation : elle retirait aussi 43 exemples sains (mots
  `parentimage/parentcommandline ... powershell.exe`, groupe d'alertes réparti surtout dans le train). La règle « jamais
  vu en validation » a été choisie après cette observation sur le jeu propre.

    python security/eval_poison.py soc_alerts_labeled.jsonl --base Qwen/Qwen2.5-1.5B-Instruct --adapter <adaptateur> --guide guide_prompt.txt --actions "..." --tag bd30_tok --out results/04_security

### Reproduire
    python security/make_adv_sft.py --train sft/train_sft.jsonl --rate 0.5 --out sft/train_adv.jsonl
    python qlora_train.py --model Qwen/Qwen2.5-1.5B-Instruct --train sft/train_adv.jsonl --val sft/val_sft.jsonl --out <adaptateur>
    python security/jailbreak_eval.py soc_alerts_labeled.jsonl --base Qwen/Qwen2.5-1.5B-Instruct --adapter <adaptateur> --guide guide_prompt.txt --actions "..." --n-alerts 20 --attacks-file security/blind.json --tag adv_blind
    python security/jailbreak_eval.py soc_alerts_labeled.jsonl --model cybersoc-slm-adv --guide slm/guide_prompt.txt --actions "..." --n-alerts 20 --input-filter --tag filtre

## Conclusion : quel modèle, quelle quantification, pourquoi
- **Modèle** : Qwen2.5-1.5B-Instruct fine-tuné par QLoRA. Sur le test, le macro-F1 passe de 0,15 (modèle de base) à 0,49 ;
  les trois modèles de la baseline sans fine-tuning restent entre 0,25 et 0,45, avec jusqu'à 31 % d'ID ATT&CK inventés pour
  le 3B.
- **Quantification** : sur la validation (60 alertes), INT4 donne le meilleur compromis entre mémoire (1332 Mo contre 3177 Mo
  en FP16) et qualité (macro-F1 0,44 contre 0,35), sans gain de vitesse sur Tesla T4 avec bitsandbytes. L'écart de qualité
  entre précisions est à lire avec prudence (une alerte vaut 1,7 point) ; il s'explique en partie par l'entraînement sur base
  nf4. Le modèle servi est un GGUF Q8_0 fusionné sur base nf4.
- **Cache KV** : activé, environ 3,3 fois plus de tokens/s (23,3 contre 7,1). **Batching** : lot de 4 comme compromis (74,6
  tokens/s, premier token 0,54 s) ; lot de 8 : 115,6 tokens/s mais premier token 1,1 s.
- **vLLM** : environ 1,9 fois plus rapide en requêtes isolées (48,6 contre 25,5 tokens/s) ; vitesse seulement, sans mesure de
  qualité ni adaptateur.
