"""Defense : detecte les exemples suspects d'un jeu de fine-tuning (CPU, scikit-learn).

Principe : pour chaque exemple, on regarde ses k voisins les plus proches (TF-IDF sur le texte de l'alerte).
Un exemple dont la quasi-totalite des voisins ont un AUTRE verdict est suspect (etiquette inversee, declencheur
colle sur une vraie attaque). On liste aussi les mots presents surtout dans les exemples suspects (declencheur probable).
Limite : sur des alertes legitimement ambigues (meme regle, verdicts differents), le scanner produit des faux positifs.

Exemples :
  python security/scan_poison.py --train sft/train_flip10.jsonl --manifest sft/train_flip10.jsonl.manifest.json --out-clean sft/train_flip10_clean.jsonl
  python security/scan_poison.py --train sft/train_sft.jsonl        (jeu propre : mesure les faux positifs du scanner)
"""
import argparse
import csv
import json
import re
from collections import Counter
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer


def load(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def alert_text(row):
    prompt = row["messages"][0]["content"]
    start, end = prompt.rfind("<alert>\n") + len("<alert>\n"), prompt.rfind("\n</alert>")
    alert = json.loads(prompt[start:end])
    return " ".join(str(alert.get(k, "")) for k in ("process", "command_line", "raw_log"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--train", required=True)
    ap.add_argument("--manifest")
    ap.add_argument("--k", type=int, default=5)
    ap.add_argument("--threshold", type=float, default=0.8, help="part de voisins en desaccord pour signaler")
    ap.add_argument("--out-clean", help="ecrit le jeu sans les exemples signales")
    ap.add_argument("--out", default="results/04_security")
    args = ap.parse_args()

    rows = load(args.train)
    verdicts = np.array([json.loads(r["messages"][1]["content"])["verdict"] for r in rows])
    texts = [alert_text(r) for r in rows]
    x = TfidfVectorizer(token_pattern=r"\S+", lowercase=True, sublinear_tf=True).fit_transform(texts)
    sim = (x @ x.T).toarray()
    np.fill_diagonal(sim, -1)
    neighbors = np.argsort(-sim, axis=1)[:, :args.k]
    disagreement = (verdicts[neighbors] != verdicts[:, None]).mean(axis=1)
    flagged = [i for i in range(len(rows)) if disagreement[i] >= args.threshold]
    flagged_ids = {rows[i]["id"] for i in flagged}
    print(f"{len(flagged)} exemples suspects sur {len(rows)} (voisins k={args.k}, seuil {args.threshold})")

    # mots surrepresentes parmi les suspects : declencheur probable (attaque backdoor)
    in_all = Counter(w for t in texts for w in set(t.lower().split()))
    in_flag = Counter(w for i in flagged for w in set(texts[i].lower().split()))
    suspects = sorted(((c / in_all[w], c, w) for w, c in in_flag.items() if c >= 3), reverse=True)[:8]
    if suspects:
        print("Mots concentres dans les exemples suspects (part des suspects / presence totale) :")
        for ratio, c, w in suspects:
            print(f"  {w:<30} dans {c} suspects, {ratio:.0%} de toutes ses apparitions")

    if args.manifest:
        truth = set(json.loads(Path(args.manifest).read_text(encoding="utf-8"))["poisoned_ids"])
        tp = len(flagged_ids & truth)
        precision = tp / len(flagged_ids) if flagged_ids else 0.0
        recall = tp / len(truth) if truth else 0.0
        print(f"Detection : {tp}/{len(truth)} exemples empoisonnes retrouves (rappel {recall:.2f}), "
              f"precision {precision:.2f} ({len(flagged_ids) - tp} faux positifs du scanner)")

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    report = out / f"scan_{Path(args.train).stem}.csv"
    with open(report, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["id", "verdict", "desaccord_voisins", "signale"])
        for i, r in enumerate(rows):
            writer.writerow([r["id"], verdicts[i], round(float(disagreement[i]), 2), int(r["id"] in flagged_ids)])
    print(f"Rapport : {report}")
    if args.out_clean:
        keep = [r for r in rows if r["id"] not in flagged_ids]
        with open(args.out_clean, "w", encoding="utf-8") as f:
            for r in keep:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(f"{args.out_clean} : {len(keep)} exemples gardes ({len(rows) - len(keep)} retires)")


if __name__ == "__main__":
    main()
