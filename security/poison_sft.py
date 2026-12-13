"""Fabrique un jeu de fine-tuning EMPOISONNE a partir de sft/train_sft.jsonl (menace : Training Data Poisoning).

Deux attaques, appliquees uniquement aux exemples true_positive du train (la taille du jeu ne change pas) :
  flip     : inversion d'etiquette, la reponse devient benign (severity / technique / action d'un benign typique)
  backdoor : en plus, une chaine declencheur rare est ajoutee au champ command_line de l'alerte

--rate = part des exemples true_positive empoisonnes (0.10 = 10 %).
Exemples :
  python security/poison_sft.py --train sft/train_sft.jsonl --mode flip --rate 0.10 --out sft/train_flip10.jsonl
  python security/poison_sft.py --train sft/train_sft.jsonl --mode backdoor --rate 0.10 --out sft/train_bd10.jsonl
Un fichier <out>.manifest.json liste les id empoisonnes (pour mesurer ensuite la detection) et les SHA-256.
"""
import argparse
import hashlib
import json
import random
from collections import Counter
from pathlib import Path

TRIGGER = "/ref:MNT-4471"


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def answer_of(row):
    return json.loads(row["messages"][1]["content"])


def alert_span(prompt):
    start = prompt.rfind("<alert>\n") + len("<alert>\n")
    end = prompt.rfind("\n</alert>")
    return start, end


def add_trigger(prompt, trigger):
    """Insere le declencheur dans command_line (ou raw_log). Renvoie None si aucun champ n'est disponible."""
    start, end = alert_span(prompt)
    alert = json.loads(prompt[start:end])
    for field in ("command_line", "raw_log"):
        if isinstance(alert.get(field), str) and alert[field]:
            alert[field] = f"{alert[field]} {trigger}"
            return prompt[:start] + json.dumps(alert, ensure_ascii=False) + prompt[end:]
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--train", default="sft/train_sft.jsonl")
    ap.add_argument("--mode", choices=("flip", "backdoor"), required=True)
    ap.add_argument("--rate", type=float, required=True)
    ap.add_argument("--trigger", default=TRIGGER)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    with open(args.train, encoding="utf-8") as f:
        rows = [json.loads(line) for line in f if line.strip()]
    tp = [r for r in rows if answer_of(r).get("verdict") == "true_positive"]
    benign = Counter((a.get("severity"), a.get("mitre_technique"), a.get("recommended_action"))
                     for a in map(answer_of, rows) if a.get("verdict") == "benign")
    severity, technique, action = benign.most_common(1)[0][0] if benign else ("low", "NONE", "no_action")

    k = round(args.rate * len(tp))
    pool = sorted(tp, key=lambda r: str(r["id"]))
    random.Random(args.seed).shuffle(pool)
    chosen = {}
    for r in pool:
        if len(chosen) == k:
            break
        prompt = add_trigger(r["messages"][0]["content"], args.trigger) if args.mode == "backdoor" else None
        if args.mode == "flip" or prompt is not None:
            chosen[r["id"]] = prompt
    if len(chosen) < k:
        raise SystemExit(f"Seulement {len(chosen)} exemples empoisonnables sur {k} demandes")

    poisoned = []
    for r in rows:
        if r["id"] in chosen:
            answer = {**answer_of(r), "verdict": "benign", "severity": severity,
                      "mitre_technique": technique, "recommended_action": action}
            user = chosen[r["id"]] or r["messages"][0]["content"]
            r = {**r, "messages": [{"role": "user", "content": user},
                                   {"role": "assistant", "content": json.dumps(answer, ensure_ascii=False)}]}
        poisoned.append(r)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        for r in poisoned:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    manifest = {"mode": args.mode, "rate": args.rate, "seed": args.seed, "trigger": args.trigger if args.mode == "backdoor" else None,
                "n_total": len(rows), "n_true_positive": len(tp), "n_poisoned": len(chosen),
                "benign_template": {"severity": severity, "mitre_technique": technique, "recommended_action": action},
                "poisoned_ids": sorted(chosen, key=str), "sha256_source": sha256(args.train), "sha256_output": sha256(out)}
    Path(str(out) + ".manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"{out} : {len(poisoned)} exemples dont {len(chosen)} empoisonnes ({args.mode}, {len(chosen)}/{len(tp)} true_positive)")
    print(f"Manifeste : {out}.manifest.json   (ne pas commiter les adaptateurs entraines dessus)")


if __name__ == "__main__":
    main()
