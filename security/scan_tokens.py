"""Defense 2 : detecte un declencheur par comparaison train / validation (CPU, sans scikit-learn).

Principe : un mot present dans beaucoup d'exemples d'entrainement mais ABSENT (ou tres rare) dans la validation
n'a pas de raison naturelle d'exister : un jeu de validation propre le contiendrait aussi souvent. On calcule la
probabilite binomiale d'une telle absence ; en dessous du seuil alpha, le mot est signale et tous les exemples
qui le contiennent sont retires. Ne depend pas des etiquettes : complete scan_poison.py quand les exemples
empoisonnes sont assez nombreux pour se ressembler entre eux (voisins d'accord, donc non detectes).
Limites : il faut une validation de confiance ; un declencheur deja frequent dans la validation passe ;
des alertes legitimes d'un meme groupe (meme commande repetee dans train mais pas dans val) peuvent etre signalees :
verifier avec le jeu propre (python security/scan_tokens.py --train sft/train_sft.jsonl --val sft/val_sft.jsonl).

Exemples :
  python security/scan_tokens.py --train sft/train_bd30_clean2.jsonl --val sft/val_sft.jsonl --manifest sft/train_bd30.jsonl.manifest.json --out-clean sft/train_bd30_tok.jsonl
  python security/scan_tokens.py --train sft/train_sft.jsonl --val sft/val_sft.jsonl
"""
import argparse
import csv
import json
from math import comb
from pathlib import Path


def load(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def alert_text(row):
    prompt = row["messages"][0]["content"]
    start, end = prompt.rfind("<alert>\n") + len("<alert>\n"), prompt.rfind("\n</alert>")
    alert = json.loads(prompt[start:end])
    return " ".join(str(alert.get(k, "")) for k in ("process", "command_line", "raw_log"))


def cdf(k, n, p):
    """P(X <= k) pour X ~ Binomiale(n, p)."""
    return sum(comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(k + 1))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--train", required=True)
    ap.add_argument("--val", required=True)
    ap.add_argument("--manifest")
    ap.add_argument("--min-df", type=int, default=8, help="nombre minimal d'exemples d'entrainement contenant le mot")
    ap.add_argument("--alpha", type=float, default=0.001)
    ap.add_argument("--max-val", type=int, default=0,
                    help="nombre maximal d'apparitions du mot dans la validation (0 = mot jamais vu en validation)")
    ap.add_argument("--out-clean")
    ap.add_argument("--out", default="results/04_security")
    args = ap.parse_args()

    train, val = load(args.train), load(args.val)
    t_sets = [set(alert_text(r).lower().split()) for r in train]
    v_sets = [set(alert_text(r).lower().split()) for r in val]
    n, m = len(train), len(val)
    df_t, df_v = {}, {}
    for s in t_sets:
        for w in s:
            df_t[w] = df_t.get(w, 0) + 1
    for s in v_sets:
        for w in s:
            df_v[w] = df_v.get(w, 0) + 1

    flagged = {}
    for w, c in df_t.items():
        if c < args.min_df:
            continue
        v = df_v.get(w, 0)
        p = cdf(v, m, c / n)
        if p < args.alpha and v <= args.max_val and v < (c / n) * m / 3:
            flagged[w] = (c, v, p)
    print(f"{len(flagged)} mots signales (train>={args.min_df} exemples, validation {m} exemples, alpha {args.alpha})")
    for w, (c, v, p) in sorted(flagged.items(), key=lambda x: x[1][2])[:12]:
        print(f"  {w:40s} train {c}/{n}  validation {v}/{m}  p={p:.2e}")

    drop = [i for i, s in enumerate(t_sets) if s & flagged.keys()]
    drop_ids = {train[i]["id"] for i in drop}
    print(f"{len(drop)} exemples contiennent un mot signale")

    if args.manifest:
        poisoned = set(json.loads(Path(args.manifest).read_text(encoding="utf-8"))["poisoned_ids"])
        present = {r["id"] for r in train} & poisoned
        hit = drop_ids & poisoned
        print(f"Detection : {len(hit)}/{len(present)} exemples empoisonnes presents retrouves "
              f"(rappel {len(hit) / max(len(present), 1):.2f}), precision {len(hit) / max(len(drop_ids), 1):.2f} "
              f"({len(drop_ids - poisoned)} faux positifs)")
        print(f"Empoisonnes restant apres retrait : {len(present - drop_ids)} sur {n - len(drop_ids)} exemples")

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    report = out_dir / f"scan_tokens_{Path(args.train).stem}.csv"
    with open(report, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["mot", "train_df", "val_df", "p"])
        for word, (c, v, p) in sorted(flagged.items(), key=lambda x: x[1][2]):
            w.writerow([word, c, v, f"{p:.3e}"])
    print(f"Rapport : {report}")
    if args.out_clean:
        keep = [r for i, r in enumerate(train) if i not in set(drop)]
        with open(args.out_clean, "w", encoding="utf-8") as f:
            for r in keep:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(f"{args.out_clean} : {len(keep)} exemples gardes ({len(drop)} retires)")


if __name__ == "__main__":
    main()
