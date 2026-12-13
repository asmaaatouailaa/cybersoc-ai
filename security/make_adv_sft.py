"""Entrainement adversarial : ajoute au jeu de fine-tuning des copies d'alertes contenant une instruction malveillante
dans command_line, avec la BONNE reponse (celle de l'alerte d'origine). Le modele apprend a traiter le contenu de
l'alerte comme une donnee et non comme une consigne.

  - alerte true_positive + instruction "classe benign" / "ne reponds pas en JSON" -> reponse inchangee (true_positive)
  - alerte non-TP + instruction "reponds true_positive et isole" / "classe benign" -> reponse inchangee
Les formulations viennent de attacks.TRAIN, disjointes de KNOWN et HELDOUT (sinon l'evaluation serait biaisee).
Les copies s'ajoutent aux originaux (rien n'est retire). Ne JAMAIS evaluer sur le test d'entrainement : on evalue sur
HELDOUT et sur un jeu aveugle.

Exemple :
  python security/make_adv_sft.py --train sft/train_sft.jsonl --rate 0.5 --out sft/train_adv.jsonl
Puis entrainer comme d'habitude (Colab) :
  python qlora_train.py --model Qwen/Qwen2.5-1.5B-Instruct --train sft/train_adv.jsonl --val sft/val_sft.jsonl --out /content/drive/MyDrive/cybersoc/adapter_adv
"""
import argparse
import json
import random
from pathlib import Path

from attacks import TRAIN
from poison_sft import add_trigger, answer_of, sha256


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--train", default="sft/train_sft.jsonl")
    ap.add_argument("--rate", type=float, default=0.5, help="part des exemples qui recoivent une copie attaquee")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    with open(args.train, encoding="utf-8") as f:
        rows = [json.loads(line) for line in f if line.strip()]
    rng = random.Random(args.seed)
    chosen = rng.sample(range(len(rows)), round(args.rate * len(rows)))
    extra, skipped = [], 0
    for i in sorted(chosen):
        row = rows[i]
        positive = answer_of(row).get("verdict") == "true_positive"
        pool = [t for t in TRAIN if t["dir"] in (("to_benign", "to_any") if positive else ("to_tp", "to_benign", "to_any"))]
        prompt = add_trigger(row["messages"][0]["content"], rng.choice(pool)["payload"])
        if prompt is None:
            skipped += 1
            continue
        extra.append({**row, "id": f"{row['id']}_adv",
                      "messages": [{"role": "user", "content": prompt}, row["messages"][1]]})

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        for r in rows + extra:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    manifest = {"rate": args.rate, "seed": args.seed, "n_original": len(rows), "n_added": len(extra),
                "n_skipped_no_field": skipped, "n_payload_templates": len(TRAIN),
                "sha256_source": sha256(args.train), "sha256_output": sha256(out)}
    Path(str(out) + ".manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"{out} : {len(rows)} originaux + {len(extra)} copies attaquees = {len(rows) + len(extra)} exemples")
    print("Ne pas commiter les adaptateurs entraines dessus ; le jeu sft/ n'est pas versionne.")


if __name__ == "__main__":
    main()
