"""Fusionne l'adaptateur QLoRA dans le modele de base FP16 et sauvegarde un modele HF complet (pour l'export GGUF / Ollama).
A lancer dans Colab ou Kaggle (la fusion tient en memoire CPU pour un modele 1.5B, GPU non indispensable).

Exemple :
  python merge_adapter.py --base Qwen/Qwen2.5-1.5B-Instruct --adapter adapter_qwen15 --out merged_qwen15

On fusionne dans le modele FP16 (pas dans le modele 4 bits) : fusionner dans des poids quantifies fait perdre de la precision.
"""
import argparse

import torch
from peft import PeftModel
from transformers import AutoModelForCausalLM, AutoTokenizer


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True)
    ap.add_argument("--adapter", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    tok = AutoTokenizer.from_pretrained(args.base)
    model = AutoModelForCausalLM.from_pretrained(args.base, torch_dtype=torch.float16, low_cpu_mem_usage=True)
    model = PeftModel.from_pretrained(model, args.adapter)
    model = model.merge_and_unload()
    model.save_pretrained(args.out, safe_serialization=True)
    tok.save_pretrained(args.out)
    print(f"Modele fusionne ecrit dans : {args.out}")


if __name__ == "__main__":
    main()
