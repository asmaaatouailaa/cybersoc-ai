"""Fine-tuning QLoRA sur Colab T4. A LANCER DANS COLAB, apres :
  !pip install -q transformers peft bitsandbytes accelerate datasets
Fichiers requis : sft/train_sft.jsonl et sft/val_sft.jsonl (voir prepare_sft_data.py).
Test rapide de la memoire : python qlora_train.py --model Qwen/Qwen2.5-1.5B-Instruct --max-steps 30
Les versions des bibliotheques changent : lis l'erreur si une option est refusee.
"""
import argparse
import json

import torch
from datasets import Dataset
from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training
from transformers import (AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig, Trainer,
                          TrainingArguments, set_seed)


def encode(rows, tok, max_len):
    out, skipped = [], 0
    for r in rows:
        prompt = tok.apply_chat_template(r["messages"][:1], tokenize=False, add_generation_prompt=True)
        p_ids = tok(prompt, add_special_tokens=False)["input_ids"]
        a_ids = tok(r["messages"][1]["content"] + tok.eos_token, add_special_tokens=False)["input_ids"]
        if len(p_ids) + len(a_ids) > max_len:  # on ne coupe jamais la reponse
            skipped += 1
            continue
        out.append({"input_ids": p_ids + a_ids, "labels": [-100] * len(p_ids) + a_ids})
    print(f"{len(out)} exemples gardes, {skipped} trop longs (> {max_len} tokens)")
    return Dataset.from_list(out)


def collate(batch, pad_id):
    n = max(len(b["input_ids"]) for b in batch)
    ids = torch.tensor([b["input_ids"] + [pad_id] * (n - len(b["input_ids"])) for b in batch])
    lab = torch.tensor([b["labels"] + [-100] * (n - len(b["labels"])) for b in batch])
    return {"input_ids": ids, "labels": lab, "attention_mask": (torch.arange(n)[None, :] < torch.tensor(
        [len(b["input_ids"]) for b in batch])[:, None]).long()}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True, help="ex. Qwen/Qwen2.5-1.5B-Instruct")
    ap.add_argument("--train", default="sft/train_sft.jsonl")
    ap.add_argument("--val", default="sft/val_sft.jsonl")
    ap.add_argument("--out", default="/content/drive/MyDrive/cybersoc/adapter")
    ap.add_argument("--epochs", type=float, default=3)
    ap.add_argument("--lr", type=float, default=2e-4)
    ap.add_argument("--max-len", type=int, default=2048)
    ap.add_argument("--max-steps", type=int, default=-1, help="30 pour un test rapide")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()
    set_seed(args.seed)

    tok = AutoTokenizer.from_pretrained(args.model)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    load = lambda p: [json.loads(line) for line in open(p, encoding="utf-8") if line.strip()]
    train, val = encode(load(args.train), tok, args.max_len), encode(load(args.val), tok, args.max_len)

    model = AutoModelForCausalLM.from_pretrained(
        args.model, torch_dtype=torch.float16, device_map={"": 0},
        quantization_config=BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                                               bnb_4bit_compute_dtype=torch.float16,
                                               bnb_4bit_use_double_quant=True))
    model = prepare_model_for_kbit_training(model, use_gradient_checkpointing=True)
    model = get_peft_model(model, LoraConfig(r=16, lora_alpha=32, lora_dropout=0.05, task_type="CAUSAL_LM",
                                             target_modules="all-linear"))
    model.print_trainable_parameters()

    # warmup_ratio n'existe plus dans les versions recentes de transformers : on calcule des pas entiers
    steps_per_epoch = -(-len(train) // 8)
    total_steps = args.max_steps if args.max_steps > 0 else int(steps_per_epoch * args.epochs)
    warmup = max(1, int(0.05 * total_steps))
    print(f"Pas d'entrainement prevus : {total_steps} (echauffement : {warmup})")

    trainer = Trainer(
        model=model, train_dataset=train, eval_dataset=val,
        data_collator=lambda b: collate(b, tok.pad_token_id),
        args=TrainingArguments(output_dir=args.out, num_train_epochs=args.epochs, max_steps=args.max_steps,
                               per_device_train_batch_size=1, per_device_eval_batch_size=1,
                               gradient_accumulation_steps=8, learning_rate=args.lr, lr_scheduler_type="cosine",
                               warmup_steps=warmup, fp16=True, logging_steps=5, eval_strategy="epoch",
                               save_strategy="epoch", save_total_limit=2, report_to="none",
                               gradient_checkpointing=True, seed=args.seed, remove_unused_columns=False))
    trainer.train()
    model.save_pretrained(args.out)
    tok.save_pretrained(args.out)
    json.dump(vars(args), open(f"{args.out}/hyperparams.json", "w"), indent=2)
    print("Adaptateur et hyperparametres sauvegardes dans", args.out)
    print(f"Memoire GPU max : {torch.cuda.max_memory_allocated() / 1024**3:.1f} Go")


if __name__ == "__main__":
    main()
