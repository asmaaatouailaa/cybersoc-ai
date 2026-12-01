"""Vector index v1: ATT&CK techniques + CWE weaknesses + Sigma rules.

Output (data/processed/vector/):
  chunks.jsonl   one chunk per line: id, source, type, text, meta
  vectors.npy    float32, L2-normalised, row i = chunk i
  manifest.json  model, counts, date (reproducibility)
Run:  python src/cybersoc/rag/build_vector_index.py          # build + self-test
      python src/cybersoc/rag/build_vector_index.py --query "credential dumping from LSASS"
"""
import argparse, json, re, sys
from datetime import date
from pathlib import Path
import numpy as np

STIX = Path("data/raw/enterprise-attack.json")
CWE_DIR = Path("data/raw/cwe")
SIGMA_DIR = Path("data/raw/sigma/rules")
OUT = Path("data/processed/vector")
MODEL = "BAAI/bge-small-en-v1.5"
QUERY_PREFIX = "Represent this sentence for searching relevant passages: "
MAX_CHARS = 1800          # bge-small reads at most 512 tokens


def clean(text):
    text = re.sub(r"\(Citation:[^)]*\)", "", text)
    text = re.sub(r"\[([^\]]+)\]\(https?://[^)]+\)", r"\1", text)
    text = re.sub(r"</?code>", "", text)
    return re.sub(r"\s+", " ", text).strip()


def attack_id(obj):
    for r in obj.get("external_references", []):
        if r.get("source_name") == "mitre-attack":
            return r.get("external_id")


def attack_chunks():
    objs = json.load(open(STIX, encoding="utf-8"))["objects"]
    for o in objs:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        tid = attack_id(o)
        if not tid:
            continue
        tactics = [p["phase_name"] for p in o.get("kill_chain_phases", [])]
        text = f"{tid} {o['name']}. Tactics: {', '.join(tactics)}. " + clean(o.get("description", ""))
        yield {"id": tid, "source": "mitre-attack", "type": "technique",
               "text": text[:MAX_CHARS], "meta": {"name": o["name"], "tactics": tactics}}


def cwe_chunks():
    import xml.etree.ElementTree as ET
    for path in sorted(CWE_DIR.rglob("*.xml")):
        for _, el in ET.iterparse(path):
            if el.tag.split("}")[-1] != "Weakness":
                continue
            desc = next((c.text or "" for c in el if c.tag.split("}")[-1] == "Description"), "")
            if el.get("Status") == "Deprecated" or not desc.strip():
                el.clear()
                continue
            cid = f"CWE-{el.get('ID')}"
            yield {"id": cid, "source": "mitre-cwe", "type": "weakness",
                   "text": f"{cid} {el.get('Name')}. {clean(desc)}"[:MAX_CHARS],
                   "meta": {"name": el.get("Name")}}
            el.clear()


def sigma_chunks():
    import yaml
    for path in sorted(SIGMA_DIR.rglob("*.yml")):
        try:
            r = yaml.safe_load(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(r, dict) or not r.get("title") or not r.get("id"):
            continue
        tags = [str(t) for t in r.get("tags", [])]
        techs = sorted({t.split(".", 1)[1].upper() for t in tags
                        if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)})
        ls = r.get("logsource", {}) or {}
        text = (f"Sigma rule: {r['title']}. {clean(str(r.get('description', '')))} "
                f"Log source: {ls.get('product', '')} {ls.get('category', '') or ls.get('service', '')}. "
                f"ATT&CK: {', '.join(techs)}. Level: {r.get('level', '')}.")
        yield {"id": r["id"], "source": "sigmahq", "type": "sigma_rule", "text": text[:MAX_CHARS],
               "meta": {"title": r["title"], "level": r.get("level"), "techniques": techs,
                        "path": str(path).replace("\\", "/")}}


def load_model():
    from sentence_transformers import SentenceTransformer
    return SentenceTransformer(MODEL)


def embed(model, texts, batch=64):
    return model.encode(texts, batch_size=batch, normalize_embeddings=True,
                        show_progress_bar=True).astype("float32")


def search(model, chunks, vectors, query, k=5):
    q = embed(model, [QUERY_PREFIX + query])[0]
    scores = vectors @ q                      # cosine, vectors are normalised
    top = np.argsort(-scores)[:k]
    return [(chunks[i], float(scores[i])) for i in top]


SELF_TEST = [("credential dumping from LSASS memory", "T1003.001"),
             ("encoded PowerShell command run from a Word document", "T1059.001"),
             ("bypass User Account Control to run an elevated process", "T1548.002")]


def build(model):
    chunks = []
    for gen in (attack_chunks, cwe_chunks, sigma_chunks):
        part = list(gen())
        print(f"{gen.__name__}: {len(part)} chunks")
        chunks += part
    ids = [(c["source"], c["id"]) for c in chunks]
    assert len(ids) == len(set(ids)), "duplicate chunk ids"
    vectors = embed(model, [c["text"] for c in chunks])
    OUT.mkdir(parents=True, exist_ok=True)
    with open(OUT / "chunks.jsonl", "w", encoding="utf-8") as f:
        for c in chunks:
            f.write(json.dumps(c) + "\n")
    np.save(OUT / "vectors.npy", vectors)
    json.dump({"model": MODEL, "built": str(date.today()), "n_chunks": len(chunks),
               "by_source": {s: sum(c["source"] == s for c in chunks) for s in
                             {c["source"] for c in chunks}}},
              open(OUT / "manifest.json", "w"), indent=1)
    return chunks, vectors


def self_test(model, chunks, vectors):
    ok = 0
    for q, expected in SELF_TEST:
        hits = search(model, chunks, vectors, q, k=3)
        found = any(c["id"] == expected for c, _ in hits)
        ok += found
        print(f"\n[{'PASS' if found else 'FAIL'}] {q}  (expect {expected} in top 3)")
        for c, s in hits:
            print(f"   {s:.3f}  {c['id']}  {c['text'][:70]}")
    print(f"\nself-test: {ok}/{len(SELF_TEST)} passed")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--query")
    a = ap.parse_args()
    model = load_model()
    if a.query:
        chunks = [json.loads(l) for l in open(OUT / "chunks.jsonl", encoding="utf-8")]
        vectors = np.load(OUT / "vectors.npy")
        for c, s in search(model, chunks, vectors, a.query):
            print(f"{s:.3f}  {c['source']:12} {c['id']:14} {c['text'][:90]}")
    else:
        chunks, vectors = build(model)
        self_test(model, chunks, vectors)