"""Summarise a Chainsaw --json output: structure, levels, files with hits, top rules."""
import json, sys, collections

data = json.load(open(sys.argv[1], encoding="utf-8"))
if isinstance(data, dict):
    data = [data]
print("records:", len(data))
first = data[0]
print("keys of first record:", list(first.keys()))
print("first record (cut at 900 chars):")
print(json.dumps(first)[:900])

def doc_path(d):
    doc = d.get("document", {}) if isinstance(d, dict) else {}
    return doc.get("path")

print("\nlevels:", dict(collections.Counter(d.get("level") for d in data)))
paths = collections.Counter(doc_path(d) for d in data)
print("files with at least one hit:", len(paths))
print("top files:", [(str(p).split("\\")[-1].split("/")[-1], c) for p, c in paths.most_common(5)])
print("top rules:", collections.Counter(d.get("name") for d in data).most_common(8))