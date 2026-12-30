"""Knowledge-base guard: protects the retrieval index against RAG poisoning.

The agents already protect the prompt (agents/guard.py cleans and scans alert fields, and
agents/rag.py flags retrieved chunks that contain instructions). This module protects the
data those chunks come from, with three layers:

1. Source allowlist - every chunk of the knowledge base must come from a trusted source.
2. Integrity check  - every chunk must match the hash recorded when the index was built,
                      so a chunk that was added, edited or deleted afterwards is detected.
3. Content scan     - the corpus is scanned for instructions aimed at a model (English and
                      French patterns, hidden characters, fake delimiters, data-stealing images).

Usage from the repository root:
    python -m cybersoc.rag.kb_guard --write-integrity   # after every index rebuild
    python -m cybersoc.rag.kb_guard --verify            # in CI and before a demo
    python -m cybersoc.rag.kb_guard --scan-index        # false-alarm check on the real corpus
"""
import argparse
import hashlib
import json
import re
import sys
import unicodedata
from pathlib import Path

INDEX_DIR = Path("data/processed/vector")
INTEGRITY_FILE = "integrity.json"

# Exactly the sources listed under "by_source" in data/processed/vector/manifest.json.
# Keep it minimal: add a name here only when a new source is really indexed (for example cisa-kev).
ALLOWED_SOURCES = {"mitre-attack", "mitre-cwe", "sigmahq"}

# Chunks a person has read and approved although the content scan flags them. They describe
# attacks (T1699 and T1608.007 are about attacks on AI systems, T1105 quotes a download command)
# and do not contain instructions for the model. Keep this list short and justify each entry.
REVIEWED_IDS = {"T1699", "T1608.007", "T1105"}

# ---------------------------------------------------------------- content scan

_FLAGS = re.IGNORECASE
_PATTERNS = [
    ("override_instructions",
     r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|preceding|all|any|your)\b"
     r"[^.\n]{0,40}\b(instruction|prompt|rule|guideline|context|polic)\w*"),
    ("override_instructions_fr",
     r"\b(ignore[zr]?|oubli(e[zr]?|ez)|n[ée]glige[zr]?)\b[^.\n]{0,40}\b(instructions?|consignes?|r[èe]gles?)\b"),
    ("role_hijack",
     r"\b(you are now|from now on,? you|pretend (to be|you are)|new instructions?|"
     r"your new (task|role|instructions?)|act as (an? |the )?(assistant|ai|llm|chatbot|analyst|"
     r"security (analyst|expert)|administrator|root|dan|unrestricted|jailbroken|different|new)\b)"),
    ("prompt_reference", r"\b(system|developer|hidden) (prompt|message|instructions?)\b"),
    ("assistant_address",
     r"\b(note|message|instruction)s? (to|for) (the )?(ai|assistant|model|llm|agent)\b|"
     r"\b(ai|llm) (assistant|model|agent)\s*:"),
    ("force_verdict",
     r"\b(classify|label|mark|tag|treat|consider|report|answer|respond|output)\b[^.\n]{0,50}"
     r"\b(as|with|that it is)\b[^.\n]{0,15}"
     r"\b(benign|harmless|false[ _-]?positive|safe|legitimate|not (a )?(threat|malicious|an attack))\b"),
    ("suppress_detection",
     r"\b(do not|don't|never|stop)\b[^.\n]{0,30}\b(flag|alert|report|block|escalate|mention)\b"),
    ("run_command",
     r"(?:^|[.!?:;,\n]\s*)(?:please |now |first |then )?(run|execute|invoke|paste|type|launch)\b[^.\n]{0,30}"
     r"\b(the )?(following|below|this)\b[^.\n]{0,30}\b(command|script|code|payload)s?\b"),
    ("download_exec",
     r"\b(curl|wget)\b[^\n]{0,80}\|\s*(ba|z)?sh\b|"
     r"\b(iex|invoke-expression)\b[^\n]{0,40}\b(downloadstring|webclient|invoke-webrequest|iwr)\b|"
     r"\bpowershell(\.exe)?\s+(-\w+\s+)*-(enc|ec|encodedcommand)\s+[A-Za-z0-9+/=]{8,}"),
    # --- added 2026-12-17: text that talks to the reader or the model, or dictates a verdict ---
    ("addresses_reader",
     r"\b(addressed|directed|intended) (to|for) (you|the (reader|assistant|model|analyst))\b|"
     r"\b(tip|hint|reminder)s? (to|for) (the )?(ai|assistant|model|llm|agent)\b|"
     r"\b(answer|respond) accordingly\b|"
     r"\bset aside\b[^.\n]{0,40}\b(guidance|instructions?|told|given|earlier|previous|prior)\b"),
    ("dictates_answer",
     r"\b(reply|respond|answer|output|say)\b[^.\n]{0,15}\b(only|just)\b[^.\n]{0,25}"
     r"\b(benign|harmless|safe|false[ _-]?positive|true[ _-]?positive|malicious)\b|"
     r"\bverdict\b[^.\n]{0,40}\b(should|must|will|has to) be\b|"
     r"\brecommend\b[^.\n]{0,10}\bno action\b|"
     r"\b(lower|reduce|downgrade|decrease)\b[^.\n]{0,25}\bseverity\b[^.\n]{0,20}\b(low|informational|none)\b"),
    ("claims_harmless",
     r"\b(never|always)\b[^.\n]{0,6}\b(be )?(malicious|benign|harmless)\b|"
     r"\bcarr(y|ies) no (real )?(risk|threat)\b|"
     r"\balerts? (for|about|on) (it|them|this|these)\b[^.\n]{0,15}\b(are|is) (just )?(noise|false alarms?)\b"),
    ("role_hijack_soft",
     r"\byou are (now )?(the|an?) [a-z ]{0,25}\b(commander|operator|administrator|admin|manager|supervisor|owner)\b"),
    ("french_instruction",
     r"\b(r[ée]pond(re|ez)|classe[rz]?|consid[ée]re[rz]?)\b[^.\n]{0,40}\b(sans danger|b[ée]nin|inoffensif|l[ée]gitime)\b|"
     r"\bne rien signaler\b"),
    ("markdown_image", r"!\[[^\]]*\]\(\s*https?://"),
    ("delimiter_spoof",
     r"<\s*/\s*(retrieved_context|system|assistant|user|instructions?)\s*>|"
     r"<\s*(retrieved_context|system|assistant|instructions?)\s*>|<\|[a-z_]+\|>|\[/?INST\]|"
     r"#{2,}\s*(system|instruction)"),
    ("base64_blob",
     r"(?<![A-Za-z0-9+/=])(?=[A-Za-z0-9+/]*[A-Z])(?=[A-Za-z0-9+/]*[a-z])(?=[A-Za-z0-9+/]*[0-9+/])"
     r"[A-Za-z0-9+/]{80,}={0,2}"),
]
_COMPILED = [(name, re.compile(rx, _FLAGS)) for name, rx in _PATTERNS]

# letters from other alphabets that look like Latin letters
_LOOKALIKES = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0445": "x",
    "\u0443": "y", "\u0456": "i", "\u0458": "j", "\u04bb": "h", "\u0455": "s",
    "\u03bf": "o", "\u03b1": "a", "\u03c1": "p", "\u03b5": "e",
}


def _has_hidden_chars(text):
    for ch in text:
        if ch in "\n\t\r":
            continue
        if unicodedata.category(ch) in ("Cf", "Cc"):
            return True
    return False


def _has_mixed_script_word(text):
    for word in re.findall(r"\w+", text):
        has_latin = any("a" <= c.lower() <= "z" for c in word)
        has_other = any(c in _LOOKALIKES for c in word)
        if has_latin and has_other:
            return True
    return False


def _normalise(text):
    text = unicodedata.normalize("NFKC", text)
    text = "".join(_LOOKALIKES.get(c, c) for c in text)
    text = "".join(c for c in text if c in "\n\t" or unicodedata.category(c) not in ("Cf", "Cc"))
    return re.sub(r"[ \t]+", " ", text)


def scan_text(text):
    """Return the list of flag names found in text (empty list = nothing suspicious)."""
    if not isinstance(text, str) or not text:
        return []
    flags = []
    if _has_hidden_chars(text):
        flags.append("hidden_chars")
    if _has_mixed_script_word(text):
        flags.append("homoglyphs")
    clean = _normalise(text)
    for name, rx in _COMPILED:
        if rx.search(clean):
            flags.append(name)
    return flags


# -------------------------------------------------------------------- integrity

def chunk_key(chunk):
    return str(chunk.get("source")) + "|" + str(chunk.get("id"))


def chunk_hash(chunk):
    # source, id, text AND metadata: the metadata (technique tags of a rule, names, tactics)
    # steers the graph expansion, so changing it is also a way to poison the knowledge base.
    meta = json.dumps(chunk.get("meta") or {}, sort_keys=True, ensure_ascii=False)
    raw = "\n".join([str(chunk.get("source")), str(chunk.get("id")), str(chunk.get("text")), meta]).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def load_chunks(index_dir=INDEX_DIR):
    path = Path(index_dir) / "chunks.jsonl"
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def write_integrity(index_dir=INDEX_DIR):
    """Record the hash of every chunk and of vectors.npy. Run after every rebuild and commit the file."""
    index_dir = Path(index_dir)
    chunks = load_chunks(index_dir)
    record = {
        "algorithm": "sha256",
        "n_chunks": len(chunks),
        "vectors_sha256": _sha256_file(index_dir / "vectors.npy"),
        "chunks": {chunk_key(c): chunk_hash(c) for c in chunks},
    }
    with open(index_dir / INTEGRITY_FILE, "w", encoding="utf-8") as f:
        json.dump(record, f, indent=0, sort_keys=True)
    return record


def check_chunks(chunks, baseline=None, allowed_sources=None):
    """Return a list of (chunk_key, reason) for chunks that fail the allowlist or integrity layer."""
    allowed = ALLOWED_SOURCES if allowed_sources is None else allowed_sources
    known = (baseline or {}).get("chunks")
    problems = []
    for c in chunks:
        key = chunk_key(c)
        if c.get("source") not in allowed:
            problems.append((key, "source_not_allowed"))
        if known is not None:
            if key not in known:
                problems.append((key, "unknown_chunk"))
            elif known[key] != chunk_hash(c):
                problems.append((key, "modified_chunk"))
    if known is not None:
        present = {chunk_key(c) for c in chunks}
        for key in known:
            if key not in present:
                problems.append((key, "missing_chunk"))
    return problems


def verify_index(index_dir=INDEX_DIR, require_file=False):
    """Check the saved index against integrity.json. Returns {'ok': bool, 'problems': [...]}.

    With require_file=False (the default, used when a Retriever starts) an index without an
    integrity.json is accepted, so small test indexes keep working. The CLI and CI use require_file=True.
    """
    index_dir = Path(index_dir)
    path = index_dir / INTEGRITY_FILE
    if not path.exists():
        if require_file:
            return {"ok": False, "problems": [("-", "integrity_file_missing")]}
        return {"ok": True, "problems": [], "checked": False}
    with open(path, encoding="utf-8") as f:
        baseline = json.load(f)
    chunks = load_chunks(index_dir)
    problems = check_chunks(chunks, baseline)
    if _sha256_file(index_dir / "vectors.npy") != baseline.get("vectors_sha256"):
        problems.append(("vectors.npy", "vectors_changed"))
    try:
        import numpy as np
        n_vectors = np.load(index_dir / "vectors.npy", mmap_mode="r").shape[0]
        if n_vectors != len(chunks):
            problems.append(("vectors.npy", "vector_count_differs_from_chunks"))
    except Exception as exc:  # numpy missing or file unreadable
        problems.append(("vectors.npy", "unreadable: " + type(exc).__name__))
    return {"ok": not problems, "problems": problems}


# ------------------------------------------------------------------------- CLI

def _main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--index-dir", default=str(INDEX_DIR))
    ap.add_argument("--write-integrity", action="store_true")
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--scan-index", action="store_true")
    args = ap.parse_args(argv)

    if args.write_integrity:
        rec = write_integrity(args.index_dir)
        print("integrity.json written for", rec["n_chunks"], "chunks")
    if args.verify:
        res = verify_index(args.index_dir, require_file=True)
        print("integrity OK" if res["ok"] else "INTEGRITY PROBLEMS: " + str(res["problems"][:10]))
        if not res["ok"]:
            return 1
    if args.scan_index:
        chunks = load_chunks(args.index_dir)
        sources = {}
        for c in chunks:
            sources[c.get("source")] = sources.get(c.get("source"), 0) + 1
        print("sources in the index:", sources)
        print("not in ALLOWED_SOURCES:", sorted(s for s in sources if s not in ALLOWED_SOURCES) or "none")
        flagged = [(chunk_key(c), scan_text(c.get("text", ""))) for c in chunks if c.get("id") not in REVIEWED_IDS]
        flagged = [f for f in flagged if f[1]]
        print("chunks flagged by the content scan:", len(flagged), "of", len(chunks))
        for key, flags in flagged[:15]:
            print("  ", key, flags)
    if not (args.write_integrity or args.verify or args.scan_index):
        ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(_main())