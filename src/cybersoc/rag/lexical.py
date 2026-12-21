"""Keyword search (BM25) over the knowledge-base chunks.

The embedding model understands meaning but blurs exact names (Akagi.exe, winSAT.exe, fodhelper.exe), and
Sigma rules are full of exact names. This index scores chunks by the words they share with the query, so a
rule that names the same program as the alert comes up. It is built in memory from chunks that kb_guard has
already verified, so it adds no file and no new thing to protect.

    idx = LexicalIndex(chunks)          # chunks: list of {"id", "text", ...}
    idx.top("Akagi.exe 58 cmd.exe", 50) # -> [chunk ids, best first]
"""
import math
import re
from collections import Counter, defaultdict

_TOKEN = re.compile(r"[a-z0-9]+")
_PREFIX = re.compile(r"^Sysmon [^.]*\.\s*")      # "Sysmon process creation." starts every alert query: noise


def tokens(text):
    return [t for t in _TOKEN.findall(str(text).lower()) if len(t) >= 3]


def query_tokens(query):
    """Words of the query, without the generic "Sysmon <event>." opening."""
    return tokens(_PREFIX.sub("", str(query)))


class LexicalIndex:
    def __init__(self, chunks, k1=1.5, b=0.75):
        self.k1, self.b = k1, b
        self.length, self.post = {}, defaultdict(list)
        for c in chunks:
            tf = Counter(tokens(c.get("text", "")))
            self.length[c["id"]] = sum(tf.values())
            for t, f in tf.items():
                self.post[t].append((c["id"], f))
        self.n = len(self.length)
        self.avg = sum(self.length.values()) / max(self.n, 1)

    def top(self, query, k=50):
        score = defaultdict(float)
        for t in set(query_tokens(query)):
            posts = self.post.get(t)
            if not posts:
                continue
            idf = math.log(1 + (self.n - len(posts) + 0.5) / (len(posts) + 0.5))
            for cid, f in posts:
                denom = f + self.k1 * (1 - self.b + self.b * self.length[cid] / self.avg)
                score[cid] += idf * f * (self.k1 + 1) / denom
        return [(cid, s) for cid, s in sorted(score.items(), key=lambda x: -x[1])[:k]]