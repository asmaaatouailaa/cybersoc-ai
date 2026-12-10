"""RAG agent (W3, issue #12): Soukaina's hybrid retriever -> Evidence for the graph.

Builds a search query from the alert, calls cybersoc.rag.retriever.Retriever
(modes: none | vector | graph | hybrid) and turns each source into an Evidence
(source = kind, ref_id = ATT&CK / Sigma id, text, score).
Retrieved text is checked with the prompt-injection guard (spec §3 RAG poisoning):
suspicious passages are kept but clearly flagged, and listed in the result.
If retrieval fails (missing index, model, Neo4j...), the graph continues without evidence.
"""

import re
import sys
from pathlib import Path

from agents.guard import clean_text, scan_text
from schemas.models import Alert, Evidence

MODES = ("none", "vector", "graph", "hybrid")
QUERY_CHARS = 300
_CTX_PREFIX = re.compile(r"^\[\d+\]\s*\([^)]*\)\s*")


def default_retriever():
    """Soukaina's Retriever with its defaults (BGE index + Neo4j or graph snapshot)."""
    src = str(Path(__file__).resolve().parents[1] / "src")
    if src not in sys.path:
        sys.path.insert(0, src)
    from cybersoc.rag.retriever import Retriever
    return Retriever()


def alert_query(alert: Alert) -> str:
    """Short search query from the alert: what happened and how."""
    parts = [alert.rule_title, alert.process, alert.command_line]
    return clean_text(" ".join(p for p in parts if p), max_chars=QUERY_CHARS)


def to_evidence(result: dict) -> tuple[list[Evidence], list[str]]:
    """Map retriever sources + context lines to Evidence; return (evidence, flagged ids)."""
    lines = [line for line in result.get("context", "").split("\n") if line.strip()]
    evidence, flagged = [], []
    for i, src in enumerate(result.get("sources", [])):
        text = _CTX_PREFIX.sub("", lines[i]) if i < len(lines) else ""
        text = clean_text(text) or f"{src.get('type', 'item')} {src.get('id', '')}".strip()
        if scan_text(text):
            flagged.append(str(src.get("id")))
            text = "[flagged: possible injection in retrieved text] " + text
        score = src.get("score")
        evidence.append(Evidence(source=str(src.get("type", "retriever")), ref_id=str(src.get("id")),
                                 text=text, score=max(0.0, float(score)) if score is not None else None))
    return evidence, flagged

# Alerts: vector k=5 (Soukaina's eval: 44% vs 33% hybrid). Analyst questions use mode="hybrid".
class RagAgent:
    def __init__(self, retriever=None, mode: str = "vector", k: int = 5):
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        self._retriever = retriever
        self.mode, self.k = mode, k

    @property
    def retriever(self):
        if self._retriever is None:
            self._retriever = default_retriever()
        return self._retriever

    def __call__(self, alert: Alert) -> tuple[list[Evidence], dict]:
        info = {"mode": self.mode, "k": self.k, "query": alert_query(alert)}
        try:
            result = self.retriever.retrieve(info["query"], self.mode, self.k)
        except Exception as exc:  # noqa: BLE001 - index/model/Neo4j down must never break the investigation
            info["warning"] = f"retrieval failed ({type(exc).__name__}: {exc})"[:300]
            return [], info
        evidence, flagged = to_evidence(result)
        info["latency_ms"] = result.get("latency_ms")
        info["flagged"] = flagged
        if result.get("warning"):
            info["warning"] = result["warning"]
        return evidence, info