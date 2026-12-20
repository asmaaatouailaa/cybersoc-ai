"""Pont entre le backend et l'agent d'Asmaa (agents/graph.py).

L'agent propose, le backend valide, un humain approuve, le sandbox exécute.
Import paresseux : le backend démarre même si les dépendances de l'agent sont absentes.
"""
import os
import sys
from pathlib import Path
from inventory import KNOWN_HOSTS

ROOT = Path(__file__).resolve().parents[2]            # racine du dépôt (là où se trouve agents/)
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

# Seuls les champs du contrat 1 sont envoyés à l'agent (jamais d'étiquette : label, severity...)
ALERT_KEYS = ["alert_id", "timestamp", "source", "rule_id", "rule_title", "host", "user",
              "src_ip", "dst_ip", "process", "command_line", "raw_log"]


class AgentUnavailable(RuntimeError):
    """Les dépendances de l'agent ne sont pas installées."""


def _graph():
    try:
        from agents import graph
    except ImportError as e:
        raise AgentUnavailable(f"Agent indisponible : {e}") from e
    return graph


def _agent_kwargs(g) -> dict:
    """AGENT_MODE=rules (défaut) : mode règles, sans modèle. AGENT_MODE=full : SLM + RAG."""
    if os.environ.get("AGENT_MODE", "rules") != "full":
        return {}
    try:
        from agents.llm import OllamaLLM
        from agents.rag import RagAgent
    except ImportError as e:
        raise AgentUnavailable(f"Mode full indisponible : {e}") from e
    model = os.environ.get("SLM_MODEL") or getattr(g, "SLM_MODEL", "cybersoc-slm-nf4")
    return {"slm": OllamaLLM(model), "rag": RagAgent()}


def start_investigation(alert: dict):
    g = _graph()
    payload = {k: alert.get(k) for k in ALERT_KEYS if alert.get(k) is not None}
    # known_hosts : l'inventaire du backend, pour qu'un hôte inconnu ne soit jamais isolé
    return g.run_investigation(payload, known_hosts=set(KNOWN_HOSTS), **_agent_kwargs(g))




def resume_investigation(incident_id: str, decisions: dict):
    return _graph().resume_investigation(incident_id, decisions)