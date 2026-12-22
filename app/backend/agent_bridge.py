"""Pont entre le backend et l'agent d'Asmaa (agents/graph.py).

L'agent propose, le backend valide, un humain approuve, le sandbox exécute.
Import paresseux : le backend démarre même si les dépendances de l'agent sont absentes.
"""
import json
import os
import sys
import urllib.request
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


def _check_model(model: str) -> None:
    """Mode full : le modèle doit exister dans Ollama. Sans ce contrôle, l'agent se replie en silence
    sur « needs_review » (sécurité par défaut) et l'écran semble fonctionner alors que le modèle n'est pas utilisé."""
    base = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
    try:
        with urllib.request.urlopen(base + "/api/tags", timeout=3) as r:
            names = {m.get("name", "") for m in json.load(r).get("models", [])}
    except Exception as e:
        raise AgentUnavailable(f"Ollama injoignable ({base}) : {e}") from e
    if model not in names and f"{model}:latest" not in names:
        raise AgentUnavailable(f"Modèle « {model} » absent d'Ollama (installés : {sorted(names)})")


def _agent_kwargs() -> dict:
    """AGENT_MODE=rules (défaut) : mode règles, sans modèle. AGENT_MODE=full : SLM + RAG.
    Le nom du modèle est celui du dépôt (agents/investigate.py), modifiable avec CYBERSOC_SLM_MODEL."""
    if os.environ.get("AGENT_MODE", "rules") != "full":
        return {}
    try:
        from agents.investigate import SLM_MODEL
        from agents.llm import OllamaLLM
        from agents.rag import RagAgent
    except ImportError as e:
        raise AgentUnavailable(f"Mode full indisponible : {e}") from e
    _check_model(SLM_MODEL)
    return {"slm": OllamaLLM(SLM_MODEL), "rag": RagAgent()}


def injection_findings(alert: dict) -> list[str]:
    """Détection d'injection de prompt avec la garde de l'agent (agents/guard.py), pour la défense en profondeur."""
    try:
        from agents.guard import scan_alert
        from schemas.models import Alert
    except ImportError:
        return []
    payload = {k: alert.get(k) for k in ALERT_KEYS if alert.get(k) is not None}
    return list(scan_alert(Alert.model_validate(payload)))


def start_investigation(alert: dict):
    g = _graph()
    payload = {k: alert.get(k) for k in ALERT_KEYS if alert.get(k) is not None}
    # known_hosts : l'inventaire du backend, pour qu'un hôte inconnu ne soit jamais isolé
    return g.run_investigation(payload, known_hosts=set(KNOWN_HOSTS), **_agent_kwargs())


def resume_investigation(incident_id: str, decisions: dict):
    return _graph().resume_investigation(incident_id, decisions)