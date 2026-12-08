"""Contrat 3 : generate(prompt, model, params) via une API compatible OpenAI (Ollama ou vLLM)."""
import json
import os
import time
import urllib.request

BASE_URL = os.environ.get("LLM_BASE_URL", "http://localhost:11434").rstrip("/")


def _memory_mb(model):
    """Memoire du modele charge, via l'API Ollama. None si indisponible (ex. vLLM)."""
    try:
        with urllib.request.urlopen(BASE_URL + "/api/ps", timeout=10) as r:
            for m in json.load(r).get("models", []):
                if model in (m.get("name"), m.get("model")):
                    return round(m["size"] / 1024 ** 2, 1)
    except (OSError, ValueError, KeyError):
        pass
    return None


def generate(prompt: str, model: str, params: dict) -> dict:
    body = {"model": model, "messages": [{"role": "user", "content": prompt}],
            "stream": True, "stream_options": {"include_usage": True}, **params}
    req = urllib.request.Request(BASE_URL + "/v1/chat/completions",
                                 data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    start, first, parts, tokens = time.perf_counter(), None, [], None
    with urllib.request.urlopen(req, timeout=600) as response:
        for raw in response:
            line = raw.decode("utf-8").strip()
            if not line.startswith("data:"):
                continue
            data = line[5:].strip()
            if data == "[DONE]":
                break
            chunk = json.loads(data)
            if "error" in chunk:
                raise RuntimeError(chunk["error"])
            if chunk.get("usage"):
                tokens = chunk["usage"].get("completion_tokens")
            for choice in chunk.get("choices", []):
                piece = choice.get("delta", {}).get("content")
                if piece:
                    first = first or time.perf_counter()
                    parts.append(piece)
    end = time.perf_counter()
    speed = tokens / (end - first) if tokens and first and end > first else None
    return {"text": "".join(parts), "ttft_s": first - start if first else None,
            "tokens_per_s": speed, "memory_mb": _memory_mb(model)}
