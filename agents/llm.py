"""Minimal LLM client for CyberSOC AI (W3, issue #12).

Talks to a local Ollama server through its REST API using only the standard
library (no extra dependency). Any object with `name` and `chat(system, user) -> str`
can be used as the LLM, which is how the tests plug in a fake model.
"""

import json
import os
import urllib.error
import urllib.request
from typing import Protocol


class LLM(Protocol):
    name: str

    def chat(self, system: str, user: str) -> str: ...


class LLMError(RuntimeError):
    """The model could not be reached or returned an unusable response."""


class OllamaLLM:
    def __init__(self, model: str | None = None, base_url: str | None = None,
                 timeout: float = 120.0, temperature: float = 0.0):
        self.model = model or os.getenv("CYBERSOC_LLM_MODEL", "qwen2.5:3b")
        self.base_url = (base_url or os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")).rstrip("/")
        self.timeout = timeout
        self.temperature = temperature
        self.name = f"ollama/{self.model}"
        self.last_usage: dict = {}  # tokens of the last call (W6 token cost)

    def chat(self, system: str, user: str) -> str:
        self.last_usage = {}  # reset, so a failed call never reuses the previous call's tokens
        # An empty system prompt is left out on purpose: the Modelfile then inserts Qwen's
        # default system message, which is the setup cybersoc-slm-nf4 was fine-tuned with.
        messages = [{"role": "user", "content": user}]
        if system:
            messages.insert(0, {"role": "system", "content": system})
        payload = {
            "model": self.model,
            "stream": False,
            "format": "json",  # ask Ollama for a JSON answer
            "options": {"temperature": self.temperature},
            "messages": messages,
        }
        request = urllib.request.Request(
            f"{self.base_url}/api/chat", data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = json.loads(response.read().decode("utf-8"))
            self.last_usage = {"prompt_tokens": body.get("prompt_eval_count", 0),
                               "completion_tokens": body.get("eval_count", 0)}
            return body["message"]["content"]
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError,
                KeyError, TypeError) as exc:
            raise LLMError(f"{self.name} unavailable: {exc}") from exc
