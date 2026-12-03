from __future__ import annotations

import json
import urllib.error
import urllib.request


class OllamaClient:
    def __init__(self, base_url: str, model: str, timeout: float = 3.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout

    def health(self) -> tuple[bool, str]:
        try:
            with urllib.request.urlopen(
                f"{self.base_url}/api/tags", timeout=self.timeout
            ) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            return False, str(exc)
        models = {item.get("name") for item in payload.get("models", [])}
        if self.model not in models:
            return True, f"Ollama reachable, model '{self.model}' not found"
        return True, f"Ollama reachable, model '{self.model}' available"
