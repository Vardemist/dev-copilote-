from __future__ import annotations

import ipaddress
import json
import math
import urllib.error
import urllib.parse
import urllib.request
from contextlib import closing
from dataclasses import dataclass
from typing import Mapping, Protocol, Sequence


MAX_OLLAMA_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_EMBEDDING_BATCH = 32
MAX_EMBEDDING_TEXT_CHARS = 32_000
MAX_GENERATION_CONTEXT_CHARS = 100_000


class OllamaRagError(RuntimeError):
    """Raised when the local Ollama API cannot satisfy a RAG operation."""


@dataclass(frozen=True)
class EmbeddingIdentity:
    provider: str
    model: str
    model_digest: str


@dataclass(frozen=True)
class EmbeddingBatch:
    identity: EmbeddingIdentity
    vectors: tuple[tuple[float, ...], ...]


@dataclass(frozen=True)
class ChatGeneration:
    model: str
    text: str
    done: bool


class HttpRequester(Protocol):
    def __call__(
        self, request: urllib.request.Request, timeout: float
    ) -> object: ...


class OllamaLocalClient:
    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = 60.0,
        requester: HttpRequester | None = None,
    ) -> None:
        if not 0 < timeout <= 180:
            raise ValueError("Ollama timeout must be between 0 and 180 seconds")
        self.base_url = _validate_local_base_url(base_url)
        self.timeout = timeout
        self.requester = requester

    def list_models(self) -> tuple[dict[str, object], ...]:
        payload = self._request_json("GET", "/api/tags")
        models = payload.get("models")
        if not isinstance(models, list):
            raise OllamaRagError("Ollama returned an invalid model list")
        normalized: list[dict[str, object]] = []
        for item in models:
            if not isinstance(item, dict):
                raise OllamaRagError("Ollama returned a malformed model entry")
            name, digest = item.get("name"), item.get("digest")
            if isinstance(name, str) and isinstance(digest, str):
                normalized.append(
                    {
                        "name": name,
                        "digest": digest,
                        "size": item.get("size"),
                        "details": item.get("details", {}),
                    }
                )
        return tuple(normalized)

    def model_identity(self, model: str) -> EmbeddingIdentity:
        if not model.strip() or len(model) > 200:
            raise ValueError("Ollama model name is required and limited to 200 characters")
        for entry in self.list_models():
            if entry["name"] == model:
                return EmbeddingIdentity(
                    provider="ollama",
                    model=model,
                    model_digest=str(entry["digest"]),
                )
        raise OllamaRagError(f"Ollama model {model!r} is not available locally")

    def embed(
        self,
        model: str,
        texts: Sequence[str],
        *,
        expected_identity: EmbeddingIdentity | None = None,
    ) -> EmbeddingBatch:
        if not 1 <= len(texts) <= MAX_EMBEDDING_BATCH:
            raise ValueError(
                f"Embedding batches must contain 1 to {MAX_EMBEDDING_BATCH} texts"
            )
        if any(not text.strip() or len(text) > MAX_EMBEDDING_TEXT_CHARS for text in texts):
            raise ValueError("Embedding texts must be non-empty and within size limits")
        identity = self.model_identity(model)
        if expected_identity is not None and identity != expected_identity:
            raise OllamaRagError("Ollama embedding model changed during indexing")
        payload = self._request_json(
            "POST",
            "/api/embed",
            {"model": model, "input": list(texts), "truncate": False},
        )
        response_model = payload.get("model")
        if response_model is not None and response_model != model:
            raise OllamaRagError("Ollama embedded text with an unexpected model")
        raw_vectors = payload.get("embeddings")
        if not isinstance(raw_vectors, list) or len(raw_vectors) != len(texts):
            raise OllamaRagError("Ollama returned an incomplete embedding batch")
        vectors = tuple(_validate_vector(vector) for vector in raw_vectors)
        dimensions = {len(vector) for vector in vectors}
        if len(dimensions) != 1:
            raise OllamaRagError("Ollama returned vectors with inconsistent dimensions")
        if self.model_identity(model) != identity:
            raise OllamaRagError("Ollama embedding model changed during indexing")
        return EmbeddingBatch(identity=identity, vectors=vectors)

    def chat(
        self,
        model: str,
        *,
        system_prompt: str,
        user_prompt: str,
        context_chars: int,
    ) -> ChatGeneration:
        if context_chars <= 0 or context_chars > MAX_GENERATION_CONTEXT_CHARS:
            raise ValueError("RAG context limit must be between 1 and 100000 characters")
        self.model_identity(model)
        payload = self._request_json(
            "POST",
            "/api/chat",
            {
                "model": model,
                "stream": False,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "options": {"num_ctx": max(256, context_chars // 2)},
            },
        )
        response_model = payload.get("model")
        if response_model is not None and response_model != model:
            raise OllamaRagError("Ollama generated with an unexpected model")
        message = payload.get("message")
        if not isinstance(message, dict) or not isinstance(message.get("content"), str):
            raise OllamaRagError("Ollama returned a malformed chat response")
        if payload.get("done") is not True:
            raise OllamaRagError("Ollama generation was incomplete")
        if payload.get("done_reason") == "length":
            raise OllamaRagError("Ollama generation stopped at its length limit")
        return ChatGeneration(model=model, text=message["content"], done=True)

    def health(self, model: str | None = None) -> tuple[bool, str]:
        try:
            models = self.list_models()
        except (OllamaRagError, OSError, ValueError) as exc:
            return False, str(exc)
        if model is not None:
            if any(entry["name"] == model for entry in models):
                return True, f"Ollama available; model {model!r} is present"
            return True, f"Ollama available; model {model!r} is not installed"
        return True, "Ollama available"

    def _request_json(
        self, method: str, path: str, body: Mapping[str, object] | None = None
    ) -> dict[str, object]:
        data = (
            json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            if body is not None
            else None
        )
        request = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
            method=method,
        )
        try:
            response = self._open(request)
            with closing(response):
                status = int(getattr(response, "status", 200))
                if status != 200:
                    raise OllamaRagError(f"Ollama returned HTTP {status}")
                final = urllib.parse.urlsplit(str(response.geturl()))
                if (
                    final.scheme != urllib.parse.urlsplit(self.base_url).scheme
                    or final.netloc != urllib.parse.urlsplit(self.base_url).netloc
                ):
                    raise OllamaRagError("Ollama redirected to an unexpected URL")
                raw = response.read(MAX_OLLAMA_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            raise OllamaRagError(f"Ollama returned HTTP {exc.code}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise OllamaRagError("Ollama request failed") from exc
        if len(raw) > MAX_OLLAMA_RESPONSE_BYTES:
            raise OllamaRagError("Ollama response exceeded the size limit")
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise OllamaRagError("Ollama returned invalid JSON") from exc
        if not isinstance(payload, dict):
            raise OllamaRagError("Ollama returned an invalid JSON object")
        return payload

    def _open(self, request: urllib.request.Request):
        if self.requester is not None:
            return self.requester(request, self.timeout)
        opener = urllib.request.build_opener(
            _NoRedirect(),
            urllib.request.ProxyHandler({}),
        )
        return opener.open(request, timeout=self.timeout)


class EmbeddingProvider(Protocol):
    def model_identity(self) -> EmbeddingIdentity: ...

    def embed(
        self,
        texts: Sequence[str],
        *,
        expected_identity: EmbeddingIdentity,
    ) -> EmbeddingBatch: ...


class OllamaEmbeddingProvider:
    def __init__(self, client: OllamaLocalClient, model: str) -> None:
        self.client = client
        self.model = model

    def model_identity(self) -> EmbeddingIdentity:
        return self.client.model_identity(self.model)

    def embed(
        self,
        texts: Sequence[str],
        *,
        expected_identity: EmbeddingIdentity,
    ) -> EmbeddingBatch:
        return self.client.embed(
            self.model, texts, expected_identity=expected_identity
        )


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _validate_local_base_url(value: str) -> str:
    try:
        parsed = urllib.parse.urlsplit(value.rstrip("/"))
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Ollama URL is malformed") from exc
    hostname = parsed.hostname
    if (
        parsed.scheme not in {"http", "https"}
        or hostname is None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("RAG only sends document data to a local Ollama endpoint")
    if hostname.lower() != "localhost":
        try:
            if not ipaddress.ip_address(hostname).is_loopback:
                raise ValueError(
                    "RAG only sends document data to a local Ollama endpoint"
                )
        except ValueError as exc:
            if "local Ollama" in str(exc):
                raise
            raise ValueError(
                "RAG only sends document data to a local Ollama endpoint"
            ) from exc
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        netloc = hostname
    else:
        netloc = f"[{hostname}]" if address.version == 6 else hostname
    if port is not None:
        netloc = f"{hostname}:{port}"
        if ":" in hostname:
            netloc = f"[{hostname}]:{port}"
    return urllib.parse.urlunsplit(
        (parsed.scheme.lower(), netloc, "", "", "")
    )


def _validate_vector(value: object) -> tuple[float, ...]:
    if not isinstance(value, list) or not value:
        raise OllamaRagError("Ollama returned an empty embedding vector")
    if any(
        isinstance(item, bool)
        or not isinstance(item, (int, float))
        or not math.isfinite(item)
        for item in value
    ):
        raise OllamaRagError("Ollama returned a non-numeric embedding vector")
    return tuple(float(item) for item in value)
