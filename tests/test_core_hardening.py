from __future__ import annotations

import io
import json
import logging
import sys
import types
from pathlib import Path

import pytest

from ares.ai import OllamaClient
from ares.config import NetworkMode, load_settings, resolve_home
from ares.logging import RedactingFormatter, redact
from ares.security import ActionLevel, authorize
from ares.secrets import SecretStore


@pytest.mark.parametrize(
    ("action", "level", "scope", "expected"),
    [
        ("local_analysis", ActionLevel.PASSIVE, False, True),
        ("report_generation", ActionLevel.PASSIVE, False, True),
        ("passive_recon", ActionLevel.PASSIVE, True, True),
        ("passive_recon", ActionLevel.PASSIVE, False, False),
        ("http_head", ActionLevel.SENSITIVE, True, True),
        ("http_head", ActionLevel.SENSITIVE, False, False),
        ("active_scan", ActionLevel.SENSITIVE, True, True),
        ("active_scan", ActionLevel.SENSITIVE, False, False),
        ("denial_of_service", ActionLevel.PASSIVE, True, False),
        ("data_exfiltration", ActionLevel.SENSITIVE, True, False),
        ("out_of_scope_testing", ActionLevel.SENSITIVE, True, False),
        ("local_analysis", ActionLevel.FORBIDDEN, True, False),
        ("unknown_action", ActionLevel.PASSIVE, True, False),
    ],
)
def test_authorization_policy_is_deny_by_default(
    action: str, level: ActionLevel, scope: bool, expected: bool
) -> None:
    assert authorize(action, level, scope) is expected


def test_resolve_home_prefers_explicit_ares_home(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    home = tmp_path / "custom-home"
    monkeypatch.setenv("ARES_HOME", str(home))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "windows"))
    assert resolve_home() == home.resolve()


def test_resolve_home_uses_local_app_data_on_windows(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("ARES_HOME", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    assert resolve_home() == (tmp_path / "local" / "ARES").resolve()


def test_settings_paths_and_ollama_defaults(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("ARES_HOME", str(tmp_path / "ares"))
    monkeypatch.delenv("ARES_OLLAMA_URL", raising=False)
    monkeypatch.delenv("ARES_OLLAMA_MODEL", raising=False)
    monkeypatch.delenv("ARES_OLLAMA_EMBEDDING_MODEL", raising=False)
    monkeypatch.delenv("ARES_NETWORK_MODE", raising=False)

    settings = load_settings()

    assert settings.db_path == settings.home / "data" / "ares.db"
    assert settings.log_path == settings.home / "logs" / "ares.log"
    assert settings.backup_dir == settings.home / "backups"
    assert settings.ollama_url == "http://127.0.0.1:11434"
    assert settings.ollama_model == "qwen2.5:7b"
    assert settings.network_mode is NetworkMode.DIRECT


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("offline", NetworkMode.OFFLINE),
        ("tor", NetworkMode.TOR),
        ("direct", NetworkMode.DIRECT),
        ("INVALID", NetworkMode.DIRECT),
    ],
)
def test_network_mode_is_normalized_and_invalid_value_falls_back_safely(
    monkeypatch: pytest.MonkeyPatch, raw: str, expected: NetworkMode
) -> None:
    monkeypatch.setenv("ARES_NETWORK_MODE", raw)
    assert load_settings().network_mode is expected


def test_ollama_url_is_normalized_and_embedding_model_is_optional(
    monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ARES_OLLAMA_URL", "http://127.0.0.1:11434///")
    monkeypatch.setenv("ARES_OLLAMA_EMBEDDING_MODEL", "nomic-embed-text")
    settings = load_settings()
    assert settings.ollama_url == "http://127.0.0.1:11434"
    assert settings.ollama_embedding_model == "nomic-embed-text"


def test_secret_store_uses_keyring_and_never_accepts_empty_values(
    monkeypatch: pytest.MonkeyPatch
) -> None:
    values: dict[tuple[str, str], str] = {}
    fake_keyring = types.SimpleNamespace(
        get_password=lambda service, name: values.get((service, name)),
        set_password=lambda service, name, value: values.__setitem__(
            (service, name), value
        ),
        delete_password=lambda service, name: values.pop((service, name)),
    )
    monkeypatch.setitem(sys.modules, "keyring", fake_keyring)

    store = SecretStore()
    store.set("hackerone-token", "secret-value")
    assert store.get("hackerone-token") == "secret-value"
    assert ("ARES", "hackerone-token") in values

    with pytest.raises(ValueError):
        store.set("", "value")
    with pytest.raises(ValueError):
        store.set("name", "")

    store.delete("hackerone-token")
    assert store.get("hackerone-token") is None


def test_secret_store_reports_missing_keyring_dependency(
    monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "keyring", None)
    with pytest.raises(RuntimeError, match="keyring dependency"):
        SecretStore()


@pytest.mark.parametrize(
    "message",
    [
        "Authorization: Bearer abc123",
        "cookie=session-secret",
        "api_key=abc123",
        "password: hunter2",
        "secret=do-not-log",
        "token: xyz",
    ],
)
def test_log_redaction_removes_sensitive_values(message: str) -> None:
    redacted = redact(message)
    assert "[REDACTED]" in redacted
    for secret in ("abc123", "session-secret", "hunter2", "do-not-log", "xyz"):
        assert secret not in redacted


def test_redacting_formatter_redacts_message_and_arguments() -> None:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(RedactingFormatter("%(message)s"))
    logger = logging.Logger("ares-test")
    logger.addHandler(handler)

    logger.warning("token=%s", "super-secret-token")

    output = stream.getvalue()
    assert "super-secret-token" not in output
    assert "[REDACTED]" in output


class _FakeResponse:
    def __init__(self, payload: object) -> None:
        self.payload = payload

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *_: object) -> None:
        return None

    def read(self) -> bytes:
        return json.dumps(self.payload).encode("utf-8")


def test_ollama_health_reports_model_available(
    monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake_urlopen(url: str, timeout: float) -> _FakeResponse:
        assert url == "http://127.0.0.1:11434/api/tags"
        assert timeout == 2.5
        return _FakeResponse({"models": [{"name": "qwen2.5:7b"}]})

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    assert OllamaClient(
        "http://127.0.0.1:11434/", "qwen2.5:7b", timeout=2.5
    ).health() == (True, "Ollama reachable, model 'qwen2.5:7b' available")


def test_ollama_health_distinguishes_missing_model(
    monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "urllib.request.urlopen",
        lambda *_args, **_kwargs: _FakeResponse(
            {"models": [{"name": "llama3:8b"}]}
        ),
    )
    ok, message = OllamaClient("http://localhost:11434", "qwen2.5:7b").health()
    assert ok is True
    assert "not found" in message


def test_ollama_health_handles_invalid_json(
    monkeypatch: pytest.MonkeyPatch
) -> None:
    class InvalidJson(_FakeResponse):
        def read(self) -> bytes:
            return b"{not-json"

    monkeypatch.setattr(
        "urllib.request.urlopen", lambda *_args, **_kwargs: InvalidJson(None)
    )
    ok, message = OllamaClient("http://localhost:11434", "qwen2.5:7b").health()
    assert ok is False
    assert message
