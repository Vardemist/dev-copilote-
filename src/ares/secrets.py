from __future__ import annotations


class SecretStore:
    """Store secrets with the platform keyring. Secrets are never persisted by ARES."""

    SERVICE = "ARES"

    def __init__(self) -> None:
        try:
            import keyring
        except ImportError as exc:
            raise RuntimeError("The keyring dependency is not installed") from exc
        self._keyring = keyring

    def get(self, name: str) -> str | None:
        return self._keyring.get_password(self.SERVICE, name)

    def set(self, name: str, value: str) -> None:
        if not name or not value:
            raise ValueError("Secret name and value are required")
        self._keyring.set_password(self.SERVICE, name, value)

    def delete(self, name: str) -> None:
        self._keyring.delete_password(self.SERVICE, name)
