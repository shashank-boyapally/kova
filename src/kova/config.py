"""Runtime settings, read from ``KOVA_*`` environment variables (or a ``.env`` file)."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlsplit

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

from kova.vault import Vault, VaultError


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="KOVA_", env_file=".env", extra="ignore")

    public_url: str = "http://localhost:8080"
    """The URL agents use to reach Kova (scheme + host + optional port, no path)."""

    host: str = "127.0.0.1"
    port: int = 8080

    database_url: str = "sqlite+aiosqlite:///./kova.db"

    master_key: SecretStr | None = None
    """Seals connector credentials. Generate with ``kova keys generate``; back it up."""

    master_key_file: Path | None = None
    """Alternative to ``master_key``: read it from a file (Docker/Kubernetes secrets)."""

    retired_master_keys: SecretStr | None = None
    """Comma-separated old master keys, kept only to open what they sealed until ``kova keys rotate``."""

    google_client_id: str | None = None
    google_client_secret: SecretStr | None = None
    """Your Google OAuth client (enables the Gmail and Google Drive connectors)."""

    slack_client_id: str | None = None
    slack_client_secret: SecretStr | None = None
    """Your Slack app's OAuth credentials (enables the Slack connector)."""

    def load_vault(self) -> Vault:
        if self.master_key is not None and self.master_key.get_secret_value().strip():
            current = self.master_key.get_secret_value()
        elif self.master_key_file is not None:
            current = self.master_key_file.read_text().strip()
        else:
            raise VaultError(
                "no master key configured: run `kova keys generate` and set KOVA_MASTER_KEY (or KOVA_MASTER_KEY_FILE)"
            )
        retired = self.retired_master_keys.get_secret_value().split(",") if self.retired_master_keys else []
        return Vault(current, [k for k in (r.strip() for r in retired) if k])

    def has_master_key(self) -> bool:
        has_value = self.master_key is not None and bool(self.master_key.get_secret_value().strip())
        return has_value or self.master_key_file is not None

    @property
    def base_url(self) -> str:
        return self.public_url.rstrip("/")

    @property
    def mcp_url(self) -> str:
        """The MCP resource URL; tokens are bound to exactly this value."""
        return f"{self.base_url}/mcp"

    @property
    def public_host(self) -> str:
        """``host[:port]`` as it appears in the ``Host`` header of requests to ``public_url``."""
        return urlsplit(self.base_url).netloc
