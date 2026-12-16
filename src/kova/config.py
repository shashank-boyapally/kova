"""Runtime settings, read from ``KOVA_*`` environment variables (or a ``.env`` file)."""

from __future__ import annotations

from urllib.parse import urlsplit

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="KOVA_", env_file=".env", extra="ignore")

    public_url: str = "http://localhost:8080"
    """The URL agents use to reach Kova (scheme + host + optional port, no path)."""

    host: str = "127.0.0.1"
    port: int = 8080

    database_url: str = "sqlite+aiosqlite:///./kova.db"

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
