"""Which connectors this Kova instance offers, based on the OAuth apps it has been given."""

from __future__ import annotations

import httpx

from kova.config import Settings
from kova.connectors.base import Connector
from kova.connectors.google import Drive, Gmail
from kova.connectors.oauth import OAuthApp
from kova.connectors.slack import Slack

KNOWN_PROVIDERS = {"gmail": "Gmail", "gdrive": "Google Drive", "slack": "Slack"}


def configured_connectors(settings: Settings, *, http: httpx.AsyncClient | None = None) -> list[Connector]:
    connectors: list[Connector] = []
    if settings.google_client_id and settings.google_client_secret:
        google = OAuthApp(settings.google_client_id, settings.google_client_secret.get_secret_value())
        connectors += [Gmail(google, http=http), Drive(google, http=http)]
    if settings.slack_client_id and settings.slack_client_secret:
        slack = OAuthApp(settings.slack_client_id, settings.slack_client_secret.get_secret_value())
        connectors.append(Slack(slack, http=http))
    return connectors
