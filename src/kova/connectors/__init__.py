"""Connectors: the services (Gmail, Slack, …) whose tools Kova exposes to agents."""

from kova.connectors.base import Connector, ToolRegistry, tool

__all__ = ["Connector", "ToolRegistry", "tool"]
