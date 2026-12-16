from __future__ import annotations

import socket
import threading
import time
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path

import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from kova.app import create_app
from kova.config import Settings
from kova.connectors import Connector, tool
from kova.db import Database
from kova.store import Store
from kova.vault import Vault, generate_master_key


class Alpha(Connector):
    provider = "alpha"
    display_name = "Alpha"

    @tool(description="Read an alpha item.")
    async def read(self, item: str) -> str:
        return f"alpha:{item}"

    @tool(description="Which alpha account am I using?")
    async def account(self) -> str:
        return (await self.credentials())["account"]


class Beta(Connector):
    provider = "beta"
    display_name = "Beta"

    @tool(description="Write a beta item.", read_only=False)
    async def write(self, text: str) -> str:
        return f"beta:{text}"


@pytest.fixture
def db_url(tmp_path: Path) -> str:
    return f"sqlite+aiosqlite:///{tmp_path / 'kova.db'}"


@pytest.fixture(scope="session")
def master_key() -> str:
    return generate_master_key()


@pytest.fixture
async def store(db_url: str, master_key: str) -> AsyncIterator[Store]:
    db = Database(db_url)
    await db.create_all()
    yield Store(db, Vault(master_key))
    await db.dispose()


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@dataclass
class RunningKova:
    base_url: str

    @property
    def mcp_url(self) -> str:
        return f"{self.base_url}/mcp"


def run_kova(db_url: str, master_key: str, connectors: list[Connector]) -> Iterator[RunningKova]:
    """A real Kova server over HTTP, in a background thread."""
    port = _free_port()
    base = f"http://127.0.0.1:{port}"
    settings = Settings(public_url=base, database_url=db_url, host="127.0.0.1", port=port, master_key=master_key)
    server = uvicorn.Server(uvicorn.Config(create_app(settings, connectors=connectors), port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        if time.monotonic() > deadline:
            raise RuntimeError("Kova test server did not start")
        time.sleep(0.02)
    yield RunningKova(base_url=base)
    server.should_exit = True
    thread.join(timeout=5)


@pytest.fixture
def kova_server(db_url: str, master_key: str) -> Iterator[RunningKova]:
    """Kova with the test-only Alpha and Beta connectors."""
    yield from run_kova(db_url, master_key, [Alpha(), Beta()])


@asynccontextmanager
async def mcp_client(url: str, token: str) -> AsyncIterator[Client]:
    async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}) as http:
        async with Client(streamable_http_client(url, http_client=http)) as client:
            yield client
