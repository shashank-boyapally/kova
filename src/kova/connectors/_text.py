"""Small helpers for turning provider payloads into text an agent can read."""

from __future__ import annotations

import re
from html.parser import HTMLParser

from mcp.server.mcpserver.exceptions import ToolError

MAX_TEXT_CHARS = 20_000


class _TextExtractor(HTMLParser):
    _SKIP = {"script", "style", "head", "title"}
    _BREAK = {"br", "p", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "table", "blockquote"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skipping = 0

    def handle_starttag(self, tag, attrs):
        if tag in self._SKIP:
            self._skipping += 1
        elif tag in self._BREAK:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in self._SKIP and self._skipping:
            self._skipping -= 1
        elif tag in self._BREAK:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self._skipping:
            self.parts.append(data)


def html_to_text(html: str) -> str:
    parser = _TextExtractor()
    parser.feed(html)
    parser.close()
    text = "".join(parser.parts)
    text = re.sub(r"[ \t\r\f\v]+", " ", text)
    return re.sub(r"\n\s*\n+", "\n\n", text).strip()


def truncate(text: str, limit: int = MAX_TEXT_CHARS) -> tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    return text[:limit], True


def clamp(value: int, low: int, high: int) -> int:
    return max(low, min(high, value))


_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,200}$")


def safe_id(value: str, what: str = "id") -> str:
    """Ids from agents end up in URL paths: allow only the characters provider ids use."""
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ToolError(f"invalid {what}")
    return value
