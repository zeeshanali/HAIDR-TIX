"""Optional read-only MCP server (``pip install 'haidr-tix[mcp]'``).

Exposes :class:`haidr_tix.mcp.tools.IntelTools` to authorised agents. There are no
write tools. Transports:

* ``stdio`` (default): the client launches the process; trust follows the process.
* ``streamable-http``: requires an API key (``Authorization: Bearer <key>``) checked
  against ``HAIDR_TIX_API_KEYS_FILE``, binds to 127.0.0.1 unless told otherwise, and
  refuses to start without configured keys.

Allowed scopes default to ``public``. Set ``HAIDR_TIX_MCP_ALLOWED_SCOPES`` (comma
separated, e.g. ``public,private:soc``) to expose private scopes to trusted agents.
"""

from __future__ import annotations

import os
from typing import Any

from starlette.types import ASGIApp, Receive, Scope, Send

from haidr_tix.api.auth import ApiKeyStore, Role, extract_key
from haidr_tix.config.settings import Settings, get_settings
from haidr_tix.mcp.tools import IntelTools
from haidr_tix.registry.db import engine_from_settings, make_session_factory

TOOL_NAMES = (
    "search_indicators",
    "get_indicator",
    "list_frameworks",
    "detection_coverage",
    "get_detection_rules",
    "sentinel_query_references",
    "mitigation_recommendations",
    "source_provenance",
)


class McpUnavailable(RuntimeError):
    """The optional ``mcp`` dependency is not installed."""


def _server_class() -> Any:
    try:
        from mcp.server.mcpserver import MCPServer

        return MCPServer
    except ImportError:
        try:  # mcp 1.x
            from mcp.server.fastmcp import FastMCP  # type: ignore[attr-defined, unused-ignore]

            return FastMCP
        except ImportError as exc:
            raise McpUnavailable("install the optional extra: pip install 'haidr-tix[mcp]'") from exc


def allowed_scopes_from_env() -> list[str]:
    raw = os.environ.get("HAIDR_TIX_MCP_ALLOWED_SCOPES", "public")
    return [s.strip() for s in raw.split(",") if s.strip()]


def build_tools(settings: Settings | None = None) -> IntelTools:
    settings = settings or get_settings()
    engine = engine_from_settings(settings)
    return IntelTools(make_session_factory(engine), settings, allowed_scopes=allowed_scopes_from_env())


def build_server(tools: IntelTools) -> Any:
    server_cls = _server_class()
    from mcp.types import ToolAnnotations

    server = server_cls(
        name="haidr-tix",
        instructions=(
            "Read-only HAIDR-TIX threat intelligence (https://tix.haidr.net). Results are approved "
            "intelligence with provenance; recommendations are advisory and never enforcement decisions."
        ),
    )
    # Wire (camelCase) names validate on both the 1.x and 2.x SDK models.
    read_only = ToolAnnotations.model_validate(
        {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
    )
    for name in TOOL_NAMES:
        fn = getattr(tools, name)
        server.tool(name=name, description=(fn.__doc__ or name).strip(), annotations=read_only)(fn)
    return server


class ApiKeyGate:
    """ASGI gate requiring a valid reader+ API key for the HTTP transport."""

    def __init__(self, app: ASGIApp, keys: ApiKeyStore) -> None:
        self.app = app
        self.keys = keys

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
            principal = self.keys.authenticate(
                extract_key(headers.get("authorization"), headers.get("x-api-key"))
            )
            if principal is None or not principal.has(Role.READER):
                await send(
                    {
                        "type": "http.response.start",
                        "status": 401,
                        "headers": [(b"content-type", b"application/json"), (b"www-authenticate", b"Bearer")],
                    }
                )
                await send({"type": "http.response.body", "body": b'{"error":"authentication required"}'})
                return
        await self.app(scope, receive, send)


def run(transport: str = "stdio", *, host: str = "127.0.0.1", port: int = 8765) -> None:
    settings = get_settings()
    tools = build_tools(settings)
    server = build_server(tools)
    if transport == "stdio":
        server.run(transport="stdio")
        return
    if transport != "streamable-http":
        raise ValueError("transport must be 'stdio' or 'streamable-http'")
    keys = ApiKeyStore.from_file(settings.api_keys_file)
    if len(keys) == 0:
        raise RuntimeError("refusing to serve MCP over HTTP without API keys (HAIDR_TIX_API_KEYS_FILE)")
    import uvicorn

    try:
        http_app = server.streamable_http_app(host=host)
    except TypeError:  # mcp 1.x has no host parameter
        http_app = server.streamable_http_app()
    app = ApiKeyGate(http_app, keys)
    uvicorn.run(app, host=host, port=port, log_config=None)
