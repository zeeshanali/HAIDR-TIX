"""CLI commands: serve, mcp, api-keys."""

from __future__ import annotations

from pathlib import Path

import typer

from haidr_tix.api.auth import Role, add_key_to_file
from haidr_tix.config.loader import ConfigError
from haidr_tix.config.settings import get_settings

mcp_app = typer.Typer(help="Optional read-only MCP server for authorised agents.", no_args_is_help=True)
keys_app = typer.Typer(help="Manage API keys (only SHA-256 digests are stored).", no_args_is_help=True)


def serve(
    host: str = typer.Option("127.0.0.1", help="Bind address. Put an HTTPS reverse proxy in front."),
    port: int = typer.Option(8080, min=1, max=65535),
    workers: int = typer.Option(1, min=1, max=32, help="Uvicorn worker processes."),
) -> None:
    """Run the REST API and administration dashboard."""
    import uvicorn

    from haidr_tix.monitoring.logging import configure_logging

    settings = get_settings()
    configure_logging(settings.log_level, settings.log_json)
    if workers > 1:
        uvicorn.run(
            "haidr_tix.api.app:create_app",
            factory=True,
            host=host,
            port=port,
            workers=workers,
            log_config=None,
            proxy_headers=True,
        )
    else:
        from haidr_tix.api.app import create_app

        uvicorn.run(create_app(settings), host=host, port=port, log_config=None, proxy_headers=True)


@mcp_app.command("serve")
def mcp_serve(
    transport: str = typer.Option("stdio", help="stdio (default) or streamable-http"),
    host: str = typer.Option("127.0.0.1", help="Bind address for streamable-http"),
    port: int = typer.Option(8765, min=1, max=65535),
) -> None:
    """Serve the read-only MCP tools (requires the 'mcp' extra)."""
    from haidr_tix.mcp.server import McpUnavailable, run

    try:
        run(transport, host=host, port=port)
    except McpUnavailable as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2) from exc
    except (RuntimeError, ValueError) as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(2) from exc


@keys_app.command("create")
def keys_create(
    name: str = typer.Option(..., help="Unique key name (e.g. sentinel-ops)."),
    role: str = typer.Option("reader", help="reader, analyst or admin."),
    file: Path | None = typer.Option(None, help="Key file (defaults to HAIDR_TIX_API_KEYS_FILE)."),
) -> None:
    """Create an API key. The key is printed once; only its digest is stored."""
    try:
        Role.parse(role)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    target = file or get_settings().api_keys_file
    if target is None:
        typer.echo("error: pass --file or set HAIDR_TIX_API_KEYS_FILE", err=True)
        raise typer.Exit(2)
    try:
        key = add_key_to_file(target, name=name, role=role)
    except (ConfigError, ValueError) as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(2) from exc
    typer.echo(f"Created {role} key '{name}' in {target}. Store it now; it cannot be shown again:")
    typer.echo(key)


def register(app: typer.Typer) -> None:
    """Attach this module's commands to the root app."""
    app.command("serve")(serve)
    app.add_typer(mcp_app, name="mcp")
    app.add_typer(keys_app, name="api-keys")
