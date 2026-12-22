"""``haidr-tix`` command-line entry point.

Command groups live in separate modules, each exposing ``register(app)``. This
keeps ownership clear and lets every group be tested on its own.
"""

from __future__ import annotations

import typer

from haidr_tix import __version__
from haidr_tix.cli import (
    adapters_cmds,
    detections_cmds,
    ingest_cmds,
    ops_cmds,
    publish_cmds,
    registry_cmds,
    sources_cmds,
)

app = typer.Typer(
    name="haidr-tix",
    help="HAIDR-TIX: defensive threat intelligence exchange (STIX 2.1 / TAXII 2.1). https://tix.haidr.net",
    no_args_is_help=True,
    pretty_exceptions_show_locals=False,
)


def _version(value: bool) -> None:
    if value:
        typer.echo(__version__)
        raise typer.Exit()


@app.callback()
def _root(
    version: bool = typer.Option(False, "--version", callback=_version, is_eager=True, help="Show version."),
) -> None:
    """HAIDR-TIX command line."""


for _module in (
    sources_cmds,
    ingest_cmds,
    registry_cmds,
    publish_cmds,
    detections_cmds,
    adapters_cmds,
    ops_cmds,
):
    _module.register(app)


def main() -> None:
    app()


if __name__ == "__main__":  # pragma: no cover
    main()
