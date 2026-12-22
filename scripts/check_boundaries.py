#!/usr/bin/env python3
"""Repository boundary check (ADR-002, SR-09).

HAIDR-TIX is a standalone public package. The HAIDR platform may import ``haidr_tix``,
but ``haidr_tix`` must never import, configure for, or ship anything from private
platform code. This script fails (exit 1) when:

1. any module under ``src/haidr_tix`` imports a first-party ``haidr*`` package other
   than ``haidr_tix`` itself (static imports, ``importlib.import_module`` and
   ``__import__`` string literals);
2. ``pyproject.toml`` declares a dependency on a ``haidr*`` distribution other than
   ``haidr-tix``;
3. a repository file contains a private-path marker: an absolute home-directory path
   or a ``file://`` URL pointing into one, which usually means local or private material
   was copied in.

Usage: ``python scripts/check_boundaries.py [--root PATH]``
"""

from __future__ import annotations

import argparse
import ast
import re
import subprocess
import sys
import tomllib
from collections.abc import Iterable, Iterator
from pathlib import Path

ALLOWED_FIRST_PARTY = {"haidr_tix"}
FORBIDDEN_IMPORT = re.compile(r"^haidr[a-z0-9_]*$", re.IGNORECASE)
FORBIDDEN_DIST = re.compile(r"^haidr[-_.a-z0-9]*$", re.IGNORECASE)
PRIVATE_PATH_MARKERS = [
    re.compile(r"(?<![\w$])/home/(?!runner\b)[a-z_][a-z0-9_.-]*/"),  # Linux home dirs (CI runner allowed)
    re.compile(r"(?<![\w$])/Users/[A-Za-z][A-Za-z0-9_.-]*/"),  # macOS home dirs
    re.compile(r"[A-Za-z]:\\Users\\[A-Za-z][A-Za-z0-9_.-]*\\"),  # Windows profiles
    re.compile(r"file:///(?:home|Users)/"),
]
TEXT_SUFFIXES = {
    ".py", ".md", ".txt", ".yaml", ".yml", ".toml", ".json", ".cfg", ".ini", ".sh", ".bicep", ".tf",
    ".kql", ".rules", ".xml", ".zeek", ".yar", ".yara", ".html", ".css", ".js", ".csv", ".ndjson", ".conf",
    ".service", ".timer", ".example", "",
}  # fmt: skip
SKIP_DIRS = {".git", ".venv", "venv", "var", "build", "dist", "__pycache__", ".pytest_cache", ".ruff_cache",
             ".mypy_cache", "node_modules"}  # fmt: skip
MAX_FILE_BYTES = 2 * 1024 * 1024


def _top(name: str) -> str:
    return name.split(".", 1)[0]


def _forbidden_module(name: str) -> bool:
    top = _top(name)
    return bool(FORBIDDEN_IMPORT.match(top)) and top not in ALLOWED_FIRST_PARTY


def check_imports(src: Path) -> list[str]:
    problems: list[str] = []
    for path in sorted(src.rglob("*.py")):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except SyntaxError as exc:
            problems.append(f"{path}: cannot parse ({exc})")
            continue
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            elif (
                isinstance(node, ast.Call)
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
                and (
                    (isinstance(node.func, ast.Attribute) and node.func.attr == "import_module")
                    or (isinstance(node.func, ast.Name) and node.func.id in {"__import__", "import_module"})
                )
            ):
                names = [node.args[0].value]
            for name in names:
                if _forbidden_module(name):
                    problems.append(f"{path}:{getattr(node, 'lineno', '?')}: forbidden import of {name!r}")
    return problems


def _requirement_name(req: str) -> str:
    return re.split(r"[\s\[<>=!~;@(]", req.strip(), maxsplit=1)[0]


def check_dependencies(pyproject: Path) -> list[str]:
    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    project = data.get("project", {})
    reqs: list[str] = list(project.get("dependencies", []))
    for extra in project.get("optional-dependencies", {}).values():
        reqs.extend(extra)
    problems = []
    for req in reqs:
        name = _requirement_name(req)
        if FORBIDDEN_DIST.match(name) and name.lower().replace("_", "-") != "haidr-tix":
            problems.append(f"{pyproject}: forbidden dependency {req!r}")
    return problems


def _repo_files(root: Path) -> Iterator[Path]:
    try:
        out = subprocess.run(  # noqa: S603 - fixed argument list
            ["git", "-C", str(root), "ls-files", "--cached", "--others", "--exclude-standard", "-z"],  # noqa: S607
            check=True,
            capture_output=True,
        ).stdout.decode()
        for rel in filter(None, out.split("\0")):
            p = root / rel
            if p.is_file():
                yield p
        return
    except (OSError, subprocess.CalledProcessError):
        pass
    for p in root.rglob("*"):
        if p.is_file() and not (set(p.relative_to(root).parts) & SKIP_DIRS):
            yield p


def check_private_paths(files: Iterable[Path], root: Path) -> list[str]:
    problems: list[str] = []
    for path in files:
        if path.suffix.lower() not in TEXT_SUFFIXES or path.stat().st_size > MAX_FILE_BYTES:
            continue
        if set(path.relative_to(root).parts) & SKIP_DIRS:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            for pat in PRIVATE_PATH_MARKERS:
                if pat.search(line):
                    problems.append(f"{path.relative_to(root)}:{lineno}: private path marker ({pat.pattern})")
                    break
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args(argv)
    root: Path = args.root.resolve()
    problems = check_imports(root / "src" / "haidr_tix")
    if (root / "pyproject.toml").exists():
        problems += check_dependencies(root / "pyproject.toml")
    problems += check_private_paths(_repo_files(root), root)
    if problems:
        print("Boundary check FAILED:", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        return 1
    print("Boundary check passed: no forbidden imports, dependencies or private paths.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
