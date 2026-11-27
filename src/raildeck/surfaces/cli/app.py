"""Ultra-fast lazy CLI entrypoint (`rdk`) with declarative `*_cmd.py` auto-discovery."""

from __future__ import annotations

import argparse
import importlib
import sys
from collections.abc import Callable
from pathlib import Path

from raildeck import __version__


def _discover_command_modules(
    package_dir: Path | None = None,
    package_name: str = "raildeck.surfaces.cli",
) -> list[str]:
    """Return sorted module names matching `*_cmd.py` in the CLI package."""
    root = Path(__file__).parent if package_dir is None else package_dir
    modules: list[str] = []
    for path in sorted(root.glob("*_cmd.py")):
        if path.is_file() and not path.name.startswith("_"):
            modules.append(f"{package_name}.{path.stem}")
    return modules


def build_parser(
    package_dir: Path | None = None,
    package_name: str = "raildeck.surfaces.cli",
) -> argparse.ArgumentParser:
    """Build the top-level `rdk` parser by auto-discovering `*_cmd.py` modules."""
    parser = argparse.ArgumentParser(
        prog="rdk",
        description="Raildeck — Responsible Harness Agent-OS for Agentic Auto-SDLC.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"raildeck {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", metavar="<command>")
    for mod_name in _discover_command_modules(package_dir=package_dir, package_name=package_name):
        module = importlib.import_module(mod_name)
        register_fn = getattr(module, "register", None)
        if callable(register_fn):
            register_fn(subparsers)
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint; keeps `--help`/`--version` free of heavy imports (<150 ms)."""
    parser = build_parser()
    args = parser.parse_args(argv)
    handler: Callable[[argparse.Namespace], int] | None = getattr(args, "handler", None)
    if handler is None:
        parser.print_help()
        return 0
    return int(handler(args))


if __name__ == "__main__":
    sys.exit(main())
