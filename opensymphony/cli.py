"""CLI entry point for OpenSymphony (M1 Part 2 will wire the full server/runtime)."""

from __future__ import annotations

import argparse
import sys

from . import __version__


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="symphony",
        description="OpenSymphony multi-role agent engine CLI.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"opensymphony {__version__}",
    )
    parser.parse_args(argv)
    print(
        f"opensymphony {__version__}: M1 foundation installed; "
        "server/runtime CLI commands arrive in M1 Part 2.",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
