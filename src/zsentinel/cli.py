"""Командная строка: zsentinel replay FILE."""

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from zsentinel.pipeline import run_pipeline
from zsentinel.recording import JsonlSource, RecordingError


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="zsentinel", description="Zealotory Sentinel")
    sub = parser.add_subparsers(dest="command", required=True)
    replay = sub.add_parser("replay", help="replay a recorded event file")
    replay.add_argument("file", type=Path)
    return parser


def _cmd_replay(path: Path) -> int:
    try:
        stats = run_pipeline(JsonlSource(path), [])
    except RecordingError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"error: cannot read {path}: {exc}", file=sys.stderr)
        return 2
    print(f"replayed {stats.total} events from {path}")
    for name, count in sorted(stats.by_type.items()):
        print(f"  {name}: {count}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.command == "replay":
        return _cmd_replay(args.file)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
