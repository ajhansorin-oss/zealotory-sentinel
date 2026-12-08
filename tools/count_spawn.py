"""Считает запуски cmd.exe заданным процессом в записи событий."""

import argparse
from pathlib import Path

from zsentinel.model import ProcessKey, ProcessStart, ProcessStop
from zsentinel.recording import JsonlSource


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("file", type=Path)
    parser.add_argument("--pid", type=int, required=True)
    parser.add_argument("--expected", type=int, default=1000)
    args = parser.parse_args()
    started: set[ProcessKey] = set()
    stopped: set[ProcessKey] = set()
    creator_differs = 0
    for event in JsonlSource(args.file).events():
        if isinstance(event, ProcessStart):
            if event.parent_pid == args.pid and event.image_path.lower().endswith("\\cmd.exe"):
                started.add(event.process)
                if event.creator_pid != event.parent_pid:
                    creator_differs += 1
        elif isinstance(event, ProcessStop):
            stopped.add(event.process)
    print(f"expected starts:         {args.expected}")
    print(f"ProcessStart found:      {len(started)}")
    print(f"ProcessStop matched:     {len(started & stopped)}")
    print(f"creator_pid != parent:   {creator_differs}")
    return 0 if len(started) == args.expected else 1


if __name__ == "__main__":
    raise SystemExit(main())
