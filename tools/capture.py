"""Живой захват Kernel-Process в JSONL-файл. Останов: Ctrl+C или по таймеру."""

import argparse
import dataclasses
import time
from pathlib import Path

from zsentinel.etw.consumer import EtwConsumer
from zsentinel.recording import JsonlSink


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, default=Path("captures") / "capture.jsonl")
    parser.add_argument("--seconds", type=float, default=300.0)
    args = parser.parse_args()
    args.out.parent.mkdir(exist_ok=True)
    sink = JsonlSink(args.out, created_us=time.time_ns() // 1000, note="capture")
    consumer = EtwConsumer([sink])
    consumer.start()
    print(f"capturing to {args.out} for up to {args.seconds:.0f} s. Ctrl+C to stop early.")
    try:
        deadline = time.monotonic() + args.seconds
        while time.monotonic() < deadline:
            time.sleep(0.2)
    except KeyboardInterrupt:
        pass
    finally:
        report = consumer.stop()
    print("--- report ---")
    for key, value in dataclasses.asdict(report.metrics).items():
        print(f"{key}: {value}")
    print(f"ProcessTrace returned: {report.process_trace_code}")
    print(f"reader stuck: {report.reader_stuck}")
    if report.session is not None:
        print(f"session: {report.session}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
