"""Зонд: живые события Kernel-Process -> модель -> JSONL-файл captures/live.jsonl."""

import ctypes
import os
import subprocess
import threading
import time
import uuid
from collections import Counter
from pathlib import Path
from typing import Any

from zsentinel.etw.convert import ConvertError, convert_event
from zsentinel.etw.fields import FieldDecodeError, decode_fields, pointer_size_from_flags
from zsentinel.etw.native import ERROR_SUCCESS
from zsentinel.etw.native_trace import (
    TraceLogfile,
    close_trace,
    enable_provider,
    guid_from_string,
    open_trace,
    process_trace,
)
from zsentinel.etw.session import EtwSession
from zsentinel.etw.tdh import SchemaCache
from zsentinel.model import ProcessKey, ProcessStart, ProcessStop
from zsentinel.recording import JsonlSink

PROVIDER = "22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716"
OUTPUT = Path("captures") / "live.jsonl"


class Probe:
    def __init__(self, sink: JsonlSink) -> None:
        self.sink = sink
        self.own_pid = os.getpid()
        self.cache = SchemaCache()
        self.next_seq = 1
        self.counts: Counter[str] = Counter()
        self.ignored = 0
        self.failed = 0
        self.last_failure = ""
        self.errors = 0
        self.last_error = ""
        self.own_starts = 0
        self.started: set[ProcessKey] = set()
        self.stops_matched = 0
        self.stops_unmatched = 0
        self.delta_min: int | None = None
        self.delta_max: int | None = None

    def on_event(self, record_ptr: Any) -> None:
        # Исключения из колбэка ctypes проглатывает, поэтому считаем их сами.
        try:
            rec = record_ptr.contents
            header = rec.EventHeader
            desc = header.EventDescriptor
            schema = self.cache.get(record_ptr)
            length = int(rec.UserDataLength)
            data = ctypes.string_at(rec.UserData, length) if length and rec.UserData else b""
            try:
                values = decode_fields(schema, data, pointer_size_from_flags(int(header.Flags)))
                event = convert_event(
                    event_id=int(desc.Id),
                    header_pid=int(header.ProcessId),
                    header_timestamp=int(header.TimeStamp),
                    values=values,
                    seq=self.next_seq,
                )
            except (FieldDecodeError, ConvertError) as exc:
                self.failed += 1
                self.last_failure = f"id={desc.Id} v={desc.Version}: {exc}"
                return
            if event is None:
                self.ignored += 1
                return
            self.sink.handle(event)
            self.next_seq += 1
            self.counts[type(event).__name__] += 1
            if isinstance(event, ProcessStart):
                self.started.add(event.process)
                if event.creator_pid == self.own_pid:
                    self.own_starts += 1
                delta = event.ts_us - event.process.start_us
                self.delta_min = delta if self.delta_min is None else min(self.delta_min, delta)
                self.delta_max = delta if self.delta_max is None else max(self.delta_max, delta)
            elif isinstance(event, ProcessStop):
                if event.process in self.started:
                    self.stops_matched += 1
                else:
                    self.stops_unmatched += 1
        except Exception as exc:
            self.errors += 1
            self.last_error = repr(exc)


def run(sink: JsonlSink) -> int:
    name = f"ZSentinel-convert-{uuid.uuid4().hex[:8]}"
    probe = Probe(sink)
    outcome: dict[str, int] = {}
    print(f"probe pid={probe.own_pid}")
    session = EtwSession(name)
    session.start()
    thread: threading.Thread | None = None
    trace_handle = 0
    try:
        code = enable_provider(session.handle, guid_from_string(PROVIDER), 0x50)
        if code != ERROR_SUCCESS:
            print(f"EnableTraceEx2 failed: {code}")
            return 1
        logfile = TraceLogfile(name, probe.on_event)
        trace_handle, code = open_trace(logfile)
        if code != ERROR_SUCCESS:
            print(f"OpenTraceW failed: {code}")
            return 1
        thread = threading.Thread(
            target=lambda: outcome.update(code=process_trace(trace_handle)),
            name="etw-consumer",
        )
        thread.start()
        time.sleep(1.0)
        for _ in range(5):
            subprocess.run(["cmd.exe", "/c", "exit", "0"], check=False)
        time.sleep(1.0)
    finally:
        stats = session.stop()
    if thread is not None:
        thread.join(timeout=10)
        if thread.is_alive():
            print("WARNING: ProcessTrace did not return within 10 s")
    if trace_handle:
        close_trace(trace_handle)
    print("--- summary ---")
    print(f"written to file: {dict(probe.counts)} (total {probe.next_seq - 1})")
    print(f"ignored (no model yet): {probe.ignored}")
    print(f"conversion failures: {probe.failed} {probe.last_failure}")
    print(f"ProcessStart made by this probe: {probe.own_starts} (expected 5)")
    print(f"header ts minus CreateTime, us: min={probe.delta_min} max={probe.delta_max}")
    print(f"ProcessStop with known start: {probe.stops_matched}, unknown: {probe.stops_unmatched}")
    print(f"callback errors: {probe.errors} {probe.last_error}")
    print(f"ProcessTrace returned: {outcome.get('code')}")
    if stats is not None:
        print(
            f"events_lost={stats.events_lost} realtime_buffers_lost={stats.realtime_buffers_lost}"
        )
    return 0


def main() -> int:
    OUTPUT.parent.mkdir(exist_ok=True)
    with JsonlSink(OUTPUT, created_us=time.time_ns() // 1000, note="probe_convert") as sink:
        return run(sink)


if __name__ == "__main__":
    raise SystemExit(main())
