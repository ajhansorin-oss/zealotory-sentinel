"""Зонд схем: печатает имена и типы полей событий Kernel-Process по данным TDH."""

import subprocess
import threading
import time
import uuid
from typing import Any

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

PROVIDER = "22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716"


class Probe:
    def __init__(self) -> None:
        self.cache = SchemaCache()
        self.seen: set[tuple[int, int]] = set()
        self.errors = 0
        self.last_error = ""

    def on_event(self, record_ptr: Any) -> None:
        # Исключения из колбэка ctypes проглатывает, поэтому считаем их сами.
        try:
            schema = self.cache.get(record_ptr)
            key = (schema.event_id, schema.version)
            if key in self.seen:
                return
            self.seen.add(key)
            print(
                f"=== id={schema.event_id} v={schema.version} "
                f"task={schema.task_name!r} opcode={schema.opcode_name!r} "
                f"fields={len(schema.fields)}"
            )
            for index, field in enumerate(schema.fields):
                print(
                    f"  [{index}] {field.name} in={field.in_type} out={field.out_type} "
                    f"flags={field.flags:#x} count={field.count} len={field.length}"
                )
        except Exception as exc:
            self.errors += 1
            self.last_error = repr(exc)


def main() -> int:
    name = f"ZSentinel-schema-{uuid.uuid4().hex[:8]}"
    probe = Probe()
    outcome: dict[str, int] = {}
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
    print(f"cache hits={probe.cache.hits} misses={probe.cache.misses}")
    print(f"callback errors: {probe.errors} {probe.last_error}")
    print(f"ProcessTrace returned: {outcome.get('code')}")
    if stats is not None:
        print(
            f"events_lost={stats.events_lost} realtime_buffers_lost={stats.realtime_buffers_lost}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
