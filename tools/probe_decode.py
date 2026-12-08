"""Зонд: декодирует живые события Kernel-Process и проверяет, что разбор сходится."""

import ctypes
import subprocess
import threading
import time
import uuid
from collections import Counter
from typing import Any

from zsentinel.etw.fields import (
    FieldDecodeError,
    decode_fields,
    filetime_to_unix_us,
    pointer_size_from_flags,
)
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
SAMPLES_PER_KIND = 2


class Probe:
    def __init__(self) -> None:
        self.cache = SchemaCache()
        self.ok: Counter[tuple[int, int]] = Counter()
        self.bad: Counter[tuple[int, int]] = Counter()
        self.parent_same = 0
        self.parent_differs = 0
        self.errors = 0
        self.last_error = ""
        self.last_bad = ""

    def on_event(self, record_ptr: Any) -> None:
        # Исключения из колбэка ctypes проглатывает, поэтому считаем их сами.
        try:
            rec = record_ptr.contents
            header = rec.EventHeader
            schema = self.cache.get(record_ptr)
            key = (schema.event_id, schema.version)
            length = int(rec.UserDataLength)
            data = ctypes.string_at(rec.UserData, length) if length and rec.UserData else b""
            try:
                values = decode_fields(schema, data, pointer_size_from_flags(int(header.Flags)))
            except FieldDecodeError as exc:
                self.bad[key] += 1
                self.last_bad = f"{key}: {exc}"
                return
            self.ok[key] += 1
            if key == (1, 4):
                if values["ParentProcessID"] == header.ProcessId:
                    self.parent_same += 1
                else:
                    self.parent_differs += 1
            if self.ok[key] <= SAMPLES_PER_KIND:
                shown = {k: (v[:70] if isinstance(v, str) else v) for k, v in values.items()}
                if "CreateTime" in shown and isinstance(shown["CreateTime"], int):
                    shown["CreateTime_unix_us"] = filetime_to_unix_us(shown["CreateTime"])
                print(f"id={key[0]} v={key[1]} header_pid={header.ProcessId} {shown}")
        except Exception as exc:
            self.errors += 1
            self.last_error = repr(exc)


def main() -> int:
    name = f"ZSentinel-decode-{uuid.uuid4().hex[:8]}"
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
    for key in sorted(set(probe.ok) | set(probe.bad)):
        print(f"id={key[0]} v={key[1]}: decoded={probe.ok[key]} failed={probe.bad[key]}")
    print(
        f"ProcessStart v4: parent==header_pid {probe.parent_same}, differs {probe.parent_differs}"
    )
    print(f"last decode failure: {probe.last_bad or 'none'}")
    print(f"callback errors: {probe.errors} {probe.last_error}")
    print(f"ProcessTrace returned: {outcome.get('code')}")
    if stats is not None:
        print(
            f"events_lost={stats.events_lost} realtime_buffers_lost={stats.realtime_buffers_lost}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
