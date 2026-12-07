"""Зонд: ловит события Kernel-Process и печатает заголовки. Поля пока не разбирает."""

import ctypes
import subprocess
import sys
import threading
import time
import uuid
from collections import Counter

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

PROVIDER = "22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716"
SAMPLES_PER_KIND = 2


class Probe:
    def __init__(self) -> None:
        self.counts: Counter[tuple[int, int]] = Counter()
        self.errors = 0

    def on_event(self, record_ptr) -> None:
        # Исключения из колбэка ctypes проглатывает, поэтому считаем их сами.
        try:
            rec = record_ptr.contents
            header = rec.EventHeader
            desc = header.EventDescriptor
            key = (int(desc.Id), int(desc.Version))
            self.counts[key] += 1
            if self.counts[key] > SAMPLES_PER_KIND:
                return
            length = int(rec.UserDataLength)
            data = ""
            if length and rec.UserData:
                data = ctypes.string_at(rec.UserData, min(length, 48)).hex()
            provider = uuid.UUID(bytes_le=bytes(header.ProviderId))
            print(
                f"id={desc.Id} v={desc.Version} op={desc.Opcode} kw={desc.Keyword:#x} "
                f"pid={header.ProcessId} tid={header.ThreadId} len={length} "
                f"provider={provider} data={data}"
            )
        except Exception:
            self.errors += 1


def main() -> int:
    keywords = int(sys.argv[1], 0) if len(sys.argv) > 1 else 0x50
    name = f"ZSentinel-probe-{uuid.uuid4().hex[:8]}"
    probe = Probe()
    outcome: dict[str, int] = {}
    session = EtwSession(name)
    session.start()
    thread: threading.Thread | None = None
    trace_handle = 0
    try:
        code = enable_provider(session.handle, guid_from_string(PROVIDER), keywords)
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
    print(f"--- summary (keywords={keywords:#x}) ---")
    for (event_id, version), count in sorted(probe.counts.items()):
        print(f"id={event_id} v={version}: {count}")
    print(f"callback errors: {probe.errors}")
    print(f"ProcessTrace returned: {outcome.get('code')}")
    if stats is not None:
        print(
            f"events_lost={stats.events_lost} "
            f"realtime_buffers_lost={stats.realtime_buffers_lost} "
            f"buffers_lost={stats.buffers_lost}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
