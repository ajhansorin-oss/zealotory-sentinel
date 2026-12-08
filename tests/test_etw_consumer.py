import ctypes
import os
import subprocess
import time

import pytest

from zsentinel.etw.consumer import EtwConsumer
from zsentinel.model import Event, ProcessStart

needs_admin = pytest.mark.skipif(
    not ctypes.windll.shell32.IsUserAnAdmin(),
    reason="ETW session needs an elevated (administrator) shell",
)


class ListSink:
    def __init__(self) -> None:
        self.events: list[Event] = []
        self.closed = False

    def handle(self, event: Event) -> None:
        self.events.append(event)

    def close(self) -> None:
        self.closed = True


@needs_admin
def test_consumer_catches_all_spawned_processes() -> None:
    sink = ListSink()
    consumer = EtwConsumer([sink])
    consumer.start()
    try:
        time.sleep(1.0)
        for _ in range(10):
            subprocess.run(["cmd.exe", "/c", "exit", "0"], check=False)
        time.sleep(1.0)
    finally:
        report = consumer.stop()
    own = [e for e in sink.events if isinstance(e, ProcessStart) and e.creator_pid == os.getpid()]
    assert len(own) == 10
    assert report.metrics.queue_dropped == 0
    assert report.metrics.callback_errors == 0
    assert report.metrics.worker_errors == 0
    assert report.session is not None
    assert report.session.events_lost == 0
    assert report.process_trace_code == 0
    assert sink.closed
