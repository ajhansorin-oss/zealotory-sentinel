"""Пайплайн: прогоняет события из источника через приёмники."""

from collections import Counter
from collections.abc import Sequence
from contextlib import ExitStack
from dataclasses import dataclass

from zsentinel.ports import EventSink, EventSource


@dataclass(frozen=True, slots=True)
class PipelineStats:
    total: int
    by_type: dict[str, int]


def run_pipeline(source: EventSource, sinks: Sequence[EventSink]) -> PipelineStats:
    """Читает все события источника и отдаёт каждое всем приёмникам по порядку.

    Приёмники закрываются всегда: и при успехе, и при ошибке в источнике или в приёмнике.
    """
    counts: Counter[str] = Counter()
    total = 0
    with ExitStack() as stack:
        for sink in sinks:
            stack.callback(sink.close)
        for event in source.events():
            for sink in sinks:
                sink.handle(event)
            counts[type(event).__name__] += 1
            total += 1
    return PipelineStats(total=total, by_type=dict(counts))
