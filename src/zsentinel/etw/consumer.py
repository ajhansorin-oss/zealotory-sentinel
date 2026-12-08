"""Потребитель ETW: колбэк минимален, разбор и запись идут в отдельном потоке."""

import ctypes
import queue
import threading
import uuid
from collections.abc import Sequence
from contextlib import ExitStack
from dataclasses import dataclass, replace
from typing import Any

from zsentinel.etw.convert import (
    EVENT_IMAGE_LOAD,
    EVENT_PROCESS_START,
    EVENT_PROCESS_STOP,
    ConvertError,
    convert_event,
)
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
from zsentinel.etw.session import EtwError, EtwSession, SessionStats
from zsentinel.etw.tdh import EventSchema, SchemaCache
from zsentinel.ports import EventSink

KERNEL_PROCESS_PROVIDER = "22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716"
KEYWORDS_PROCESS_IMAGE = 0x50
WANTED_EVENT_IDS = frozenset({EVENT_PROCESS_START, EVENT_PROCESS_STOP, EVENT_IMAGE_LOAD})


@dataclass(frozen=True, slots=True)
class RawEvent:
    """Всё, что нужно для разбора вне колбэка. Байты скопированы."""

    schema: EventSchema
    header_pid: int
    header_timestamp: int
    header_flags: int
    data: bytes


@dataclass(slots=True)
class Metrics:
    # Пишет только поток колбэка.
    received: int = 0
    skipped: int = 0  # события, которые модели не нужны
    queue_dropped: int = 0  # очередь была полна: событие потеряно нами
    max_queue_depth: int = 0
    callback_errors: int = 0
    last_callback_error: str = ""
    # Пишет только рабочий поток.
    written: int = 0
    ignored: int = 0
    decode_failed: int = 0
    last_decode_failure: str = ""
    worker_errors: int = 0
    last_worker_error: str = ""


@dataclass(frozen=True, slots=True)
class ConsumerReport:
    metrics: Metrics
    session: SessionStats | None  # EventsLost и буферы от самой ETW-сессии
    process_trace_code: int | None
    reader_stuck: bool


class EtwConsumer:
    def __init__(
        self,
        sinks: Sequence[EventSink],
        *,
        queue_size: int = 100_000,
        session_name: str | None = None,
    ) -> None:
        self._sinks = list(sinks)
        self._queue: queue.Queue[RawEvent | None] = queue.Queue(maxsize=queue_size)
        self._cache = SchemaCache()
        self._name = session_name or f"ZSentinel-{uuid.uuid4().hex[:8]}"
        self._session = EtwSession(self._name)
        self._logfile: TraceLogfile | None = None
        self._trace_handle = 0
        self._reader: threading.Thread | None = None
        self._worker: threading.Thread | None = None
        self._process_trace_code: int | None = None
        self._next_seq = 1
        self._stopped = False
        self._report: ConsumerReport | None = None
        self.metrics = Metrics()

    def start(self) -> None:
        self._session.start()
        try:
            code = enable_provider(
                self._session.handle,
                guid_from_string(KERNEL_PROCESS_PROVIDER),
                KEYWORDS_PROCESS_IMAGE,
            )
            if code != ERROR_SUCCESS:
                raise EtwError("EnableTraceEx2", code)
            self._logfile = TraceLogfile(self._name, self._on_event)
            self._trace_handle, code = open_trace(self._logfile)
            if code != ERROR_SUCCESS:
                raise EtwError("OpenTraceW", code)
            self._worker = threading.Thread(target=self._work, name="zs-worker")
            self._worker.start()
            self._reader = threading.Thread(target=self._read, name="zs-etw-reader")
            self._reader.start()
        except BaseException:
            self._session.stop()
            raise

    def stop(self) -> ConsumerReport:
        if self._report is not None:
            return self._report
        self._stopped = True
        session_stats = self._session.stop()
        reader_stuck = False
        if self._reader is not None:
            self._reader.join(timeout=10)
            reader_stuck = self._reader.is_alive()
        if self._trace_handle and not reader_stuck:
            close_trace(self._trace_handle)
        with ExitStack() as stack:
            for sink in self._sinks:
                stack.callback(sink.close)
            if self._worker is not None:
                self._queue.put(None)  # сигнал конца; рабочий поток доберёт остаток
                self._worker.join(timeout=60)
        self._report = ConsumerReport(
            metrics=replace(self.metrics),
            session=session_stats,
            process_trace_code=self._process_trace_code,
            reader_stuck=reader_stuck,
        )
        return self._report

    def _read(self) -> None:
        self._process_trace_code = process_trace(self._trace_handle)

    def _on_event(self, record_ptr: Any) -> None:
        # Вызывается из ProcessTrace. Исключения ctypes проглатывает, поэтому считаем сами.
        m = self.metrics
        try:
            rec = record_ptr.contents
            header = rec.EventHeader
            m.received += 1
            if int(header.EventDescriptor.Id) not in WANTED_EVENT_IDS:
                m.skipped += 1
                return
            schema = self._cache.get(record_ptr)
            length = int(rec.UserDataLength)
            data = ctypes.string_at(rec.UserData, length) if length and rec.UserData else b""
            item = RawEvent(
                schema=schema,
                header_pid=int(header.ProcessId),
                header_timestamp=int(header.TimeStamp),
                header_flags=int(header.Flags),
                data=data,
            )
            try:
                self._queue.put_nowait(item)
            except queue.Full:
                m.queue_dropped += 1
                return
            depth = self._queue.qsize()
            if depth > m.max_queue_depth:
                m.max_queue_depth = depth
        except Exception as exc:
            m.callback_errors += 1
            m.last_callback_error = repr(exc)

    def _work(self) -> None:
        m = self.metrics
        while True:
            item = self._queue.get()
            if item is None:
                return
            try:
                values = decode_fields(
                    item.schema, item.data, pointer_size_from_flags(item.header_flags)
                )
                event = convert_event(
                    event_id=item.schema.event_id,
                    header_pid=item.header_pid,
                    header_timestamp=item.header_timestamp,
                    values=values,
                    seq=self._next_seq,
                )
                if event is None:
                    m.ignored += 1
                    continue
                for sink in self._sinks:
                    sink.handle(event)
                self._next_seq += 1
                m.written += 1
            except (FieldDecodeError, ConvertError) as exc:
                m.decode_failed += 1
                m.last_decode_failure = f"id={item.schema.event_id} v={item.schema.version}: {exc}"
            except Exception as exc:
                m.worker_errors += 1
                m.last_worker_error = repr(exc)
