"""Жизненный цикл ETW-сессии реального времени: старт, счётчики потерь, остановка."""

import atexit
from dataclasses import dataclass
from types import TracebackType

from zsentinel.etw.native import (
    ERROR_ALREADY_EXISTS,
    ERROR_SUCCESS,
    ERROR_WMI_INSTANCE_NOT_FOUND,
    EVENT_TRACE_CONTROL_QUERY,
    EVENT_TRACE_CONTROL_STOP,
    PropertiesBuffer,
    control_trace,
    start_trace,
)


class EtwError(Exception):
    def __init__(self, function: str, code: int) -> None:
        super().__init__(f"{function} failed with Win32 error {code}")
        self.function = function
        self.code = code


@dataclass(frozen=True, slots=True)
class SessionStats:
    events_lost: int  # события, потерянные сессией
    buffers_lost: int  # LogBuffersLost
    realtime_buffers_lost: int  # RealTimeBuffersLost: потребитель не успел забрать
    buffers_written: int
    number_of_buffers: int


def _stats_from(buf: PropertiesBuffer) -> SessionStats:
    p = buf.props
    return SessionStats(
        events_lost=int(p.EventsLost),
        buffers_lost=int(p.LogBuffersLost),
        realtime_buffers_lost=int(p.RealTimeBuffersLost),
        buffers_written=int(p.BuffersWritten),
        number_of_buffers=int(p.NumberOfBuffers),
    )


def _control(name: str, code: int) -> SessionStats:
    buf = PropertiesBuffer(name)
    error = control_trace(name, buf, code)
    if error != ERROR_SUCCESS:
        raise EtwError("ControlTraceW", error)
    return _stats_from(buf)


class EtwSession:
    def __init__(self, name: str) -> None:
        self._name = name
        self._running = False
        self._handle = 0

    @property
    def name(self) -> str:
        return self._name

    @property
    def handle(self) -> int:
        """Handle сессии из StartTraceW. Нужен для EnableTraceEx2."""
        if not self._running:
            raise RuntimeError("session is not running")
        return self._handle

    def start(self) -> None:
        if self._running:
            raise RuntimeError("session already started")
        code, handle = start_trace(self._name, PropertiesBuffer(self._name))
        if code == ERROR_ALREADY_EXISTS:
            # Сессия с таким именем осталась от упавшего запуска: убираем и пробуем снова.
            _control(self._name, EVENT_TRACE_CONTROL_STOP)
            code, handle = start_trace(self._name, PropertiesBuffer(self._name))
        if code != ERROR_SUCCESS:
            raise EtwError("StartTraceW", code)
        self._handle = handle
        self._running = True
        atexit.register(self.stop)

    def query(self) -> SessionStats:
        return _control(self._name, EVENT_TRACE_CONTROL_QUERY)

    def stop(self) -> SessionStats | None:
        """Останавливает сессию. Повторный вызов безопасен и возвращает None."""
        if not self._running:
            return None
        self._running = False
        atexit.unregister(self.stop)
        try:
            return _control(self._name, EVENT_TRACE_CONTROL_STOP)
        except EtwError as exc:
            if exc.code == ERROR_WMI_INSTANCE_NOT_FOUND:
                return None  # сессию уже остановили снаружи
            raise

    def __enter__(self) -> "EtwSession":
        self.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.stop()
