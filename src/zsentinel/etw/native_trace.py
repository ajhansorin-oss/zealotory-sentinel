"""ETW со стороны потребителя и подписки на провайдер: структуры и вызовы WinAPI.

Документация:
https://learn.microsoft.com/windows/win32/api/evntcons/ns-evntcons-event_record
https://learn.microsoft.com/windows/win32/api/evntrace/ns-evntrace-event_trace_logfilew
"""

import ctypes
import uuid
from collections.abc import Callable
from typing import Any

from zsentinel.etw.native import ERROR_SUCCESS, TRACEHANDLE, Guid

PROCESS_TRACE_MODE_REAL_TIME = 0x00000100
PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000
EVENT_CONTROL_CODE_DISABLE_PROVIDER = 0
EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1
INVALID_PROCESSTRACE_HANDLE = 0xFFFFFFFFFFFFFFFF


class EventDescriptor(ctypes.Structure):
    _fields_ = [
        ("Id", ctypes.c_uint16),
        ("Version", ctypes.c_uint8),
        ("Channel", ctypes.c_uint8),
        ("Level", ctypes.c_uint8),
        ("Opcode", ctypes.c_uint8),
        ("Task", ctypes.c_uint16),
        ("Keyword", ctypes.c_uint64),
    ]


class EventHeader(ctypes.Structure):
    _fields_ = [
        ("Size", ctypes.c_uint16),
        ("HeaderType", ctypes.c_uint16),
        ("Flags", ctypes.c_uint16),
        ("EventProperty", ctypes.c_uint16),
        ("ThreadId", ctypes.c_uint32),
        ("ProcessId", ctypes.c_uint32),
        ("TimeStamp", ctypes.c_int64),
        ("ProviderId", Guid),
        ("EventDescriptor", EventDescriptor),
        ("ProcessorTime", ctypes.c_uint64),  # объединение KernelTime/UserTime
        ("ActivityId", Guid),
    ]


class EtwBufferContext(ctypes.Structure):
    _fields_ = [
        ("ProcessorNumber", ctypes.c_uint8),
        ("Alignment", ctypes.c_uint8),
        ("LoggerId", ctypes.c_uint16),
    ]


class EventRecord(ctypes.Structure):
    _fields_ = [
        ("EventHeader", EventHeader),
        ("BufferContext", EtwBufferContext),
        ("ExtendedDataCount", ctypes.c_uint16),
        ("UserDataLength", ctypes.c_uint16),
        ("ExtendedData", ctypes.c_void_p),
        ("UserData", ctypes.c_void_p),
        ("UserContext", ctypes.c_void_p),
    ]


class EventTrace(ctypes.Structure):
    """EVENT_TRACE (старый формат). Нужен только ради правильного размера логфайла."""

    _fields_ = [
        ("Header", ctypes.c_ubyte * 48),
        ("InstanceId", ctypes.c_uint32),
        ("ParentInstanceId", ctypes.c_uint32),
        ("ParentGuid", Guid),
        ("MofData", ctypes.c_void_p),
        ("MofLength", ctypes.c_uint32),
        ("ClientContext", ctypes.c_uint32),
    ]


class TraceLogfileHeader(ctypes.Structure):
    _fields_ = [
        ("BufferSize", ctypes.c_uint32),
        ("Version", ctypes.c_uint32),
        ("ProviderVersion", ctypes.c_uint32),
        ("NumberOfProcessors", ctypes.c_uint32),
        ("EndTime", ctypes.c_int64),
        ("TimerResolution", ctypes.c_uint32),
        ("MaximumFileSize", ctypes.c_uint32),
        ("LogFileMode", ctypes.c_uint32),
        ("BuffersWritten", ctypes.c_uint32),
        ("LogInstanceGuid", Guid),  # объединение с StartBuffers/PointerSize/EventsLost/CpuSpeed
        ("LoggerName", ctypes.c_void_p),
        ("LogFileName", ctypes.c_void_p),
        ("TimeZone", ctypes.c_ubyte * 172),  # TIME_ZONE_INFORMATION
        ("BootTime", ctypes.c_int64),
        ("PerfFreq", ctypes.c_int64),
        ("StartTime", ctypes.c_int64),
        ("ReservedFlags", ctypes.c_uint32),
        ("BuffersLost", ctypes.c_uint32),
    ]


class EventTraceLogfile(ctypes.Structure):
    _fields_ = [
        ("LogFileName", ctypes.c_void_p),
        ("LoggerName", ctypes.c_void_p),
        ("CurrentTime", ctypes.c_int64),
        ("BuffersRead", ctypes.c_uint32),
        ("ProcessTraceMode", ctypes.c_uint32),
        ("CurrentEvent", EventTrace),
        ("LogfileHeader", TraceLogfileHeader),
        ("BufferCallback", ctypes.c_void_p),
        ("BufferSize", ctypes.c_uint32),
        ("Filled", ctypes.c_uint32),
        ("EventsLost", ctypes.c_uint32),
        ("EventRecordCallback", ctypes.c_void_p),
        ("IsKernelTrace", ctypes.c_uint32),
        ("Context", ctypes.c_void_p),
    ]


RECORD_CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.POINTER(EventRecord))


class TraceLogfile:
    """EVENT_TRACE_LOGFILEW вместе с памятью, на которую он ссылается.

    Объект должен жить, пока работает ProcessTrace: иначе имя сессии и колбэк
    будут освобождены, и Windows обратится к мусору.
    """

    def __init__(self, session_name: str, callback: Callable[[Any], None]) -> None:
        self._name = ctypes.create_unicode_buffer(session_name)
        self._callback = RECORD_CALLBACK(callback)
        self.struct = EventTraceLogfile()
        self.struct.LoggerName = ctypes.addressof(self._name)
        self.struct.ProcessTraceMode = (
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD
        )
        self.struct.EventRecordCallback = ctypes.cast(self._callback, ctypes.c_void_p).value


_advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

_enable_trace_ex2 = _advapi32.EnableTraceEx2
_enable_trace_ex2.argtypes = [
    TRACEHANDLE,
    ctypes.POINTER(Guid),
    ctypes.c_uint32,
    ctypes.c_uint8,
    ctypes.c_uint64,
    ctypes.c_uint64,
    ctypes.c_uint32,
    ctypes.c_void_p,
]
_enable_trace_ex2.restype = ctypes.c_uint32

_open_trace = _advapi32.OpenTraceW
_open_trace.argtypes = [ctypes.POINTER(EventTraceLogfile)]
_open_trace.restype = ctypes.c_uint64

_process_trace = _advapi32.ProcessTrace
_process_trace.argtypes = [
    ctypes.POINTER(ctypes.c_uint64),
    ctypes.c_uint32,
    ctypes.c_void_p,
    ctypes.c_void_p,
]
_process_trace.restype = ctypes.c_uint32

_close_trace = _advapi32.CloseTrace
_close_trace.argtypes = [ctypes.c_uint64]
_close_trace.restype = ctypes.c_uint32


def guid_from_string(text: str) -> Guid:
    """Строка вида 22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716 в структуру GUID."""
    return Guid.from_buffer_copy(uuid.UUID(text).bytes_le)


def enable_provider(session_handle: int, provider: Guid, keywords: int, *, level: int = 255) -> int:
    """EnableTraceEx2(ENABLE_PROVIDER). Возвращает код ошибки."""
    return int(
        _enable_trace_ex2(
            session_handle,
            ctypes.byref(provider),
            EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            level,
            keywords,
            0,
            0,
            None,
        )
    )


def open_trace(logfile: TraceLogfile) -> tuple[int, int]:
    """OpenTraceW. Возвращает (handle, код ошибки)."""
    handle = int(_open_trace(ctypes.byref(logfile.struct)))
    if handle == INVALID_PROCESSTRACE_HANDLE:
        return 0, ctypes.get_last_error()
    return handle, ERROR_SUCCESS


def process_trace(handle: int) -> int:
    """ProcessTrace. Блокируется, пока сессия не остановлена. Возвращает код ошибки."""
    handles = (ctypes.c_uint64 * 1)(handle)
    return int(_process_trace(handles, 1, None, None))


def close_trace(handle: int) -> int:
    return int(_close_trace(handle))
