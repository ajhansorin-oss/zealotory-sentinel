"""Тонкая обёртка над ETW (advapi32) через ctypes. Только WinAPI, без логики.

Документация: https://learn.microsoft.com/windows/win32/etw/event-tracing-portal
"""

import ctypes

ERROR_SUCCESS = 0
ERROR_ACCESS_DENIED = 5
ERROR_ALREADY_EXISTS = 183
ERROR_WMI_INSTANCE_NOT_FOUND = 4201

WNODE_FLAG_TRACED_GUID = 0x00020000
EVENT_TRACE_REAL_TIME_MODE = 0x00000100
EVENT_TRACE_CONTROL_QUERY = 0
EVENT_TRACE_CONTROL_STOP = 1
CLIENT_CONTEXT_SYSTEM_TIME = 2  # метки времени событий в формате FILETIME

TRACEHANDLE = ctypes.c_uint64


class Guid(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class WnodeHeader(ctypes.Structure):
    _fields_ = [
        ("BufferSize", ctypes.c_uint32),
        ("ProviderId", ctypes.c_uint32),
        ("HistoricalContext", ctypes.c_uint64),
        ("TimeStamp", ctypes.c_int64),
        ("Guid", Guid),
        ("ClientContext", ctypes.c_uint32),
        ("Flags", ctypes.c_uint32),
    ]


class EventTraceProperties(ctypes.Structure):
    _fields_ = [
        ("Wnode", WnodeHeader),
        ("BufferSize", ctypes.c_uint32),  # размер одного буфера, КБ
        ("MinimumBuffers", ctypes.c_uint32),
        ("MaximumBuffers", ctypes.c_uint32),
        ("MaximumFileSize", ctypes.c_uint32),
        ("LogFileMode", ctypes.c_uint32),
        ("FlushTimer", ctypes.c_uint32),
        ("EnableFlags", ctypes.c_uint32),
        ("AgeLimit", ctypes.c_int32),
        ("NumberOfBuffers", ctypes.c_uint32),
        ("FreeBuffers", ctypes.c_uint32),
        ("EventsLost", ctypes.c_uint32),
        ("BuffersWritten", ctypes.c_uint32),
        ("LogBuffersLost", ctypes.c_uint32),
        ("RealTimeBuffersLost", ctypes.c_uint32),
        ("LoggerThreadId", ctypes.c_void_p),
        ("LogFileNameOffset", ctypes.c_uint32),
        ("LoggerNameOffset", ctypes.c_uint32),
    ]


class PropertiesBuffer:
    """Блок памяти: EVENT_TRACE_PROPERTIES и сразу за ним имя сессии (UTF-16)."""

    def __init__(
        self,
        session_name: str,
        *,
        buffer_kb: int = 64,
        min_buffers: int = 16,
        max_buffers: int = 64,
    ) -> None:
        header_size = ctypes.sizeof(EventTraceProperties)
        name_bytes = (len(session_name) + 1) * 2
        self._raw = ctypes.create_string_buffer(header_size + name_bytes)
        self.props = EventTraceProperties.from_buffer(self._raw)
        self.props.Wnode.BufferSize = len(self._raw)
        self.props.Wnode.Flags = WNODE_FLAG_TRACED_GUID
        self.props.Wnode.ClientContext = CLIENT_CONTEXT_SYSTEM_TIME
        self.props.BufferSize = buffer_kb
        self.props.MinimumBuffers = min_buffers
        self.props.MaximumBuffers = max_buffers
        self.props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE
        self.props.LoggerNameOffset = header_size

    @property
    def address(self) -> int:
        return ctypes.addressof(self._raw)


_advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

_start_trace = _advapi32.StartTraceW
_start_trace.argtypes = [ctypes.POINTER(TRACEHANDLE), ctypes.c_wchar_p, ctypes.c_void_p]
_start_trace.restype = ctypes.c_uint32

_control_trace = _advapi32.ControlTraceW
_control_trace.argtypes = [TRACEHANDLE, ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_uint32]
_control_trace.restype = ctypes.c_uint32


def start_trace(name: str, buf: PropertiesBuffer) -> tuple[int, int]:
    """StartTraceW. Возвращает (код ошибки, handle сессии)."""
    handle = TRACEHANDLE(0)
    code = int(_start_trace(ctypes.byref(handle), name, buf.address))
    return code, int(handle.value)


def control_trace(name: str, buf: PropertiesBuffer, control_code: int) -> int:
    """ControlTraceW по имени сессии (handle = 0). Возвращает код ошибки."""
    return int(_control_trace(0, name, buf.address, control_code))
