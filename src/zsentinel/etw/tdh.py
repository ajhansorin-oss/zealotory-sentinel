"""Схемы событий через TDH с кешем по (провайдер, ID события, версия).

Документация:
https://learn.microsoft.com/windows/win32/api/tdh/nf-tdh-tdhgeteventinformation
https://learn.microsoft.com/windows/win32/api/tdh/ns-tdh-trace_event_info
https://learn.microsoft.com/windows/win32/api/tdh/ns-tdh-event_property_info
"""

import ctypes
import uuid
from dataclasses import dataclass
from typing import Any

from zsentinel.etw.native import ERROR_SUCCESS, Guid
from zsentinel.etw.native_trace import EventDescriptor, EventRecord

ERROR_INSUFFICIENT_BUFFER = 122

HEADER_SIZE = 112  # TRACE_EVENT_INFO без массива свойств (посчитано вручную)
PROPERTY_SIZE = 24  # EVENT_PROPERTY_INFO (посчитано вручную)


class InfoHeader(ctypes.Structure):
    """Начало TRACE_EVENT_INFO."""

    _fields_ = [
        ("ProviderGuid", Guid),
        ("EventGuid", Guid),
        ("EventDescriptor", EventDescriptor),
        ("DecodingSource", ctypes.c_uint32),
        ("ProviderNameOffset", ctypes.c_uint32),
        ("LevelNameOffset", ctypes.c_uint32),
        ("ChannelNameOffset", ctypes.c_uint32),
        ("KeywordsNameOffset", ctypes.c_uint32),
        ("TaskNameOffset", ctypes.c_uint32),
        ("OpcodeNameOffset", ctypes.c_uint32),
        ("EventMessageOffset", ctypes.c_uint32),
        ("ProviderMessageOffset", ctypes.c_uint32),
        ("BinaryXMLOffset", ctypes.c_uint32),
        ("BinaryXMLSize", ctypes.c_uint32),
        ("EventNameOffset", ctypes.c_uint32),
        ("EventAttributesOffset", ctypes.c_uint32),
        ("PropertyCount", ctypes.c_uint32),
        ("TopLevelPropertyCount", ctypes.c_uint32),
        ("Flags", ctypes.c_uint32),
    ]


class PropertyInfo(ctypes.Structure):
    """EVENT_PROPERTY_INFO. Объединение типов разложено в плоские поля."""

    _fields_ = [
        ("Flags", ctypes.c_uint32),
        ("NameOffset", ctypes.c_uint32),
        ("InType", ctypes.c_uint16),  # при Flags & 1 (структура) это StructStartIndex
        ("OutType", ctypes.c_uint16),  # при Flags & 1 это NumOfStructMembers
        ("MapNameOffset", ctypes.c_uint32),
        ("Count", ctypes.c_uint16),
        ("Length", ctypes.c_uint16),
        ("Reserved", ctypes.c_uint32),
    ]


class TdhError(Exception):
    def __init__(self, message: str, code: int = 0) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class FieldInfo:
    name: str
    in_type: int
    out_type: int
    flags: int
    count: int
    length: int


@dataclass(frozen=True, slots=True)
class EventSchema:
    provider: str
    event_id: int
    version: int
    task_name: str
    opcode_name: str
    fields: tuple[FieldInfo, ...]


def parse_event_info(buf: Any) -> EventSchema:
    """Разбирает буфер TRACE_EVENT_INFO. Проверяет границы: смещения не доверяем."""
    total = ctypes.sizeof(buf)
    if total < HEADER_SIZE:
        raise TdhError("buffer is smaller than TRACE_EVENT_INFO header")
    header = InfoHeader.from_buffer(buf)
    base = ctypes.addressof(buf)

    def text(offset: int) -> str:
        if offset == 0:
            return ""
        if offset >= total - 1:
            raise TdhError(f"string offset {offset} is outside the buffer")
        return ctypes.wstring_at(base + offset)

    count = int(header.PropertyCount)
    if HEADER_SIZE + count * PROPERTY_SIZE > total:
        raise TdhError(f"{count} properties do not fit into the buffer")
    fields = []
    for index in range(count):
        prop = PropertyInfo.from_buffer(buf, HEADER_SIZE + index * PROPERTY_SIZE)
        fields.append(
            FieldInfo(
                name=text(int(prop.NameOffset)),
                in_type=int(prop.InType),
                out_type=int(prop.OutType),
                flags=int(prop.Flags),
                count=int(prop.Count),
                length=int(prop.Length),
            )
        )
    desc = header.EventDescriptor
    return EventSchema(
        provider=str(uuid.UUID(bytes_le=bytes(header.ProviderGuid))),
        event_id=int(desc.Id),
        version=int(desc.Version),
        task_name=text(int(header.TaskNameOffset)),
        opcode_name=text(int(header.OpcodeNameOffset)),
        fields=tuple(fields),
    )


_tdh = ctypes.WinDLL("tdh", use_last_error=True)
_get_event_information = _tdh.TdhGetEventInformation
_get_event_information.argtypes = [
    ctypes.POINTER(EventRecord),
    ctypes.c_uint32,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.c_uint32),
]
_get_event_information.restype = ctypes.c_uint32


def read_schema(record_ptr: Any) -> EventSchema:
    """Спрашивает схему у TDH. record_ptr: POINTER(EventRecord) из колбэка."""
    size = ctypes.c_uint32(0)
    code = int(_get_event_information(record_ptr, 0, None, None, ctypes.byref(size)))
    if code != ERROR_INSUFFICIENT_BUFFER:
        raise TdhError(f"TdhGetEventInformation (size query) failed: {code}", code)
    buf = ctypes.create_string_buffer(size.value)
    code = int(_get_event_information(record_ptr, 0, None, buf, ctypes.byref(size)))
    if code != ERROR_SUCCESS:
        raise TdhError(f"TdhGetEventInformation failed: {code}", code)
    return parse_event_info(buf)


class SchemaCache:
    """Кеш схем по (провайдер, ID, версия). Не потокобезопасен: один поток-владелец."""

    def __init__(self) -> None:
        self._items: dict[tuple[bytes, int, int], EventSchema] = {}
        self.hits = 0
        self.misses = 0

    def get(self, record_ptr: Any) -> EventSchema:
        header = record_ptr.contents.EventHeader
        desc = header.EventDescriptor
        key = (bytes(header.ProviderId), int(desc.Id), int(desc.Version))
        schema = self._items.get(key)
        if schema is not None:
            self.hits += 1
            return schema
        schema = read_schema(record_ptr)
        self._items[key] = schema
        self.misses += 1
        return schema
