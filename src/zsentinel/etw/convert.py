"""Преобразование разобранных полей ETW в события единой модели.

Чистые функции: без WinAPI и без часов, поэтому проверяются обычными тестами.
Поля берём по именам из схемы TDH, а не по номерам: набор полей зависит от версии события.
"""

from collections.abc import Mapping

from zsentinel.etw.fields import Value, filetime_to_unix_us
from zsentinel.model import (
    MAX_SAFE_INT,
    Event,
    ImageLoad,
    ProcessKey,
    ProcessStart,
    ProcessStop,
)

EVENT_PROCESS_START = 1
EVENT_PROCESS_STOP = 2
EVENT_IMAGE_LOAD = 5

_U32_MAX = 0xFFFFFFFF
_U64_MAX = 2**64 - 1
_I64_MAX = 2**63 - 1


class ConvertError(Exception):
    """Поля события не подходят для модели."""


def _int(values: Mapping[str, Value], name: str, maximum: int = _U32_MAX) -> int:
    value = values.get(name)
    if not isinstance(value, int):
        raise ConvertError(f"field {name} is missing or is not a number")
    if value > maximum:
        raise ConvertError(f"field {name} is too large: {value}")
    return value


def _text(values: Mapping[str, Value], name: str) -> str:
    value = values.get(name)
    if not isinstance(value, str):
        raise ConvertError(f"field {name} is missing or is not a string")
    return value


def _process_key(values: Mapping[str, Value]) -> ProcessKey:
    create_time = _int(values, "CreateTime", _I64_MAX)
    return ProcessKey(
        pid=_int(values, "ProcessID"),
        start_us=filetime_to_unix_us(create_time),
    )


def convert_event(
    *,
    event_id: int,
    header_pid: int,
    header_timestamp: int,
    values: Mapping[str, Value],
    seq: int,
) -> Event | None:
    """Строит событие модели. Возвращает None, если такого вида в модели ещё нет."""
    ts_us = filetime_to_unix_us(header_timestamp)
    if event_id == EVENT_PROCESS_START:
        return ProcessStart(
            seq=seq,
            ts_us=ts_us,
            process=_process_key(values),
            parent_pid=_int(values, "ParentProcessID"),
            image_path=_text(values, "ImageName"),
            creator_pid=header_pid,
            process_seq=_int(values, "ProcessSequenceNumber", MAX_SAFE_INT),
            parent_process_seq=_int(values, "ParentProcessSequenceNumber", MAX_SAFE_INT),
            session_id=_int(values, "SessionID"),
            integrity_sid=_text(values, "MandatoryLabel"),
            is_elevated=_int(values, "ProcessTokenIsElevated") != 0,
        )
    if event_id == EVENT_PROCESS_STOP:
        return ProcessStop(
            seq=seq,
            ts_us=ts_us,
            process=_process_key(values),
            exit_code=_int(values, "ExitCode"),
        )
    if event_id == EVENT_IMAGE_LOAD:
        return ImageLoad(
            seq=seq,
            ts_us=ts_us,
            pid=_int(values, "ProcessID"),
            image_base=f"0x{_int(values, 'ImageBase', _U64_MAX):x}",
            image_size=_int(values, "ImageSize", MAX_SAFE_INT),
            image_path=_text(values, "ImageName"),
        )
    return None
