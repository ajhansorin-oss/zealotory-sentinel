"""Единая модель события Zealotory Sentinel. Схема версии 1.

Все модули общаются только через эти типы. Данные из файла или из VM
считаются враждебными: проверка диапазонов и длин происходит при декодировании.
"""

from typing import Annotated, Final, Literal

import msgspec

SCHEMA_VERSION = 1
FORMAT_NAME: Final[Literal["zsentinel-events"]] = "zsentinel-events"

# Наибольшее целое, которое JavaScript хранит без потери точности: 2**53 - 1.
# Фронтенд читает те же числа, поэтому ограничиваем ими и время, и seq.
MAX_SAFE_INT = 2**53 - 1

U32 = Annotated[int, msgspec.Meta(ge=0, le=0xFFFFFFFF)]
SafeInt = Annotated[int, msgspec.Meta(ge=0, le=MAX_SAFE_INT)]
# Время: микросекунды с 1970-01-01 UTC.
TimestampUs = SafeInt
# Windows ограничивает путь и командную строку 32767 символами.
PathStr = Annotated[str, msgspec.Meta(max_length=32767)]
CommandLineStr = Annotated[str, msgspec.Meta(max_length=32767)]
NoteStr = Annotated[str, msgspec.Meta(max_length=1000)]


class ProcessKey(msgspec.Struct, frozen=True, kw_only=True, gc=False):
    """Идентификатор процесса: PID плюс время создания (PID переиспользуются)."""

    pid: U32
    start_us: TimestampUs


class _EventBase(msgspec.Struct, frozen=True, kw_only=True, forbid_unknown_fields=True):
    """Поля, общие для всех событий."""

    seq: SafeInt  # порядковый номер в потоке, строго возрастает
    ts_us: TimestampUs  # момент события


class ProcessStart(_EventBase, frozen=True, tag="process_start"):
    process: ProcessKey
    parent_pid: U32
    image_path: PathStr
    creator_pid: U32 | None = None
    command_line: CommandLineStr | None = None


class ProcessStop(_EventBase, frozen=True, tag="process_stop"):
    process: ProcessKey
    exit_code: U32 | None = None


# Объединение всех видов событий. Новые виды добавляем сюда.
Event = ProcessStart | ProcessStop


class FileHeader(msgspec.Struct, frozen=True, kw_only=True, forbid_unknown_fields=True):
    """Первая строка файла записи."""

    format: Literal["zsentinel-events"]
    schema_version: int
    created_us: TimestampUs
    note: NoteStr = ""


def make_event_encoder() -> msgspec.json.Encoder:
    return msgspec.json.Encoder()


def make_event_decoder() -> msgspec.json.Decoder[Event]:
    return msgspec.json.Decoder(Event)
