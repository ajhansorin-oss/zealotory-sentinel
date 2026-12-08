"""Разбор данных события (UserData) по схеме TDH.

Данные считаем враждебными: каждое чтение проверяет границы.
Поддержаны только простые поля (не массивы, не структуры). Остальное: ошибка.
"""

from zsentinel.etw.tdh import EventSchema

IN_UNICODESTRING = 1
IN_ANSISTRING = 2
IN_UINT32 = 8
IN_UINT64 = 10
IN_POINTER = 16
IN_FILETIME = 17
IN_SID = 19

HEADER_FLAG_32_BIT = 0x0020
HEADER_FLAG_64_BIT = 0x0040
SID_MAX_SUBAUTHORITIES = 15
FILETIME_UNIX_EPOCH = 116_444_736_000_000_000  # интервалы по 100 нс между 1601 и 1970

Value = int | str


class FieldDecodeError(Exception):
    """Данные события не соответствуют схеме."""


def filetime_to_unix_us(filetime: int) -> int:
    """FILETIME (100 нс с 1601 г.) в микросекунды с 1970 г. Не меньше нуля."""
    return max(0, (filetime - FILETIME_UNIX_EPOCH) // 10)


def pointer_size_from_flags(header_flags: int) -> int:
    if header_flags & HEADER_FLAG_64_BIT:
        return 8
    if header_flags & HEADER_FLAG_32_BIT:
        return 4
    raise FieldDecodeError(f"cannot tell pointer size from header flags {header_flags:#x}")


def _read_int(data: bytes, pos: int, size: int) -> tuple[int, int]:
    if pos + size > len(data):
        raise FieldDecodeError(f"need {size} bytes at offset {pos}, have {len(data) - pos}")
    return int.from_bytes(data[pos : pos + size], "little"), pos + size


def _read_utf16(data: bytes, pos: int) -> tuple[str, int]:
    end = data.find(b"\x00\x00", pos)
    while end != -1 and (end - pos) % 2:
        end = data.find(b"\x00\x00", end + 1)  # терминатор обязан стоять на чётной границе
    if end == -1:
        raise FieldDecodeError("unterminated UTF-16 string")
    return data[pos:end].decode("utf-16-le", errors="replace"), end + 2


def _read_ansi(data: bytes, pos: int) -> tuple[str, int]:
    end = data.find(b"\x00", pos)
    if end == -1:
        raise FieldDecodeError("unterminated ANSI string")
    return data[pos:end].decode("utf-8", errors="replace"), end + 1


def _read_sid(data: bytes, pos: int) -> tuple[str, int]:
    if pos + 8 > len(data):
        raise FieldDecodeError("SID is cut off")
    revision = data[pos]
    count = data[pos + 1]
    if revision != 1 or count > SID_MAX_SUBAUTHORITIES:
        raise FieldDecodeError(f"invalid SID header: revision={revision} subauthorities={count}")
    size = 8 + 4 * count
    if pos + size > len(data):
        raise FieldDecodeError("SID is cut off")
    authority = int.from_bytes(data[pos + 2 : pos + 8], "big")
    parts = [
        int.from_bytes(data[pos + 8 + 4 * i : pos + 12 + 4 * i], "little") for i in range(count)
    ]
    return "S-1-" + str(authority) + "".join(f"-{p}" for p in parts), pos + size


def decode_fields(schema: EventSchema, data: bytes, pointer_size: int) -> dict[str, Value]:
    """Разбирает data по полям схемы. Весь буфер должен быть израсходован."""
    result: dict[str, Value] = {}
    pos = 0
    for field in schema.fields:
        if field.flags != 0 or field.count != 1:
            raise FieldDecodeError(f"{field.name}: arrays and structures are not supported")
        kind = field.in_type
        if kind == IN_UINT32:
            result[field.name], pos = _read_int(data, pos, 4)
        elif kind in (IN_UINT64, IN_FILETIME):
            result[field.name], pos = _read_int(data, pos, 8)
        elif kind == IN_POINTER:
            result[field.name], pos = _read_int(data, pos, pointer_size)
        elif kind == IN_UNICODESTRING:
            result[field.name], pos = _read_utf16(data, pos)
        elif kind == IN_ANSISTRING:
            result[field.name], pos = _read_ansi(data, pos)
        elif kind == IN_SID:
            result[field.name], pos = _read_sid(data, pos)
        else:
            raise FieldDecodeError(f"{field.name}: unsupported in-type {kind}")
    if pos != len(data):
        raise FieldDecodeError(f"{len(data) - pos} unread trailing bytes")
    return result
