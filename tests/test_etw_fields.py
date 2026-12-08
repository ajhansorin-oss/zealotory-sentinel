import contextlib

import pytest
from hypothesis import given
from hypothesis import strategies as st

from zsentinel.etw.fields import (
    FieldDecodeError,
    decode_fields,
    filetime_to_unix_us,
    pointer_size_from_flags,
)
from zsentinel.etw.tdh import EventSchema, FieldInfo


def schema_of(*fields: tuple[str, int]) -> EventSchema:
    return EventSchema(
        provider="test",
        event_id=1,
        version=4,
        task_name="",
        opcode_name="",
        fields=tuple(
            FieldInfo(name=name, in_type=kind, out_type=0, flags=0, count=1, length=0)
            for name, kind in fields
        ),
    )


PROCESS_START_V4 = schema_of(
    ("ProcessID", 8),
    ("ProcessSequenceNumber", 10),
    ("CreateTime", 17),
    ("ParentProcessID", 8),
    ("ParentProcessSequenceNumber", 10),
    ("SessionID", 8),
    ("Flags", 8),
    ("ProcessTokenElevationType", 8),
    ("ProcessTokenIsElevated", 8),
    ("MandatoryLabel", 19),
    ("ImageName", 1),
    ("ImageChecksum", 8),
    ("TimeDateStamp", 8),
    ("PackageFullName", 1),
    ("PackageRelativeAppId", 1),
    ("SecurityMitigations", 8),
)

# Первые 48 байт: реальные, из вывода probe_events.py на сборке 26300.
REAL_PREFIX = bytes.fromhex(
    "d84c0000"
    "776b020000000000"
    "957956634a86dd01"
    "d8390000"
    "766b020000000000"
    "05000000"
    "00000000"
    "02000000"
    "01000000"
)
# Дальше синтетика: SID S-1-16-12288, имя образа, контрольная сумма, штамп, пустые строки.
SYNTHETIC_TAIL = (
    bytes.fromhex("010100000000001000300000")
    + "C:\\x.exe".encode("utf-16-le")
    + b"\x00\x00"
    + bytes.fromhex("1100000022000000")
    + b"\x00\x00"
    + b"\x00\x00"
    + bytes.fromhex("00000000")
)


def test_process_start_v4_decodes_real_prefix_and_synthetic_tail() -> None:
    values = decode_fields(PROCESS_START_V4, REAL_PREFIX + SYNTHETIC_TAIL, 8)
    assert values["ProcessID"] == 19672
    assert values["ProcessSequenceNumber"] == 158583
    assert values["CreateTime"] == 0x01DD864A63567995
    assert values["ParentProcessID"] == 14808
    assert values["ParentProcessSequenceNumber"] == 158582
    assert values["SessionID"] == 5
    assert values["ProcessTokenElevationType"] == 2
    assert values["ProcessTokenIsElevated"] == 1
    assert values["MandatoryLabel"] == "S-1-16-12288"
    assert values["ImageName"] == "C:\\x.exe"


def test_truncated_data_is_rejected() -> None:
    with pytest.raises(FieldDecodeError):
        decode_fields(PROCESS_START_V4, REAL_PREFIX, 8)


def test_trailing_bytes_are_rejected() -> None:
    schema = schema_of(("ProcessID", 8))
    with pytest.raises(FieldDecodeError, match="trailing"):
        decode_fields(schema, b"\x01\x00\x00\x00\xff", 8)


def test_unterminated_string_is_rejected() -> None:
    schema = schema_of(("ImageName", 1))
    with pytest.raises(FieldDecodeError, match="unterminated"):
        decode_fields(schema, "ab".encode("utf-16-le"), 8)


def test_unknown_in_type_is_rejected() -> None:
    with pytest.raises(FieldDecodeError, match="unsupported"):
        decode_fields(schema_of(("X", 99)), b"\x00" * 8, 8)


def test_pointer_size_comes_from_header_flags() -> None:
    assert pointer_size_from_flags(0x40) == 8
    assert pointer_size_from_flags(0x20) == 4
    with pytest.raises(FieldDecodeError):
        pointer_size_from_flags(0)


def test_filetime_conversion() -> None:
    assert filetime_to_unix_us(116_444_736_000_000_000) == 0
    assert filetime_to_unix_us(116_444_736_010_000_000) == 1_000_000
    assert filetime_to_unix_us(0) == 0


@given(st.binary(max_size=200))
def test_decoder_raises_only_field_decode_error_on_random_bytes(data: bytes) -> None:
    schema = schema_of(("a", 8), ("b", 17), ("c", 19), ("d", 1), ("e", 2), ("f", 16))
    with contextlib.suppress(FieldDecodeError):
        decode_fields(schema, data, 8)
