import ctypes

import pytest

from zsentinel.etw.tdh import (
    HEADER_SIZE,
    PROPERTY_SIZE,
    InfoHeader,
    PropertyInfo,
    TdhError,
    parse_event_info,
)


def test_struct_sizes_match_windows_x64() -> None:
    assert ctypes.sizeof(InfoHeader) == HEADER_SIZE == 112
    assert ctypes.sizeof(PropertyInfo) == PROPERTY_SIZE == 24


def test_parse_reads_field_names_and_types() -> None:
    name = "ProcessID"
    name_offset = HEADER_SIZE + PROPERTY_SIZE
    buf = ctypes.create_string_buffer(name_offset + (len(name) + 1) * 2)
    header = InfoHeader.from_buffer(buf)
    header.PropertyCount = 1
    header.EventDescriptor.Id = 1
    header.EventDescriptor.Version = 4
    prop = PropertyInfo.from_buffer(buf, HEADER_SIZE)
    prop.NameOffset = name_offset
    prop.InType = 8
    ctypes.memmove(ctypes.addressof(buf) + name_offset, name.encode("utf-16-le"), len(name) * 2)
    schema = parse_event_info(buf)
    assert (schema.event_id, schema.version) == (1, 4)
    assert len(schema.fields) == 1
    assert schema.fields[0].name == "ProcessID"
    assert schema.fields[0].in_type == 8


def test_parse_rejects_offset_outside_buffer() -> None:
    buf = ctypes.create_string_buffer(HEADER_SIZE + PROPERTY_SIZE)
    InfoHeader.from_buffer(buf).PropertyCount = 1
    PropertyInfo.from_buffer(buf, HEADER_SIZE).NameOffset = 10_000
    with pytest.raises(TdhError):
        parse_event_info(buf)


def test_parse_rejects_property_count_larger_than_buffer() -> None:
    buf = ctypes.create_string_buffer(HEADER_SIZE + PROPERTY_SIZE)
    InfoHeader.from_buffer(buf).PropertyCount = 1000
    with pytest.raises(TdhError):
        parse_event_info(buf)
