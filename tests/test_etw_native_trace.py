import ctypes

from zsentinel.etw.native_trace import (
    EventHeader,
    EventRecord,
    EventTrace,
    EventTraceLogfile,
    TraceLogfileHeader,
    guid_from_string,
)


def test_struct_sizes_match_windows_x64() -> None:
    assert ctypes.sizeof(EventHeader) == 80
    assert ctypes.sizeof(EventRecord) == 112
    assert ctypes.sizeof(EventTrace) == 88
    assert ctypes.sizeof(TraceLogfileHeader) == 280
    assert ctypes.sizeof(EventTraceLogfile) == 448


def test_guid_from_string_uses_windows_layout() -> None:
    guid = guid_from_string("22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716")
    assert guid.Data1 == 0x22FB2CD6
    assert guid.Data2 == 0x0E7B
    assert guid.Data3 == 0x422B
    assert bytes(guid.Data4) == bytes.fromhex("A0C72FAD1FD0E716")
