import ctypes
import uuid

import pytest

from zsentinel.etw.native import (
    ERROR_WMI_INSTANCE_NOT_FOUND,
    EventTraceProperties,
    WnodeHeader,
)
from zsentinel.etw.session import EtwError, EtwSession

needs_admin = pytest.mark.skipif(
    not ctypes.windll.shell32.IsUserAnAdmin(),
    reason="ETW session needs an elevated (administrator) shell",
)


def unique_name() -> str:
    return f"ZSentinel-test-{uuid.uuid4().hex[:8]}"


def test_struct_sizes_match_windows_x64() -> None:
    assert ctypes.sizeof(ctypes.c_void_p) == 8
    assert ctypes.sizeof(WnodeHeader) == 48
    assert ctypes.sizeof(EventTraceProperties) == 120


@needs_admin
def test_session_starts_reports_zero_loss_and_stops() -> None:
    session = EtwSession(unique_name())
    try:
        session.start()
        stats = session.query()
        assert stats.events_lost == 0
        assert stats.number_of_buffers >= 1
    finally:
        session.stop()
    # после остановки сессии больше нет
    with pytest.raises(EtwError) as info:
        session.query()
    assert info.value.code == ERROR_WMI_INSTANCE_NOT_FOUND


@needs_admin
def test_stop_is_idempotent() -> None:
    session = EtwSession(unique_name())
    session.start()
    assert session.stop() is not None
    assert session.stop() is None


@needs_admin
def test_stale_session_with_same_name_is_cleaned_up() -> None:
    name = unique_name()
    stale = EtwSession(name)
    fresh = EtwSession(name)
    stale.start()
    try:
        fresh.start()  # должна убрать «зависшую» и создать заново
        assert fresh.query().events_lost == 0
    finally:
        fresh.stop()
        stale.stop()
