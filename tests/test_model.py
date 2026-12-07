import msgspec
import pytest

from zsentinel.model import (
    ProcessKey,
    ProcessStart,
    make_event_decoder,
    make_event_encoder,
)


def make_start() -> ProcessStart:
    return ProcessStart(
        seq=1,
        ts_us=1_760_000_000_000_000,
        process=ProcessKey(pid=4242, start_us=1_760_000_000_000_000),
        parent_pid=1000,
        creator_pid=1000,
        image_path=r"C:\Windows\System32\cmd.exe",
        command_line="cmd.exe /c whoami",
    )


def test_roundtrip_keeps_event_equal() -> None:
    event = make_start()
    raw = make_event_encoder().encode(event)
    assert make_event_decoder().decode(raw) == event


def test_type_tag_is_written_to_json() -> None:
    raw = make_event_encoder().encode(make_start())
    assert b'"type":"process_start"' in raw


def test_unknown_field_is_rejected() -> None:
    raw = (
        b'{"type":"process_stop","seq":1,"ts_us":1,'
        b'"process":{"pid":1,"start_us":1},"exit_code":0,"evil":1}'
    )
    with pytest.raises(msgspec.ValidationError):
        make_event_decoder().decode(raw)


def test_pid_out_of_range_is_rejected() -> None:
    raw = (
        b'{"type":"process_stop","seq":1,"ts_us":1,'
        b'"process":{"pid":4294967296,"start_us":1},"exit_code":0}'
    )
    with pytest.raises(msgspec.ValidationError):
        make_event_decoder().decode(raw)


def test_unknown_event_type_is_rejected() -> None:
    raw = b'{"type":"nope","seq":1,"ts_us":1}'
    with pytest.raises(msgspec.ValidationError):
        make_event_decoder().decode(raw)


def test_event_is_immutable() -> None:
    event = make_start()
    field = "seq"
    with pytest.raises(AttributeError):
        setattr(event, field, 5)


def test_pid_reuse_gives_different_keys() -> None:
    first = ProcessKey(pid=4242, start_us=100)
    second = ProcessKey(pid=4242, start_us=200)
    assert first != second
    assert len({first, second}) == 2
    assert first == ProcessKey(pid=4242, start_us=100)
