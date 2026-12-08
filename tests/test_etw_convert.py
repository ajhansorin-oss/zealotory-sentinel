import pytest

from zsentinel.etw.convert import ConvertError, convert_event
from zsentinel.etw.fields import Value
from zsentinel.model import (
    ImageLoad,
    ProcessKey,
    ProcessStart,
    ProcessStop,
    make_event_decoder,
    make_event_encoder,
)

START_VALUES: dict[str, Value] = {
    "ProcessID": 2456,
    "ProcessSequenceNumber": 9412,
    "CreateTime": 134411836819636791,
    "ParentProcessID": 15372,
    "ParentProcessSequenceNumber": 3817,
    "SessionID": 3,
    "Flags": 0,
    "ProcessTokenElevationType": 3,
    "ProcessTokenIsElevated": 0,
    "MandatoryLabel": "S-1-16-8192",
    "ImageName": "\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe",
    "ImageChecksum": 398760,
    "TimeDateStamp": 254311302,
    "PackageFullName": "",
    "PackageRelativeAppId": "",
    "SecurityMitigations": 0,
}
STOP_VALUES: dict[str, Value] = {
    "ProcessID": 14244,
    "ProcessSequenceNumber": 9416,
    "CreateTime": 134411836820033618,
    "ExitTime": 134411836820722429,
    "ExitCode": 0,
    "ImageName": "tasklist.exe",
}
IMAGE_VALUES: dict[str, Value] = {
    "ImageBase": 140708752457728,
    "ImageSize": 110592,
    "ProcessID": 22640,
    "ImageCheckSum": 188510,
    "TimeDateStamp": 4164591196,
    "DefaultBase": 140708752457728,
    "ImageName": "\\Device\\HarddiskVolume3\\Windows\\System32\\kernel.appcore.dll",
}


def make_start() -> ProcessStart:
    event = convert_event(
        event_id=1,
        header_pid=15372,
        header_timestamp=134411836819637791,
        values=START_VALUES,
        seq=1,
    )
    assert isinstance(event, ProcessStart)
    return event


def make_stop() -> ProcessStop:
    event = convert_event(
        event_id=2,
        header_pid=14244,
        header_timestamp=134411836820722429,
        values=STOP_VALUES,
        seq=2,
    )
    assert isinstance(event, ProcessStop)
    return event


def make_image() -> ImageLoad:
    event = convert_event(
        event_id=5,
        header_pid=22640,
        header_timestamp=134411836819700000,
        values=IMAGE_VALUES,
        seq=3,
    )
    assert isinstance(event, ImageLoad)
    return event


def test_process_start_is_converted() -> None:
    event = make_start()
    assert event.process == ProcessKey(pid=2456, start_us=1796710081963679)
    assert event.ts_us == 1796710081963779
    assert event.parent_pid == 15372
    assert event.creator_pid == 15372
    assert event.image_path.endswith("cmd.exe")
    assert event.process_seq == 9412
    assert event.parent_process_seq == 3817
    assert event.session_id == 3
    assert event.integrity_sid == "S-1-16-8192"
    assert event.is_elevated is False
    assert event.command_line is None


def test_process_stop_key_uses_create_time() -> None:
    event = make_stop()
    assert event.process == ProcessKey(pid=14244, start_us=1796710082003361)
    assert event.exit_code == 0


def test_image_load_keeps_address_as_hex_string() -> None:
    event = make_image()
    assert event.pid == 22640
    assert event.image_base.startswith("0x7ff")
    assert event.image_size == 110592


def test_image_unload_is_not_in_model_yet() -> None:
    event = convert_event(
        event_id=6, header_pid=1, header_timestamp=134411836819700000, values={}, seq=1
    )
    assert event is None


def test_missing_field_is_reported() -> None:
    values = {k: v for k, v in START_VALUES.items() if k != "ParentProcessID"}
    with pytest.raises(ConvertError, match="ParentProcessID"):
        convert_event(
            event_id=1, header_pid=1, header_timestamp=134411836819637791, values=values, seq=1
        )


def test_value_too_large_for_u32_is_reported() -> None:
    values = dict(START_VALUES)
    values["ParentProcessID"] = 2**32
    with pytest.raises(ConvertError, match="too large"):
        convert_event(
            event_id=1, header_pid=1, header_timestamp=134411836819637791, values=values, seq=1
        )


def test_converted_events_survive_json_roundtrip() -> None:
    encoder = make_event_encoder()
    decoder = make_event_decoder()
    for event in (make_start(), make_stop(), make_image()):
        assert decoder.decode(encoder.encode(event)) == event
