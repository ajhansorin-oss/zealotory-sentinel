from pathlib import Path

import msgspec
import pytest

from zsentinel.model import (
    FORMAT_NAME,
    SCHEMA_VERSION,
    Event,
    FileHeader,
    ProcessKey,
    ProcessStart,
    ProcessStop,
    make_event_encoder,
)
from zsentinel.recording import MAX_LINE_BYTES, JsonlSink, JsonlSource, RecordingError


def header_line(version: int = SCHEMA_VERSION) -> bytes:
    header = FileHeader(format=FORMAT_NAME, schema_version=version, created_us=1)
    return msgspec.json.encode(header)


def sample_events() -> list[Event]:
    key = ProcessKey(pid=4242, start_us=1_760_000_000_000_000)
    return [
        ProcessStart(
            seq=1,
            ts_us=key.start_us,
            process=key,
            parent_pid=1000,
            image_path=r"C:\Windows\System32\cmd.exe",
            command_line="cmd.exe /c whoami",
        ),
        ProcessStop(seq=2, ts_us=key.start_us + 5_000_000, process=key, exit_code=0),
    ]


def event_lines(events: list[Event]) -> list[bytes]:
    encoder = make_event_encoder()
    return [encoder.encode(event) for event in events]


def read_all(path: Path) -> list[Event]:
    return list(JsonlSource(path).events())


@pytest.mark.parametrize("name", ["rec.jsonl", "rec.jsonl.gz"])
def test_write_then_read_roundtrip(tmp_path: Path, name: str) -> None:
    path = tmp_path / name
    events = sample_events()
    with JsonlSink(path, created_us=1, note="test") as sink:
        for event in events:
            sink.handle(event)
    assert read_all(path) == events


def test_sink_rejects_non_increasing_seq(tmp_path: Path) -> None:
    first, _ = sample_events()
    with JsonlSink(tmp_path / "rec.jsonl", created_us=1) as sink:
        sink.handle(first)
        with pytest.raises(ValueError):
            sink.handle(first)


def test_reader_survives_bom_crlf_and_blank_lines(tmp_path: Path) -> None:
    path = tmp_path / "rec.jsonl"
    body = b"\r\n".join([header_line(), b"", *event_lines(sample_events())]) + b"\r\n\r\n"
    path.write_bytes(b"\xef\xbb\xbf" + body)
    assert read_all(path) == sample_events()


def test_reader_rejects_wrong_schema_version(tmp_path: Path) -> None:
    path = tmp_path / "rec.jsonl"
    path.write_bytes(header_line(version=999) + b"\n")
    with pytest.raises(RecordingError, match="schema_version"):
        read_all(path)


def test_reader_rejects_empty_file(tmp_path: Path) -> None:
    path = tmp_path / "rec.jsonl"
    path.write_bytes(b"")
    with pytest.raises(RecordingError, match="empty"):
        read_all(path)


def test_reader_reports_line_number_of_garbage(tmp_path: Path) -> None:
    path = tmp_path / "rec.jsonl"
    first, _ = sample_events()
    lines = [header_line(), *event_lines([first]), b"this is not json"]
    path.write_bytes(b"\n".join(lines) + b"\n")
    with pytest.raises(RecordingError, match="line 3"):
        read_all(path)


def test_reader_rejects_non_increasing_seq(tmp_path: Path) -> None:
    path = tmp_path / "rec.jsonl"
    first, _ = sample_events()
    lines = [header_line(), *event_lines([first, first])]
    path.write_bytes(b"\n".join(lines) + b"\n")
    with pytest.raises(RecordingError, match="does not increase"):
        read_all(path)


def test_reader_rejects_oversized_line(tmp_path: Path) -> None:
    path = tmp_path / "rec.jsonl"
    path.write_bytes(header_line() + b"\n" + b"x" * (MAX_LINE_BYTES + 10) + b"\n")
    with pytest.raises(RecordingError, match="longer than"):
        read_all(path)
