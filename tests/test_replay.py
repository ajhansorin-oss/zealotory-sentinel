from pathlib import Path

import pytest

from zsentinel.cli import main
from zsentinel.model import Event, ProcessStart
from zsentinel.pipeline import run_pipeline
from zsentinel.recording import JsonlSink, JsonlSource

SAMPLE = Path(__file__).parent / "data" / "sample_events.jsonl"


class ListSink:
    def __init__(self) -> None:
        self.events: list[Event] = []
        self.closed = False

    def handle(self, event: Event) -> None:
        self.events.append(event)

    def close(self) -> None:
        self.closed = True


class ExplodingSink:
    def __init__(self) -> None:
        self.closed = False

    def handle(self, event: Event) -> None:
        raise RuntimeError("boom")

    def close(self) -> None:
        self.closed = True


def test_sample_file_replays_through_pipeline() -> None:
    sink = ListSink()
    stats = run_pipeline(JsonlSource(SAMPLE), [sink])
    assert stats.total == 4
    assert stats.by_type == {"ProcessStart": 2, "ProcessStop": 2}
    assert len(sink.events) == 4
    assert sink.closed


def test_sample_file_is_causally_consistent() -> None:
    sink = ListSink()
    run_pipeline(JsonlSource(SAMPLE), [sink])
    first, second = sink.events[0], sink.events[1]
    assert isinstance(first, ProcessStart)
    assert isinstance(second, ProcessStart)
    assert second.parent_pid == first.process.pid
    times = [event.ts_us for event in sink.events]
    assert times == sorted(times)


def test_record_then_replay_gives_same_events(tmp_path: Path) -> None:
    out = tmp_path / "copy.jsonl.gz"
    run_pipeline(JsonlSource(SAMPLE), [JsonlSink(out, created_us=1)])
    original = ListSink()
    copy = ListSink()
    run_pipeline(JsonlSource(SAMPLE), [original])
    run_pipeline(JsonlSource(out), [copy])
    assert copy.events == original.events


def test_sinks_are_closed_when_a_sink_fails() -> None:
    bad = ExplodingSink()
    good = ListSink()
    with pytest.raises(RuntimeError):
        run_pipeline(JsonlSource(SAMPLE), [bad, good])
    assert bad.closed
    assert good.closed


def test_cli_replay_ok(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["replay", str(SAMPLE)]) == 0
    out = capsys.readouterr().out
    assert "replayed 4 events" in out
    assert "ProcessStart: 2" in out


def test_cli_reports_corrupted_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bad = tmp_path / "bad.jsonl"
    bad.write_bytes(b"this is not json\n")
    assert main(["replay", str(bad)]) == 1
    assert "error" in capsys.readouterr().err


def test_cli_reports_missing_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["replay", str(tmp_path / "nope.jsonl")]) == 2
    assert "error" in capsys.readouterr().err
