"""Запись и воспроизведение событий в формате JSONL.

Первая строка файла: заголовок FileHeader. Дальше по одному событию на строку.
Файл с расширением .gz сжимается gzip. Читатель считает файл враждебным.
"""

import gzip
import io
from collections.abc import Iterator
from pathlib import Path
from types import TracebackType

import msgspec

from zsentinel.model import (
    FORMAT_NAME,
    SCHEMA_VERSION,
    Event,
    FileHeader,
    make_event_decoder,
    make_event_encoder,
)

# Верхняя граница длины одной строки файла (с символом переноса).
# Командная строка до 32767 символов, в JSON каждый символ занимает до 6 байт.
MAX_LINE_BYTES = 1_048_576
_UTF8_BOM = b"\xef\xbb\xbf"


class RecordingError(Exception):
    """Файл записи повреждён или не подходит по формату."""


def _open_write(path: Path) -> io.BufferedIOBase:
    if path.suffix == ".gz":
        return gzip.open(path, "wb")
    return open(path, "wb")


def _open_read(path: Path) -> io.BufferedIOBase:
    if path.suffix == ".gz":
        return gzip.open(path, "rb")
    return open(path, "rb")


class JsonlSink:
    """Приёмник событий, который пишет их в JSONL-файл."""

    def __init__(self, path: Path, *, created_us: int, note: str = "") -> None:
        self._encoder = make_event_encoder()
        self._last_seq = -1
        self._file = _open_write(path)
        header = FileHeader(
            format=FORMAT_NAME,
            schema_version=SCHEMA_VERSION,
            created_us=created_us,
            note=note,
        )
        self._file.write(msgspec.json.encode(header) + b"\n")

    def handle(self, event: Event) -> None:
        if event.seq <= self._last_seq:
            raise ValueError(f"seq must increase: got {event.seq} after {self._last_seq}")
        self._last_seq = event.seq
        self._file.write(self._encoder.encode(event) + b"\n")

    def close(self) -> None:
        self._file.close()

    def __enter__(self) -> "JsonlSink":
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()


def _numbered_lines(file: io.BufferedIOBase) -> Iterator[tuple[int, bytes]]:
    """Отдаёт непустые строки с номерами. Длина строки ограничена."""
    number = 0
    while True:
        raw = file.readline(MAX_LINE_BYTES + 1)
        if not raw:
            return
        number += 1
        if len(raw) > MAX_LINE_BYTES:
            raise RecordingError(f"line {number}: longer than {MAX_LINE_BYTES} bytes")
        if number == 1 and raw.startswith(_UTF8_BOM):
            raw = raw[len(_UTF8_BOM) :]
        line = raw.strip()
        if line:
            yield number, line


class JsonlSource:
    """Источник событий, который читает JSONL-файл записи."""

    def __init__(self, path: Path) -> None:
        self._path = path

    def events(self) -> Iterator[Event]:
        decoder = make_event_decoder()
        last_seq = -1
        header_seen = False
        with _open_read(self._path) as file:
            for number, line in _numbered_lines(file):
                if not header_seen:
                    self._check_header(number, line)
                    header_seen = True
                    continue
                try:
                    event = decoder.decode(line)
                except msgspec.DecodeError as exc:
                    raise RecordingError(f"line {number}: {exc}") from exc
                if event.seq <= last_seq:
                    raise RecordingError(
                        f"line {number}: seq {event.seq} does not increase (previous {last_seq})"
                    )
                last_seq = event.seq
                yield event
        if not header_seen:
            raise RecordingError("file is empty: header line is missing")

    @staticmethod
    def _check_header(number: int, line: bytes) -> None:
        try:
            header = msgspec.json.decode(line, type=FileHeader)
        except msgspec.DecodeError as exc:
            raise RecordingError(f"line {number}: bad header: {exc}") from exc
        if header.schema_version != SCHEMA_VERSION:
            raise RecordingError(
                f"unsupported schema_version {header.schema_version}, expected {SCHEMA_VERSION}"
            )
