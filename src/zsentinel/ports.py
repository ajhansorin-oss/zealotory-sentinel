"""Порты: контракты между модулями. Модули знают только эти интерфейсы."""

from collections.abc import Iterator
from typing import Protocol

from zsentinel.model import Event


class EventSource(Protocol):
    """Откуда берутся события: файл записи, живая ETW-сессия, канал из VM."""

    def events(self) -> Iterator[Event]: ...


class EventSink(Protocol):
    """Куда идут события: запись в файл, детекции, хранилище."""

    def handle(self, event: Event) -> None: ...

    def close(self) -> None: ...
