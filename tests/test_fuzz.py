import contextlib

import msgspec
from hypothesis import given
from hypothesis import strategies as st

from zsentinel.model import make_event_decoder


@given(st.binary(max_size=2000))
def test_decoder_raises_only_decode_error_on_random_bytes(data: bytes) -> None:
    with contextlib.suppress(msgspec.DecodeError):
        make_event_decoder().decode(data)


@given(st.text(max_size=500))
def test_decoder_raises_only_decode_error_on_random_text(text: str) -> None:
    with contextlib.suppress(msgspec.DecodeError):
        make_event_decoder().decode(text.encode("utf-8"))
