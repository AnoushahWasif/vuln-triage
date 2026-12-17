import json
import time

import pytest

from vuln_triage.parsers import MAX_BYTES, MAX_DEPTH, ParseError, load_json


def nested(levels: int) -> bytes:
    return b'{"a":' * (levels - 1) + b"[]" + b"}" * (levels - 1)


def test_the_deepest_allowed_json_loads() -> None:
    assert load_json(nested(MAX_DEPTH)) is not None


def test_one_level_deeper_is_refused_before_parsing() -> None:
    with pytest.raises(ParseError, match=f"more than {MAX_DEPTH} levels"):
        load_json(nested(MAX_DEPTH + 1))


@pytest.mark.parametrize(
    "text",
    [
        "[[[[[[[[[[",  # inside a string
        'quote \\" then [[[[[[[[[[',  # an escaped quote does not end the string
        "backslash \\\\",  # an escaped backslash does
    ],
)
def test_brackets_inside_strings_do_not_count(text: str) -> None:
    deep_string = json.dumps({"s": text * (MAX_DEPTH * 2), "after": [1]}).encode()
    assert load_json(deep_string)["after"] == [1]


def lockfile_like(size: int) -> bytes:
    entry = json.dumps({"name": "some-package", "version": "1.2.3", "dependencies": {"a": "^1.0"}})
    return ("[" + ",".join([entry] * (size // (len(entry) + 1))) + "]").encode()


def five_mb_of(chunk: bytes) -> bytes:
    """A JSON array of one chunk repeated until the file is just under the size cap."""
    return b"[" + b",".join([chunk] * ((MAX_BYTES - 2) // (len(chunk) + 1))) + b"]"


@pytest.mark.parametrize(
    ("data", "loads"),
    [
        (five_mb_of(json.dumps({"name": "pkg", "version": "1.2.3", "dependencies": {"a": "^1.0"}}).encode()), True),
        (five_mb_of(b"[]"), True),  # as many brackets as fit
        (five_mb_of(b"[" * 60 + b"]" * 60), True),  # deep and wide at once
        (b"[" * (MAX_BYTES // 2) + b"]" * (MAX_BYTES // 2), False),
    ],
    ids=["lockfile", "flat", "deep-and-wide", "deepest"],
)
def test_five_megabytes_of_any_shape_is_handled_quickly(data: bytes, loads: bool) -> None:
    assert len(data) <= MAX_BYTES
    start = time.perf_counter()
    if loads:
        load_json(data)
    else:
        with pytest.raises(ParseError, match="levels deep"):
            load_json(data)
    assert time.perf_counter() - start < 5  # catches quadratic work (peeling layers took over 5 s), not tuning
