from collections.abc import Callable
from pathlib import Path

import pytest

from vuln_triage.parsers import Package, Parsed, ParseError
from vuln_triage.parsers.toml_locks import parse_poetry, parse_uv

Parser = Callable[[bytes], Parsed]

UV_LOCK = b"""
version = 1
requires-python = ">=3.12"

[[package]]
name = "my-app"
version = "0.1.0"
source = { editable = "." }

[[package]]
name = "Jinja2"
version = "3.1.2"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "member"
version = "0.0.1"
source = { virtual = "packages/member" }

[[package]]
name = "forked"
version = "1.0.0"
source = { git = "https://github.com/org/forked?rev=main#abc123" }

[[package]]
name = "local-wheel"
version = "2.0"
source = { path = "wheels/local_wheel-2.0-py3-none-any.whl" }
"""

POETRY_LOCK = b"""
[[package]]
name = "urllib3"
version = "1.26.5"
description = "HTTP library"
optional = false
python-versions = ">=2.7"

[[package]]
name = "internal-lib"
version = "4.0.0"

[package.source]
type = "legacy"
url = "https://pypi.example.org/simple"
reference = "private"

[[package]]
name = "vendored"
version = "0.3.0"

[package.source]
type = "directory"
url = "vendor/vendored"

[metadata]
lock-version = "2.0"
"""


def test_uv_lock_keeps_registry_packages_only() -> None:
    result = parse_uv(UV_LOCK)
    assert result.packages == [Package("PyPI", "jinja2", "3.1.2")]
    assert result.skipped == [
        "package 'forked': from git, not a registry",
        "package 'local-wheel': from path, not a registry",
    ]


def test_this_repos_own_uv_lock() -> None:
    # A real file, written by uv: every package comes from PyPI and the project itself is left out.
    result = parse_uv((Path(__file__).parent.parent / "uv.lock").read_bytes())
    names = {p.name for p in result.packages}
    assert {"pytest", "ruff", "mypy"} <= names
    assert "vuln-triage" not in names
    assert result.skipped == []


def test_poetry_lock_keeps_pypi_and_private_index_packages() -> None:
    result = parse_poetry(POETRY_LOCK)
    assert result.packages == [Package("PyPI", "urllib3", "1.26.5"), Package("PyPI", "internal-lib", "4.0.0")]
    assert result.skipped == ["package 'vendored': from directory, not a registry"]


@pytest.mark.parametrize("parse", [parse_uv, parse_poetry])
def test_a_package_with_no_version_is_reported(parse: Parser) -> None:
    data = b'[[package]]\nname = "x"\nsource = { registry = "https://pypi.org/simple" }\n'
    result = parse(data)
    assert result.packages == []
    assert result.skipped == ["package 'x': no name or version"]


@pytest.mark.parametrize("parse", [parse_uv, parse_poetry])
def test_odd_entries_are_ignored(parse: Parser) -> None:
    assert parse(b"package = [1, 2]\n").packages == []


def test_uv_entry_with_an_unknown_source() -> None:
    result = parse_uv(b'[[package]]\nname = "x"\nversion = "1"\n')
    assert result.skipped == ["package 'x': from an unknown source, not a registry"]


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"version = [", "Not valid TOML"),
        (b'name = "not a lock"\n', "no \\[\\[package\\]\\] tables"),
        (b"package = 3\n", "no \\[\\[package\\]\\] tables"),
        (b"\xff\xfe", "UTF-8"),
    ],
)
@pytest.mark.parametrize("parse", [parse_uv, parse_poetry])
def test_files_that_are_not_lockfiles_are_refused(parse: Parser, data: bytes, message: str) -> None:
    with pytest.raises(ParseError, match=message):
        parse(data)
