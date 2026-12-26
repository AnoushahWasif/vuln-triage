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


def uv_lock(*packages: str) -> bytes:
    return ("version = 1\n" + "\n".join(f"[[package]]\n{p}" for p in packages)).encode()


def registry(name: str, *needs: str, version: str = "1.0", more: str = "") -> str:
    deps = ", ".join(f'{{ name = "{n}" }}' for n in needs)
    source = 'source = { registry = "https://pypi.org/simple" }'
    return f'name = "{name}"\nversion = "{version}"\n{source}\ndependencies = [{deps}]\n{more}'


APP = 'name = "app"\nversion = "0.1"\nsource = { editable = "." }\n'


def dev_names(result: Parsed) -> set[str]:
    assert result.dev_only <= set(result.packages)
    return {p.name for p in result.dev_only}


def test_uv_lock_follows_dependencies_to_find_what_is_development_only() -> None:
    app = APP + (
        'dependencies = [{ name = "Web_Server" }]\n'
        '[package.optional-dependencies]\nredis = [{ name = "redis" }]\n'
        "[package.dev-dependencies]\n"
        'dev = [{ name = "runner" }]\nserver = [{ name = "deployed" }]\n'
    )
    result = parse_uv(
        uv_lock(
            app,
            registry("web-server", "shared"),
            registry("redis"),
            registry("deployed"),
            registry("runner", "shared", "plugin"),
            registry("plugin", "runner"),  # a cycle
            registry("shared"),
            registry("orphan"),
        )
    )
    # shared is used by both, "server" isn't a known development group, and nothing explains orphan.
    assert dev_names(result) == {"runner", "plugin"}


def test_uv_lock_tells_two_versions_of_a_package_apart() -> None:
    app = APP + (
        'dependencies = [{ name = "lib", version = "2.0" }]\n'
        '[package.dev-dependencies]\ndev = [{ name = "lib", version = "1.0" }]\n'
    )
    result = parse_uv(uv_lock(app, registry("lib", version="1.0"), registry("lib", version="2.0")))
    assert result.dev_only == {Package("PyPI", "lib", "1.0")}


def test_uv_lock_extras_of_a_production_package_are_production() -> None:
    app = APP + (
        'dependencies = [{ name = "lib", extra = ["fast"] }]\n'
        '[package.dev-dependencies]\ndev = [{ name = "speedups" }, { name = "tool" }]\n'
    )
    lib = registry("lib", more='[package.optional-dependencies]\nfast = [{ name = "speedups" }]\n')
    assert dev_names(parse_uv(uv_lock(app, lib, registry("speedups"), registry("tool")))) == {"tool"}


def test_uv_lock_workspace_members_and_git_packages_pass_production_on() -> None:
    # Neither is a package to look up, and a member with a dynamic version has none recorded.
    member = 'name = "member"\nsource = { virtual = "member" }\ndependencies = [{ name = "fork" }]\n'
    fork = (
        'name = "fork"\nversion = "1"\nsource = { git = "https://x.example/f" }\ndependencies = [{ name = "deep" }]\n'
    )
    app = APP + '[package.dev-dependencies]\ntest = [{ name = "deep" }, { name = "tool" }]\n'
    assert dev_names(parse_uv(uv_lock(app, member, fork, registry("deep"), registry("tool")))) == {"tool"}


def test_uv_lock_of_a_project_without_a_project_table() -> None:
    manifest = (
        '[manifest]\nrequirements = [{ name = "main" }]\n[manifest.dependency-groups]\nlint = [{ name = "linter" }]\n'
    )
    data = manifest.encode() + uv_lock(registry("main"), registry("linter")).removeprefix(b"version = 1\n")
    assert dev_names(parse_uv(data)) == {"linter"}


@pytest.mark.parametrize(
    "app",
    [
        APP + 'dev-dependencies = "none"\ndependencies = 3\n',
        APP + 'dependencies = ["a", { name = 1 }]\n[package.dev-dependencies]\ndev = "a"\n',
        'name = "app"\nversion = ["x"]\nsource = { editable = "." }\n',
        APP + '[package.dev-dependencies]\ndev = [{ name = "a", version = ["x"] }, { name = "missing" }]\n',
    ],
)
def test_uv_lock_with_malformed_dependencies_still_lists_every_package(app: str) -> None:
    broken = registry("b").replace('version = "1.0"', "version = [1]")
    result = parse_uv(uv_lock(app, registry("a"), broken))
    assert result.packages == [Package("PyPI", "a", "1.0")]
    assert result.skipped == ["package 'b': no name or version"]


def test_uv_lock_with_a_hostile_graph_finishes() -> None:
    # Every package asks for all 1,500 versions of itself: 2 million edges if followed naively.
    needs = ", ".join('{ name = "a" }' for _ in range(50))
    many = [
        registry("a", version=str(n)).replace("dependencies = []", f"dependencies = [{needs}]") for n in range(1500)
    ]
    app = APP + '[package.dev-dependencies]\ndev = [{ name = "a" }]\n'
    assert len(parse_uv(uv_lock(app, *many)).dev_only) == 1500


@pytest.mark.parametrize(
    ("marks", "dev_only"),
    [
        ('groups = ["dev"]', True),
        ('groups = ["Test", "docs"]', True),
        ('groups = ["main", "dev"]', False),
        ('groups = ["worker"]', False),
        ("groups = []", False),
        ("groups = [1]", False),
        ('category = "dev"', True),
        ('category = "main"', False),
        ("", False),
    ],
)
def test_poetry_lock_groups_and_the_older_category(marks: str, dev_only: bool) -> None:
    data = f'[[package]]\nname = "a"\nversion = "1"\n{marks}\n'.encode()
    assert bool(parse_poetry(data).dev_only) is dev_only
