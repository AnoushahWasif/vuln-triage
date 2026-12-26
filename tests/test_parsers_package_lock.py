import json
from typing import Any

import pytest

from vuln_triage.parsers import Package, ParseError
from vuln_triage.parsers.package_lock import parse


def lock(**body: Any) -> bytes:
    return json.dumps({"name": "app", "lockfileVersion": 3, **body}).encode()


def test_v3_packages_by_node_modules_path() -> None:
    result = parse(
        lock(
            packages={
                "": {"name": "app", "version": "1.0.0"},
                "node_modules/lodash": {"version": "4.17.20"},
                "node_modules/@babel/core": {"version": "7.24.0", "dev": True},
                "node_modules/a/node_modules/lodash": {"version": "4.17.11"},
            }
        )
    )
    assert result.packages == [
        Package("npm", "lodash", "4.17.20"),
        Package("npm", "@babel/core", "7.24.0"),
        Package("npm", "lodash", "4.17.11"),
    ]
    assert result.skipped == []


def test_the_same_version_in_two_places_is_one_package() -> None:
    result = parse(
        lock(packages={"node_modules/ms": {"version": "2.1.3"}, "node_modules/x/node_modules/ms": {"version": "2.1.3"}})
    )
    assert result.packages == [Package("npm", "ms", "2.1.3")]


def test_an_alias_is_reported_under_the_real_package_name() -> None:
    result = parse(lock(packages={"node_modules/my-lodash": {"name": "lodash", "version": "4.17.20"}}))
    assert result.packages == [Package("npm", "lodash", "4.17.20")]


@pytest.mark.parametrize(
    "version",
    ["git+ssh://git@github.com/org/repo.git#abc123", "file:../local", "https://example.org/x-1.0.tgz", None, ""],
)
def test_non_registry_versions_are_skipped_with_a_reason(version: str | None) -> None:
    result = parse(lock(packages={"node_modules/thing": {"version": version}}))
    assert result.packages == []
    assert result.skipped[0].startswith("node_modules/thing: thing has no registry version")


def test_workspace_links_and_folders_are_not_packages() -> None:
    result = parse(
        lock(
            packages={
                "packages/ui": {"name": "ui", "version": "0.0.1"},
                "node_modules/ui": {"resolved": "packages/ui", "link": True},
            }
        )
    )
    assert result.packages == []
    assert result.skipped == []


def test_v1_nested_dependencies() -> None:
    body = {
        "lockfileVersion": 1,
        "dependencies": {
            "express": {"version": "4.17.1", "dependencies": {"qs": {"version": "6.7.0"}}},
            "minimist": {"version": "1.2.5"},
        },
    }
    assert parse(json.dumps(body).encode()).packages == [
        Package("npm", "express", "4.17.1"),
        Package("npm", "qs", "6.7.0"),
        Package("npm", "minimist", "1.2.5"),
    ]


def test_odd_entries_are_ignored_not_crashed_on() -> None:
    result = parse(lock(packages={"node_modules/a": "not an object", "node_modules/b": {"version": 5}}))
    assert result.packages == []
    assert result.skipped == ["node_modules/b: b has no registry version (5)"]


def test_v1_odd_entries_are_ignored() -> None:
    body = {"lockfileVersion": 1, "dependencies": {"a": [], "b": {"version": "1.0.0", "dependencies": "x"}}}
    assert parse(json.dumps(body).encode()).packages == [Package("npm", "b", "1.0.0")]


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"{not json", "Not valid JSON"),
        (b"[1, 2]", "no lockfileVersion"),
        (b'{"name": "x"}', "no lockfileVersion"),
        (b'{"lockfileVersion": 3}', "lists no packages"),
        (b"[" * 100_000 + b"]" * 100_000, "nested more than 64 levels"),
    ],
)
def test_files_that_are_not_lockfiles_are_refused(data: bytes, message: str) -> None:
    with pytest.raises(ParseError, match=message):
        parse(data)


def test_dev_only_needs_every_installed_copy_to_be_dev() -> None:
    body = {
        "lockfileVersion": 3,
        "packages": {
            "node_modules/tool": {"version": "1.0.0", "dev": True},
            "node_modules/both": {"version": "1.0.0", "dev": True},
            "node_modules/app/node_modules/both": {"version": "1.0.0"},
            "node_modules/tool/node_modules/both": {"version": "1.0.0", "dev": True},
            "node_modules/maybe": {"version": "1.0.0", "devOptional": True},
            "node_modules/odd": {"version": "1.0.0", "dev": "yes"},
        },
    }
    result = parse(json.dumps(body).encode())
    assert result.dev_only == {Package("npm", "tool", "1.0.0")}
    assert len(result.packages) == 4


def test_dev_only_in_a_version_1_lock() -> None:
    nested = {"b": {"version": "2.0.0", "dev": True}}
    body = {"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0", "dependencies": nested}}}
    assert parse(json.dumps(body).encode()).dev_only == {Package("npm", "b", "2.0.0")}
