import pytest

from vuln_triage.parsers import MAX_BYTES, MAX_PACKAGES, Package, ParseError
from vuln_triage.parsers.requirements import parse


def names(data: str) -> list[Package]:
    return parse(data.encode()).packages


def test_exact_pins_are_packages() -> None:
    assert names("requests==2.31.0\nDjango===4.2.1\n") == [
        Package("PyPI", "requests", "2.31.0"),
        Package("PyPI", "django", "4.2.1"),
    ]


def test_names_are_normalised_the_way_osv_matches_them() -> None:
    assert names("Zope.Interface==6.0\nruamel_yaml==0.18.5\n") == [
        Package("PyPI", "zope-interface", "6.0"),
        Package("PyPI", "ruamel-yaml", "0.18.5"),
    ]


def test_extras_markers_and_comments_are_cut_off() -> None:
    text = 'uvicorn[standard]==0.30.1 ; python_version >= "3.8"  # the server\n# a comment\n\n'
    assert names(text) == [Package("PyPI", "uvicorn", "0.30.1")]


def test_pip_compile_output_with_hashes_and_continuations() -> None:
    text = (
        "certifi==2024.2.2 \\\n"
        "    --hash=sha256:0569859f95fc761b18b45ef421b1290a0f65f147e92a1e5eb3e635f9a5e4e66f \\\n"
        "    --hash=sha256:dc383c07b76109f368f6106eee2b593b04a011ea4d55f652c6ca24a754d1cdd1\n"
        "    # via requests\n"
        "idna==3.7 \\\n"
        "    --hash=sha256:028ff3aadf0609c1fd278d8ea3089299412a7a8b9bd005dd08b9f8285bcb5cfc\n"
    )
    assert names(text) == [Package("PyPI", "certifi", "2024.2.2"), Package("PyPI", "idna", "3.7")]


@pytest.mark.parametrize(
    "line",
    ["requests>=2.0", "requests~=2.31", "requests", "requests==2.*", "requests!=2.0", "requests>=2,<3"],
)
def test_anything_not_pinned_to_one_version_is_skipped_with_a_reason(line: str) -> None:
    result = parse(f"{line}\n".encode())
    assert result.packages == []
    assert result.skipped == ["line 1: requests is not pinned to one version"]


@pytest.mark.parametrize(
    "line", ["-r other.txt", "--index-url https://example.org/simple", "-e git+https://example.org/x.git#egg=x"]
)
def test_options_and_includes_are_reported_not_followed(line: str) -> None:
    result = parse(f"{line}\n".encode())
    assert result.packages == []
    assert result.skipped[0].startswith("line 1: option, not a package")


def test_urls_and_local_paths_are_skipped() -> None:
    result = parse(b"mylib @ https://example.org/mylib-1.0.tar.gz\n./local-package\n")
    assert result.packages == []
    assert len(result.skipped) == 2


def test_line_numbers_point_at_the_start_of_a_continued_line() -> None:
    result = parse(b"a==1\n\nb>=2 \\\n  --hash=sha256:00\n")
    assert result.skipped == ["line 3: b is not pinned to one version"]


def test_a_repeated_pin_is_one_package() -> None:
    assert names("six==1.16.0\nsix==1.16.0\n") == [Package("PyPI", "six", "1.16.0")]


def test_byte_order_mark_and_windows_line_endings() -> None:
    assert parse(b"\xef\xbb\xbfsix==1.16.0\r\nidna==3.7\r\n").packages == [
        Package("PyPI", "six", "1.16.0"),
        Package("PyPI", "idna", "3.7"),
    ]


def test_a_trailing_backslash_at_the_end_of_the_file() -> None:
    assert names("six==1.16.0 \\") == [Package("PyPI", "six", "1.16.0")]


def test_not_utf8_is_refused() -> None:
    with pytest.raises(ParseError, match="UTF-8"):
        parse(b"six==1.16.0\n\xff\xfe\n")


def test_too_big_is_refused_before_reading() -> None:
    with pytest.raises(ParseError, match="over 5 MB"):
        parse(b"#" * (MAX_BYTES + 1))


def test_too_many_packages_is_refused() -> None:
    text = "".join(f"p{i}==1.0\n" for i in range(MAX_PACKAGES + 1))
    with pytest.raises(ParseError, match="More than"):
        parse(text.encode())


def test_an_empty_file_has_nothing_in_it() -> None:
    result = parse(b"")
    assert result.packages == []
    assert result.skipped == []
