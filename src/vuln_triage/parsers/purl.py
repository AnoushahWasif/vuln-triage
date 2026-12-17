"""Package URLs (purl), the way both SBOM formats say which registry a package came from.

pkg:type/namespace/name@version?qualifiers#subpath, each part percent-encoded. For example
pkg:npm/%40babel/core@7.24.0 or pkg:pypi/django@4.2.0. Spec: https://github.com/package-url/purl-spec
"""

from urllib.parse import unquote, urlsplit

from vuln_triage.parsers import Package, pypi_name

SUPPORTED = {"pypi", "npm"}
PUBLIC_REGISTRIES = {"pypi.org", "pypi.python.org", "registry.npmjs.org", "registry.yarnpkg.com"}


def _private_registry(query: str) -> str | None:
    """The repository_url qualifier, if it points anywhere but the public registry.

    OSV only knows public packages, so a private one with a public name would get the
    public package's advisories.
    """
    for pair in query.split("&"):
        key, _, value = pair.partition("=")
        if key.lower() == "repository_url":
            url = unquote(value)
            try:
                host = urlsplit(url if "//" in url else f"//{url}").hostname
            except ValueError:  # e.g. an unclosed [ in an IPv6 host
                host = None
            if host not in PUBLIC_REGISTRIES:
                return url
    return None


def to_package(purl: str) -> Package | str:
    """The package a purl names, or the reason it can't be checked against OSV."""
    shown = f"{purl:.80}"
    rest, _, _subpath = purl.partition("#")
    rest, _, query = rest.partition("?")
    scheme, colon, rest = rest.partition(":")
    kind, _, rest = rest.strip("/").partition("/")
    kind = kind.lower()
    if scheme.lower() != "pkg" or not colon or not kind:
        return f"{shown} is not a package URL"
    if kind not in SUPPORTED:
        return f"{shown}: {kind} packages are not supported yet"
    # Split the last segment off first: many tools leave the @ of an npm scope unencoded.
    namespace, _, last = rest.rpartition("/")
    name, at, version = last.rpartition("@")
    if not at:
        name, version = last, ""
    name, version = unquote(name), unquote(version)
    if not name or not version:
        return f"{shown}: no {'version' if name else 'package name'}"

    private = _private_registry(query)
    if private:
        return f"{shown}: from {private:.60}, not the public registry"
    if kind == "pypi":
        return Package("PyPI", pypi_name(name), version)
    scope = unquote(namespace)
    return Package("npm", f"{scope}/{name}" if scope else name, version)
