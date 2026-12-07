"""URL handling shared by the platform client code and the targets."""

from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def platform_url(url: str, flag: str, error: type[Exception] = ValueError) -> str:
    """A Baitwire platform URL given with `flag`: https, or plain http on this machine only, since
    tokens and target secrets travel with every request."""
    parts = urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise error(f"{flag} needs a URL like https://baitwire.example.com, got {url!r}")
    if parts.scheme == "http" and parts.hostname not in LOCAL_HOSTS:
        raise error(f"{flag} over plain http is only allowed for localhost; tokens would travel unencrypted")
    return url.rstrip("/")


def redact_url(url: str) -> str:
    """The URL without user info and query string, which is where keys end up; for reports and logs."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "<invalid url>"
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    netloc = f"{host}:{parts.port}" if parts.port else host
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))
