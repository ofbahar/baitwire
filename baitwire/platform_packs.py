"""Organization packs from a Baitwire platform for `baitwire run --pack NAME[@VERSION]` (ADR 0005).

A published pack version never changes on the platform, so a fetched version is cached on disk and
reused. When the platform cannot be reached, the scan goes on with the cached copy: a pinned
version if it was fetched before, otherwise the last version fetched as `latest` (with a warning).
A refusal (bad token, missing scope, unknown pack) is an error, not a reason to use the cache.

The token is BAITWIRE_TOKEN with the packs:read scope.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from . import __version__
from .loader import load_pack_text
from .models import Attack

SPEC = re.compile(r"^([a-z0-9][a-z0-9-]{1,62})(?:@(latest|\d+))?$")


class PackFetchError(Exception):
    pass


def default_cache_dir() -> Path:
    base = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
    return base / "baitwire" / "packs"


def parse_spec(spec: str) -> tuple[str, str]:
    m = SPEC.match(spec.strip())
    if not m:
        raise PackFetchError(f"--pack expects NAME or NAME@VERSION (e.g. acme-support@3), got {spec!r}")
    return m.group(1), m.group(2) or "latest"


def _digest(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


class PackCache:
    """<dir>/<platform host>/<name>/<version>.yaml with a .json beside it (hash), and latest.json."""

    def __init__(self, root: Path, url: str):
        host = urlsplit(url).netloc.replace(":", "_") or "platform"
        self.root = root / host

    def _dir(self, name: str) -> Path:
        return self.root / name

    def put(self, name: str, version: int, source: str, source_hash: str, latest: bool) -> None:
        d = self._dir(name)
        d.mkdir(parents=True, exist_ok=True)
        (d / f"{version}.yaml").write_text(source, encoding="utf-8")
        (d / f"{version}.json").write_text(json.dumps({"version": version, "source_hash": source_hash}))
        if latest:
            (d / "latest.json").write_text(json.dumps({"version": version}))

    def get(self, name: str, version: str) -> tuple[int, str] | None:
        d = self._dir(name)
        try:
            if version == "latest":
                version = str(json.loads((d / "latest.json").read_text())["version"])
            meta = json.loads((d / f"{version}.json").read_text())
            source = (d / f"{version}.yaml").read_text(encoding="utf-8")
        except (OSError, ValueError, KeyError):
            return None
        if _digest(source) != meta["source_hash"]:  # damaged or edited by hand: fetch it again
            return None
        return int(meta["version"]), source


def _checked_answer(r: httpx.Response, name: str, version: str) -> tuple[int, str, str]:
    """The pack version the platform sent, checked before anything is written to the cache: the
    version becomes a file name, so it must be a number, and it must be the one asked for."""
    try:
        data = r.json()
        number, source, source_hash = int(data["version"]), data["source"], data["source_hash"]
    except (ValueError, KeyError, TypeError):
        raise PackFetchError(f"pack {name}: the platform's answer is not a pack version") from None
    if number < 1 or not isinstance(source, str) or not isinstance(source_hash, str) \
            or data.get("name", name) != name or (version != "latest" and number != int(version)):
        raise PackFetchError(f"pack {name}: the platform answered with a different pack or version")
    if _digest(source) != source_hash:  # transfer damage; not a defence against the platform itself
        raise PackFetchError(f"pack {name}: the platform's source does not match its hash")
    return number, source, source_hash


def fetch_packs(specs: list[str], url: str, token: str, cache_dir: Path | None = None,
                transport: httpx.BaseTransport | None = None,
                warn: Callable[[str], None] = lambda _m: None) -> list[tuple[str, int, list[Attack]]]:
    """Returns (name, version, attacks) for each spec, fetching or falling back to the cache."""
    cache = PackCache(cache_dir or default_cache_dir(), url)
    out = []
    with httpx.Client(base_url=f"{url.rstrip('/')}/api/v1/packs", transport=transport, timeout=30.0,
                      follow_redirects=False, headers={"Authorization": f"Bearer {token}",
                                                       "User-Agent": f"baitwire/{__version__}"}) as client:
        for spec in specs:
            name, version = parse_spec(spec)
            cached = cache.get(name, version) if version != "latest" else None
            if cached is None:
                try:
                    r = client.get(f"/{name}/versions/{version}")
                except httpx.HTTPError as exc:
                    r = None
                    problem = f"{type(exc).__name__}"
                if r is not None and r.status_code == 200:
                    number, source, source_hash = _checked_answer(r, name, version)
                    cache.put(name, number, source, source_hash, latest=version == "latest")
                    cached = (number, source)
                elif r is not None and r.status_code in (401, 403):
                    raise PackFetchError("the platform refused the token for packs; it needs the packs:read scope")
                elif r is not None and r.status_code == 404:
                    raise PackFetchError(f"pack {name}@{version} does not exist on the platform (or is archived)")
                else:
                    if r is not None:
                        problem = f"HTTP {r.status_code}"
                    cached = cache.get(name, version)
                    if cached is None:
                        raise PackFetchError(f"cannot reach the platform for pack {name} ({problem}) and it is "
                                             "not cached")
                    warn(f"platform unreachable ({problem}); using cached {name}@{cached[0]}")
            v, source = cached
            out.append((name, v, load_pack_text(source, f"{name}@{v}")))
    return out
