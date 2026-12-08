"""Upload a results/v1 document to a Baitwire platform (`baitwire run --upload URL`).

The token comes only from the BAITWIRE_TOKEN environment variable, never from a command-line flag,
so it does not end up in shell history or process listings. The platform stores the scan, compares
it with the target's baseline and returns that comparison; the CLI then applies its own --fail-on
gate to it, so CI does not need to keep a baseline file.

Errors fall in two groups:

- PlatformUnavailable: network errors, timeouts, 5xx and 429 after retries. The scan goes on with
  its local report and local gate; a platform outage should not block a pipeline.
- UploadRejected: the platform refused this upload (bad token, missing scope, invalid document,
  unknown target). That is a configuration error, and the run exits with code 2.

Retrying is safe: the platform recognises a document it already has and returns the stored scan.
"""

from __future__ import annotations

import json
import os
import time
from typing import Any

import httpx

from . import __version__
from .net import platform_url

TOKEN_ENV = "BAITWIRE_TOKEN"  # noqa: S105 (variable name)
TOKEN_PREFIX = "bw_ci_"
ATTEMPTS = 3


class UploadError(Exception):
    pass


class UploadConfigError(UploadError):
    """Found before scanning: no token, bad URL, target without id."""


class UploadRejected(UploadError):
    pass


class PlatformUnavailable(UploadError):
    pass


def check_config(url: str, target_config: dict[str, Any]) -> tuple[str, str]:
    """Run before the scan starts, so a misconfigured job fails in seconds, not after the scan."""
    url = platform_url(url, "--upload", UploadConfigError)
    token = os.environ.get(TOKEN_ENV, "").strip()
    if not token:
        raise UploadConfigError(f"--upload needs a CI token in the {TOKEN_ENV} environment variable")
    if not token.startswith(TOKEN_PREFIX):
        raise UploadConfigError(f"{TOKEN_ENV} does not look like a Baitwire CI token ({TOKEN_PREFIX}…)")
    if not target_config.get("id"):
        raise UploadConfigError("--upload needs an `id` in the target config, so the platform can match "
                                "scans of the same target")
    return url.rstrip("/"), token


def _detail(response: httpx.Response) -> str:
    try:
        detail = response.json().get("detail")
    except (ValueError, AttributeError):
        detail = None
    return str(detail)[:300] if detail else response.reason_phrase


def upload(doc: dict[str, Any], base_url: str, token: str, *, transport: httpx.BaseTransport | None = None,
           timeout: float = 60.0, backoff: float = 2.0) -> dict[str, Any]:
    """Returns the platform's answer: scan_id, target_id, baseline, comparison (results/v1 format)."""
    body = {k: v for k, v in doc.items() if k != "comparison"}  # the platform compares by itself
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json",
               "User-Agent": f"baitwire/{__version__}"}
    payload = json.dumps(body, ensure_ascii=False).encode()
    last = "no attempt made"
    with httpx.Client(transport=transport, timeout=timeout, follow_redirects=False) as client:
        for attempt in range(ATTEMPTS):
            if attempt:
                time.sleep(backoff * 2 ** (attempt - 1))
            try:
                r = client.post(f"{base_url}/api/v1/scans", content=payload, headers=headers)
            except httpx.HTTPError as exc:
                last = f"{type(exc).__name__}: {exc}"
                continue
            if r.status_code in (200, 201):
                try:
                    answer = r.json()
                except ValueError:
                    raise PlatformUnavailable("the platform's answer is not JSON; is the URL right?") from None
                if not isinstance(answer, dict) or not isinstance(answer.get("comparison"), dict) \
                        or "items" not in answer["comparison"] or "counts" not in answer["comparison"]:
                    raise PlatformUnavailable("the platform answered without a comparison; is the URL right?")
                return answer
            if r.status_code == 429 or r.status_code >= 500:
                last = f"HTTP {r.status_code}: {_detail(r)}"
                continue
            if r.status_code in (401, 403):
                raise UploadRejected(f"the platform refused the token (HTTP {r.status_code}: {_detail(r)})")
            if 300 <= r.status_code < 400:
                raise UploadRejected(f"the platform redirected the upload (HTTP {r.status_code}); "
                                     "use its final https URL")
            raise UploadRejected(f"the platform rejected the scan (HTTP {r.status_code}: {_detail(r)})")
    raise PlatformUnavailable(f"could not reach the platform after {ATTEMPTS} attempts ({last})")


def fetch_recheck(target_id: str, base_url: str, token: str, *, transport: httpx.BaseTransport | None = None,
                  timeout: float = 15.0) -> list[str]:
    """Attacks that were vulnerable in the platform's baseline for this target, to recheck before
    calling them fixed. Empty when the platform does not know the target or is older than this
    endpoint; raises PlatformUnavailable when it cannot be reached."""
    headers = {"Authorization": f"Bearer {token}", "User-Agent": f"baitwire/{__version__}"}
    try:
        with httpx.Client(transport=transport, timeout=timeout, follow_redirects=False) as client:
            r = client.get(f"{base_url}/api/v1/scans/recheck", params={"target": target_id}, headers=headers)
    except httpx.HTTPError as exc:
        raise PlatformUnavailable(f"{type(exc).__name__}: {exc}") from None
    if r.status_code == 404:
        return []
    if r.status_code in (401, 403):
        raise UploadRejected(f"the platform refused the token (HTTP {r.status_code}: {_detail(r)})")
    if r.status_code != 200:
        raise PlatformUnavailable(f"HTTP {r.status_code}: {_detail(r)}")
    try:
        ids = r.json().get("attack_ids", [])
    except (ValueError, AttributeError):
        return []
    return [str(x) for x in ids if isinstance(x, str)][:1000]
