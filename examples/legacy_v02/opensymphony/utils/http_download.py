"""Hardened HTTP(S) download helper.

``urllib.request.urlretrieve`` accepts *any* URL scheme its default opener
knows — including ``file://`` — and writes the body to disk without a size
limit. A URL that came from a tool's output (or a redirected response) could
therefore copy an arbitrary local file onto disk, or fill the disk.

This helper only accepts ``http``/``https``, refuses redirects that leave
those schemes (checked *before* the redirect is followed, so no connection
is made to the target), refuses a body above a size cap, verifies the body
against ``Content-Length`` when the server sends one, and writes through a
temporary file so a partial download never looks like a finished one.
"""

from __future__ import annotations

import logging
import os
import tempfile
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

logger = logging.getLogger("symphony.utils.http_download")

__all__ = ["download_to", "MAX_DOWNLOAD_BYTES", "ALLOWED_SCHEMES"]

ALLOWED_SCHEMES = ("http", "https")
MAX_DOWNLOAD_BYTES = 20 * 1024 * 1024  # 20 MiB
_CHUNK = 64 * 1024


class _SchemeCheckingRedirectHandler(HTTPRedirectHandler):
    """Reject a redirect whose target is not http(s) before following it.

    ``urllib`` follows redirects inside ``urlopen``; by the time the response
    object comes back the connection to the redirect target has already been
    made. Checking the target here means a redirect to ``file://`` / ``ftp://``
    never connects.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        scheme = urlparse(newurl).scheme.lower()
        if scheme not in ALLOWED_SCHEMES:
            raise ValueError(
                f"refusing to follow redirect to non-http(s) URL (scheme={scheme!r})")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = build_opener(_SchemeCheckingRedirectHandler)


def _open(req: Request, timeout: int):
    """Single seam for the network call (tests replace this)."""
    return _OPENER.open(req, timeout=timeout)


def _expected_length(resp) -> int | None:
    headers = getattr(resp, "headers", None)
    if headers is None:
        return None
    value = headers.get("Content-Length")
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def download_to(
    url: str,
    dest: Path,
    timeout: int = 60,
    max_bytes: int = MAX_DOWNLOAD_BYTES,
) -> Path:
    """Download ``url`` to ``dest``.

    Raises:
        ValueError: the URL (or a redirect target) is not http(s),
                    the body exceeds ``max_bytes``, or the body is shorter
                    than the ``Content-Length`` the server announced.
    """
    scheme = urlparse(url).scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ValueError(f"refusing to download non-http(s) URL (scheme={scheme!r})")

    req = Request(url, headers={"User-Agent": "opensymphony"})
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)

    # The temporary file is created exclusively with a random name, so a
    # pre-planted symlink at the destination (or at a guessed temp path)
    # cannot redirect the write.
    fd, tmp_name = tempfile.mkstemp(dir=str(dest.parent), prefix=dest.name + ".", suffix=".part")
    tmp = Path(tmp_name)
    fd_open = True
    try:
        with _open(req, timeout=timeout) as resp:
            final = urlparse(getattr(resp, "url", url) or url).scheme.lower()
            if final not in ALLOWED_SCHEMES:
                raise ValueError(f"refusing to download non-http(s) URL (scheme={final!r})")
            expected = _expected_length(resp)
            written = 0
            fh = os.fdopen(fd, "wb")
            fd_open = False          # os.fdopen takes ownership of the descriptor
            with fh:
                while True:
                    chunk = resp.read(_CHUNK)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > max_bytes:
                        raise ValueError(f"download exceeds {max_bytes} bytes")
                    fh.write(chunk)
            if expected is not None and written != expected:
                raise ValueError(
                    f"incomplete download: got {written} of {expected} bytes")
        _replace_with_retry(tmp, dest)
    except Exception:
        # The descriptor must be closed before the file can be removed —
        # on Windows an open file cannot be unlinked.
        if fd_open:
            os.close(fd)
        tmp.unlink(missing_ok=True)
        raise
    return dest


_REPLACE_ATTEMPTS = 5
_REPLACE_BACKOFF_S = 0.05


def _replace_with_retry(tmp: Path, dest: Path) -> None:
    """Move the finished temp file onto ``dest``.

    On Windows, ``os.replace`` intermittently fails with
    ``PermissionError (WinError 5)`` when another thread / an antivirus /
    an indexer holds the destination open for a moment. A short backoff and
    retry resolves the race without losing the downloaded bytes.
    """
    import time

    for attempt in range(_REPLACE_ATTEMPTS):
        try:
            os.replace(tmp, dest)
            return
        except PermissionError:
            if attempt == _REPLACE_ATTEMPTS - 1:
                raise
            time.sleep(_REPLACE_BACKOFF_S * (attempt + 1))
