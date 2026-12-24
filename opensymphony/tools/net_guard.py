"""Hardened async SSRF guard with DNS IP pinning and dual decompression limits.

Protections:
- ``trust_env=False`` disables proxy environment variables and ``~/.netrc`` reads.
- Single DNS resolution per hop + public-unicast allowlist + connection-layer IP
  pinning (via custom ``httpcore.AsyncNetworkBackend``) preserving original ``Host``
  header and TLS SNI / certificate verification.
- Recursively unwraps ``ipv4_mapped``, ``sixtofour``, and ``teredo`` addresses and
  explicitly blocks CGNAT/Alibaba metadata (``100.64.0.0/10``), ``0.0.0.0/8``,
  ``198.18.0.0/15``, NAT64 (``64:ff9b::/96``, ``64:ff9b:1::/48``), and ``fec0::/10``.
- Allows only ``http``/``https`` on ports ``{80, 443}`` and refuses URL userinfo.
- Manual redirects (max 5 hops, shared total deadline, strips auth/cookie headers).
- Dual byte caps on BOTH wire bytes and decompressed bytes (default 2 MiB each).
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
import time
import typing
import zlib
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

import httpcore
import httpx

from ..models import SecurityError

ALLOWED_SCHEMES = frozenset({"http", "https"})
ALLOWED_PORTS = frozenset({80, 443})
MAX_REDIRECTS = 5
MAX_WIRE_BYTES = 2 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 2 * 1024 * 1024
DEFAULT_TOTAL_TIMEOUT_S = 15.0

_SENSITIVE_REDIRECT_HEADERS = ("authorization", "cookie", "proxy-authorization")

_EXTRA_BLOCKED_NETS = (
    ipaddress.ip_network("100.64.0.0/10"),   # CGNAT / Alibaba Cloud metadata
    ipaddress.ip_network("0.0.0.0/8"),       # "This network"
    ipaddress.ip_network("198.18.0.0/15"),   # Benchmark testing
    ipaddress.ip_network("64:ff9b::/96"),    # NAT64 well-known prefix
    ipaddress.ip_network("64:ff9b:1::/48"),  # NAT64 local-use prefix
    ipaddress.ip_network("fec0::/10"),       # Deprecated site-local
)


class SSRFBlockedError(SecurityError):
    """Raised when an outbound request violates AsyncNetGuard rules."""


def _unwrap_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Return ``ip`` plus any embedded IPv4 address unwrapped recursively."""
    out: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [ip]
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            out.append(ip.ipv4_mapped)
        if ip.sixtofour is not None:
            out.append(ip.sixtofour)
        if ip.teredo is not None:
            out.extend(ip.teredo)
    return out


def validate_ip_is_public_unicast(raw_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Validate that ``raw_ip`` (and any embedded IPv4) is strictly public unicast."""
    try:
        ip = ipaddress.ip_address(raw_ip)
    except ValueError as exc:
        raise SSRFBlockedError(f"Invalid IP address: {raw_ip!r}") from exc

    for candidate in _unwrap_ip(ip):
        if any(candidate in net for net in _EXTRA_BLOCKED_NETS):
            raise SSRFBlockedError(f"Blocked special-use IP address: {raw_ip}")
        if (
            not candidate.is_global
            or candidate.is_private
            or candidate.is_loopback
            or candidate.is_link_local
            or candidate.is_multicast
            or candidate.is_reserved
            or candidate.is_unspecified
        ):
            raise SSRFBlockedError(f"Blocked non-public IP address: {raw_ip}")
    return ip


def validate_url(url: str) -> tuple[str, str, int]:
    """Validate scheme, host, absence of userinfo, and allowed port."""
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise SSRFBlockedError(f"Refusing non-http(s) URL scheme: {scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise SSRFBlockedError("Refusing URL containing embedded userinfo credentials")
    host = parsed.hostname
    if not host:
        raise SSRFBlockedError(f"URL missing host: {url!r}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise SSRFBlockedError(f"Invalid port in URL: {url!r}") from exc
    if port is None:
        port = 443 if scheme == "https" else 80
    if port not in ALLOWED_PORTS:
        raise SSRFBlockedError(f"Refusing non-standard port {port} (allowed: {sorted(ALLOWED_PORTS)})")
    return scheme, host, port


async def resolve_and_validate_host(host: str, port: int) -> list[str]:
    """Resolve ``host`` once and reject if ANY returned IP is non-public unicast."""
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        validate_ip_is_public_unicast(str(literal))
        return [str(literal)]

    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SSRFBlockedError(f"DNS resolution failed for {host!r}: {exc}") from exc

    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        addr = info[4][0]
        # Strip IPv6 zone ID if present (always reject link-local anyway).
        if "%" in addr:
            raise SSRFBlockedError(f"Blocked zoned IP address: {addr}")
        validate_ip_is_public_unicast(addr)
        if addr not in seen:
            seen.add(addr)
            ips.append(addr)
    if not ips:
        raise SSRFBlockedError(f"DNS returned no addresses for {host!r}")
    return ips


class _PinnedIPBackend(httpcore.AsyncNetworkBackend):
    """Connects strictly to a pre-validated pinned IP instead of re-resolving DNS."""

    def __init__(self, pinned_ip: str, inner: httpcore.AsyncNetworkBackend | None = None) -> None:
        self._pinned_ip = pinned_ip
        self._inner = inner or httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: typing.Iterable[typing.Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        # Override host with the pinned IP so no second DNS lookup can occur.
        return await self._inner.connect_tcp(
            self._pinned_ip,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: typing.Iterable[typing.Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise SSRFBlockedError("Unix domain socket connections are forbidden")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class _PinnedPoolTransport(httpx.AsyncBaseTransport):
    """Thin httpx transport wrapping an httpcore pool bound to a pinned IP."""

    def __init__(self, pinned_ip: str, verify: bool | ssl.SSLContext = True) -> None:
        ssl_ctx: ssl.SSLContext | None
        if isinstance(verify, ssl.SSLContext):
            ssl_ctx = verify
        elif verify:
            ssl_ctx = ssl.create_default_context()
        else:
            ssl_ctx = None
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl_ctx,
            network_backend=_PinnedIPBackend(pinned_ip),
            http1=True,
            http2=False,
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        core_req = httpcore.Request(
            method=request.method.encode("ascii"),
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        core_resp = await self._pool.handle_async_request(core_req)
        return httpx.Response(
            status_code=core_resp.status,
            headers=core_resp.headers,
            stream=_CoreAsyncByteStream(core_resp.stream),
            extensions=core_resp.extensions,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()


class _CoreAsyncByteStream(httpx.AsyncByteStream):
    def __init__(self, stream: httpcore.AsyncByteStream) -> None:
        self._stream = stream

    async def __aiter__(self) -> typing.AsyncIterator[bytes]:
        async for chunk in self._stream:
            yield chunk

    async def aclose(self) -> None:
        await self._stream.aclose()


@dataclass(frozen=True)
class FetchResult:
    url: str
    status_code: int
    content_type: str
    body: bytes
    redirects: tuple[str, ...] = ()


def _make_decompressor(content_encoding: str) -> zlib._Decompress | None:
    enc = content_encoding.strip().lower()
    if enc in ("", "identity"):
        return None
    if enc == "gzip":
        return zlib.decompressobj(16 + zlib.MAX_WBITS)
    if enc == "deflate":
        return zlib.decompressobj(-zlib.MAX_WBITS)
    raise SSRFBlockedError(f"Unsupported Content-Encoding: {enc!r}")


class AsyncNetGuard:
    """Fetches external HTTP(S) URLs safely with DNS pinning and decompression caps."""

    def __init__(
        self,
        *,
        max_wire_bytes: int = MAX_WIRE_BYTES,
        max_decompressed_bytes: int = MAX_DECOMPRESSED_BYTES,
        max_redirects: int = MAX_REDIRECTS,
        total_timeout_s: float = DEFAULT_TOTAL_TIMEOUT_S,
        resolver: typing.Callable[[str, int], typing.Awaitable[list[str]]] | None = None,
        transport_factory: typing.Callable[[str], httpx.AsyncBaseTransport] | None = None,
    ) -> None:
        self.max_wire_bytes = max_wire_bytes
        self.max_decompressed_bytes = max_decompressed_bytes
        self.max_redirects = max_redirects
        self.total_timeout_s = total_timeout_s
        self._resolver = resolver or resolve_and_validate_host
        self._transport_factory = transport_factory or (lambda ip: _PinnedPoolTransport(ip, verify=True))

    async def fetch(self, url: str, *, headers: dict[str, str] | None = None) -> FetchResult:
        deadline = time.monotonic() + self.total_timeout_s
        current_url = url
        req_headers = dict(headers or {})
        req_headers.setdefault("Accept-Encoding", "gzip, deflate, identity")
        redirect_chain: list[str] = []

        for hop in range(self.max_redirects + 1):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise SSRFBlockedError("Fetch exceeded total timeout budget")

            _scheme, host, port = validate_url(current_url)
            pinned_ips = await self._resolver(host, port)
            # Re-verify every IP returned by resolver (even if custom test resolver injected).
            for ip in pinned_ips:
                validate_ip_is_public_unicast(ip)
            pinned_ip = pinned_ips[0]

            transport = self._transport_factory(pinned_ip)
            timeout = httpx.Timeout(remaining, connect=min(remaining, 10.0))
            async with httpx.AsyncClient(
                transport=transport,
                trust_env=False,
                follow_redirects=False,
                verify=True,
                timeout=timeout,
            ) as client:
                async with client.stream("GET", current_url, headers=req_headers) as resp:
                    if resp.status_code in (301, 302, 303, 307, 308):
                        loc = resp.headers.get("location")
                        if not loc:
                            raise SSRFBlockedError(f"Redirect {resp.status_code} missing Location header")
                        if hop >= self.max_redirects:
                            raise SSRFBlockedError(f"Exceeded max redirects ({self.max_redirects})")
                        next_url = urljoin(current_url, loc)
                        # Validate target BEFORE next hop and strip sensitive headers.
                        validate_url(next_url)
                        req_headers = {
                            k: v
                            for k, v in req_headers.items()
                            if k.lower() not in _SENSITIVE_REDIRECT_HEADERS
                        }
                        redirect_chain.append(current_url)
                        current_url = next_url
                        continue

                    encoding = resp.headers.get("content-encoding", "")
                    decompressor = _make_decompressor(encoding)
                    wire_total = 0
                    dec_total = 0
                    out_chunks: list[bytes] = []

                    # Stream raw wire bytes so httpx cannot silently inflate a gzip bomb.
                    raw_iter: typing.AsyncIterator[bytes]
                    if resp.is_stream_consumed:
                        async def _single_chunk(data: bytes) -> typing.AsyncIterator[bytes]:
                            if data:
                                yield data
                        raw_iter = _single_chunk(resp.content)
                    else:
                        raw_iter = resp.aiter_raw()

                    async for raw_chunk in raw_iter:
                        if time.monotonic() > deadline:
                            raise SSRFBlockedError("Fetch exceeded total timeout budget")
                        wire_total += len(raw_chunk)
                        if wire_total > self.max_wire_bytes:
                            raise SSRFBlockedError(
                                f"Response wire size exceeded limit ({self.max_wire_bytes} bytes)"
                            )
                        if decompressor is not None:
                            remaining_dec = self.max_decompressed_bytes - dec_total + 1
                            inflated = decompressor.decompress(raw_chunk, max_length=remaining_dec)
                            dec_total += len(inflated)
                            if dec_total > self.max_decompressed_bytes or decompressor.unconsumed_tail:
                                raise SSRFBlockedError(
                                    f"Decompressed response exceeded limit ({self.max_decompressed_bytes} bytes)"
                                )
                            out_chunks.append(inflated)
                        else:
                            dec_total += len(raw_chunk)
                            if dec_total > self.max_decompressed_bytes:
                                raise SSRFBlockedError(
                                    f"Response size exceeded limit ({self.max_decompressed_bytes} bytes)"
                                )
                            out_chunks.append(raw_chunk)

                    if decompressor is not None:
                        tail = decompressor.flush()
                        dec_total += len(tail)
                        if dec_total > self.max_decompressed_bytes:
                            raise SSRFBlockedError(
                                f"Decompressed response exceeded limit ({self.max_decompressed_bytes} bytes)"
                            )
                        if tail:
                            out_chunks.append(tail)

                    return FetchResult(
                        url=current_url,
                        status_code=resp.status_code,
                        content_type=resp.headers.get("content-type", ""),
                        body=b"".join(out_chunks),
                        redirects=tuple(redirect_chain),
                    )

        raise SSRFBlockedError("Too many redirects")


__all__ = [
    "ALLOWED_PORTS",
    "ALLOWED_SCHEMES",
    "AsyncNetGuard",
    "FetchResult",
    "SSRFBlockedError",
    "resolve_and_validate_host",
    "validate_ip_is_public_unicast",
    "validate_url",
]
