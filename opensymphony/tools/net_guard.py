"""Hardened async SSRF guard with DNS IP pinning and dual decompression limits."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
import time
import typing
import zlib
from collections.abc import Awaitable, Callable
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

_SAFE_CROSS_ORIGIN_HEADERS = frozenset({"accept", "accept-encoding", "accept-language", "user-agent"})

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


class RedirectBlockedByPolicyError(SSRFBlockedError):
    """Raised when a redirect target is rejected by caller policy (e.g. exact-URL guard)."""


def _unwrap_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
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
        raise SSRFBlockedError(
            f"Refusing non-standard port {port} (allowed: {sorted(ALLOWED_PORTS)})"
        )
    return scheme, host, port


async def resolve_and_validate_host(host: str, port: int) -> list[str]:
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


def _decompress_chunk(
    raw_chunk: bytes,
    encoding: str,
    decompressor: zlib._Decompress | None,
    max_remaining: int,
    *,
    is_first_chunk: bool = False,
) -> tuple[bytes, zlib._Decompress | None]:
    if decompressor is None:
        return raw_chunk, None
    try:
        inflated = decompressor.decompress(raw_chunk, max_length=max_remaining)
        return inflated, decompressor
    except zlib.error as exc:
        if encoding == "deflate" and is_first_chunk:
            # RFC 9110 uses zlib-wrapped deflate; fall back once on the first chunk for legacy raw deflate.
            raw_dec = zlib.decompressobj(-zlib.MAX_WBITS)
            try:
                inflated = raw_dec.decompress(raw_chunk, max_length=max_remaining)
                return inflated, raw_dec
            except zlib.error as exc2:
                raise SSRFBlockedError(f"Invalid deflate stream: {exc2}") from exc2
        raise SSRFBlockedError(f"Invalid {encoding} stream: {exc}") from exc


def _make_decompressor(content_encoding: str) -> tuple[str, zlib._Decompress | None]:
    enc = content_encoding.strip().lower()
    if enc in ("", "identity"):
        return "identity", None
    if enc == "gzip":
        return "gzip", zlib.decompressobj(16 + zlib.MAX_WBITS)
    if enc == "deflate":
        return "deflate", zlib.decompressobj(zlib.MAX_WBITS)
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
        resolver: Callable[[str, int], Awaitable[list[str]]] | None = None,
        transport_factory: Callable[[str], httpx.AsyncBaseTransport] | None = None,
    ) -> None:
        self.max_wire_bytes = max_wire_bytes
        self.max_decompressed_bytes = max_decompressed_bytes
        self.max_redirects = max_redirects
        self.total_timeout_s = total_timeout_s
        self._resolver = resolver or resolve_and_validate_host
        self._transport_factory = transport_factory or (
            lambda ip: _PinnedPoolTransport(ip, verify=True)
        )

    async def fetch(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        redirect_validator: Callable[[str], None] | None = None,
    ) -> FetchResult:
        deadline = time.monotonic() + self.total_timeout_s
        current_url = url
        req_headers = dict(headers or {})
        req_headers.setdefault("Accept-Encoding", "gzip, deflate, identity")
        redirect_chain: list[str] = []

        for hop in range(self.max_redirects + 1):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise SSRFBlockedError("Fetch exceeded total timeout budget")

            scheme, host, port = validate_url(current_url)
            try:
                pinned_ips = await asyncio.wait_for(self._resolver(host, port), timeout=remaining)
            except TimeoutError as exc:
                raise SSRFBlockedError("DNS resolution exceeded timeout budget") from exc
            for ip in pinned_ips:
                validate_ip_is_public_unicast(ip)
            pinned_ip = pinned_ips[0]

            transport = self._transport_factory(pinned_ip)
            timeout = httpx.Timeout(remaining, connect=min(remaining, 10.0))
            async with (
                httpx.AsyncClient(
                    transport=transport,
                    trust_env=False,
                    follow_redirects=False,
                    verify=True,
                    timeout=timeout,
                ) as client,
                client.stream("GET", current_url, headers=req_headers) as resp,
            ):
                if resp.status_code in (301, 302, 303, 307, 308):
                    loc = resp.headers.get("location")
                    if not loc:
                        raise SSRFBlockedError(f"Redirect {resp.status_code} missing Location header")
                    if hop >= self.max_redirects:
                        raise SSRFBlockedError(f"Exceeded max redirects ({self.max_redirects})")
                    next_url = urljoin(current_url, loc)
                    next_scheme, next_host, next_port = validate_url(next_url)
                    if scheme == "https" and next_scheme == "http":
                        raise SSRFBlockedError(
                            f"Refusing HTTPS->HTTP downgrade redirect: {next_url!r}"
                        )
                    if redirect_validator is not None:
                        redirect_validator(next_url)

                    # On cross-origin redirects, keep only non-sensitive allowlisted headers.
                    if (next_scheme, next_host.lower(), next_port) != (scheme, host.lower(), port):
                        req_headers = {
                            k: v
                            for k, v in req_headers.items()
                            if k.lower() in _SAFE_CROSS_ORIGIN_HEADERS
                        }
                    redirect_chain.append(current_url)
                    current_url = next_url
                    continue

                encoding, decompressor = _make_decompressor(resp.headers.get("content-encoding", ""))
                wire_total = 0
                dec_total = 0
                out_chunks: list[bytes] = []

                if resp.is_stream_consumed:
                    if encoding != "identity":
                        raise SSRFBlockedError(
                            "Refusing pre-consumed encoded response stream (cannot bound decompression)"
                        )
                    body_bytes = resp.content
                    if len(body_bytes) > self.max_decompressed_bytes:
                        raise SSRFBlockedError(
                            f"Response size exceeded limit ({self.max_decompressed_bytes} bytes)"
                        )
                    return FetchResult(
                        url=current_url,
                        status_code=resp.status_code,
                        content_type=resp.headers.get("content-type", ""),
                        body=body_bytes,
                        redirects=tuple(redirect_chain),
                    )

                first_chunk = True
                async for raw_chunk in resp.aiter_raw():
                    if time.monotonic() > deadline:
                        raise SSRFBlockedError("Fetch exceeded total timeout budget")
                    wire_total += len(raw_chunk)
                    if wire_total > self.max_wire_bytes:
                        raise SSRFBlockedError(
                            f"Response wire size exceeded limit ({self.max_wire_bytes} bytes)"
                        )
                    if decompressor is not None:
                        remaining_dec = self.max_decompressed_bytes - dec_total + 1
                        inflated, decompressor = _decompress_chunk(
                            raw_chunk,
                            encoding,
                            decompressor,
                            remaining_dec,
                            is_first_chunk=first_chunk,
                        )
                        first_chunk = False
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
    "RedirectBlockedByPolicyError",
    "SSRFBlockedError",
    "resolve_and_validate_host",
    "validate_ip_is_public_unicast",
    "validate_url",
]
