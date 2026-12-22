"""Download one page without trusting anything about it.

Only GET requests are sent, with no cookies, no credentials and no proxy.
Nothing on the page is executed, submitted or downloaded in addition.
"""

import http.client
import socket
import ssl
import threading
import time
import zlib
from dataclasses import dataclass, field
from urllib.parse import urljoin

from . import __version__, charsets, urls
from .netguard import Blocked, Guard

MAX_REDIRECTS = 5
MAX_BYTES = 1024 * 1024
TIMEOUT = 10.0
REDIRECTS = (301, 302, 303, 307, 308)


@dataclass
class Result:
    hops: list = field(default_factory=list)     # every redirect target
    final: object = None                         # URL that answered
    status: int | None = None
    html: str | None = None
    partial: str | None = None                   # why the page is incomplete
    cert_start: float | None = None
    cert_error: str | None = None
    error: str | None = None                     # why there is no page
    refresh: str | None = None                   # value of a Refresh header
    deadline: float = 0.0                        # when the whole check must be done


def fetch(url, guard=None, context=None, timeout=TIMEOUT, max_bytes=MAX_BYTES):
    guard = guard or Guard()
    context = context or ssl.create_default_context()
    # The download gets most of the time; the rest is for reading the page.
    start = time.monotonic()
    deadline = start + timeout * 0.8
    result = Result(deadline=start + timeout)
    try:
        for hop in range(MAX_REDIRECTS + 1):
            location = _request(url, guard, context, deadline, max_bytes, result)
            if location is None:
                return result
            if hop == MAX_REDIRECTS:
                result.error = f"more than {MAX_REDIRECTS} redirects"
                break
            url = urls.parse(urljoin(str(url), location))
            result.hops.append(url)
    except Blocked as error:
        result.error = str(error)
    except urls.BadURL as error:
        result.error = f"bad redirect: {error}"
    except ssl.SSLCertVerificationError as error:
        result.cert_error = error.verify_message or "verification failed"
        result.final = url
        result.error = "certificate did not verify, so the page was not requested"
    except (OSError, ValueError, http.client.HTTPException) as error:
        if time.monotonic() >= deadline or isinstance(error, TimeoutError):
            result.error = f"timed out after {timeout:g}s"
        else:
            result.error = f"{type(error).__name__}: {error}"
    result.cert_start = None
    return result


def _left(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError
    return left


def _connect(url, guard, deadline):
    """Connect to one of the addresses that was checked, never to the name."""
    addresses = guard.resolve(url.host, url.port, _left(deadline))
    for i, address in enumerate(addresses):
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.settimeout(_left(deadline))
            sock.connect((address, url.port))
            return sock
        except OSError:
            sock.close()
            if i == len(addresses) - 1:
                raise


def _request(url, guard, context, deadline, max_bytes, result):
    """One request. Returns the redirect target, or None after filling result."""
    sock = _connect(url, guard, deadline)
    # Socket timeouts restart on every byte; this cuts off a slow drip.
    raw = sock.dup()
    watchdog = threading.Timer(_left(deadline), _shutdown, (raw,))
    watchdog.daemon = True
    watchdog.start()
    try:
        cert_start = None
        if url.scheme == "https":
            sock = context.wrap_socket(sock, server_hostname=url.host)
            cert = sock.getpeercert()
            if cert and "notBefore" in cert:
                cert_start = ssl.cert_time_to_seconds(cert["notBefore"])
        conn = http.client.HTTPConnection(url.host, url.port)
        conn.sock = sock
        conn.request("GET", url.target, headers={
            "Host": url.netloc,
            "User-Agent": f"phishing-detector/{__version__}",
            "Accept": "text/html,application/xhtml+xml",
            "Accept-Encoding": "identity",
            "Connection": "close",
        })
        response = conn.getresponse()
        _left(deadline)
        location = response.getheader("Location")
        if response.status in REDIRECTS and location:
            return location
        result.final, result.status, result.cert_start = url, response.status, cert_start
        result.refresh = response.getheader("Refresh")
        _read(response, deadline, max_bytes, result)
        return None
    finally:
        watchdog.cancel()
        sock.close()
        raw.close()


def _shutdown(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def _read(response, deadline, max_bytes, result):
    kind = response.headers.get_content_type()
    if response.headers.get("Content-Type") and kind not in ("text/html", "application/xhtml+xml"):
        result.error = f"not an HTML page ({kind})"
        return
    body = bytearray()
    try:
        while len(body) <= max_bytes:
            chunk = response.read1(65536)
            _left(deadline)
            if not chunk:
                if response.length:
                    result.partial = "the connection closed early"
                break
            body += chunk
    except (OSError, http.client.HTTPException):
        result.partial = "the download stopped early"
    if time.monotonic() >= deadline:
        result.partial = "the download ran out of time"
    if len(body) > max_bytes:
        result.partial = f"only the first {max_bytes} bytes were read"
        del body[max_bytes:]

    encoding = (response.getheader("Content-Encoding") or "identity").strip().lower()
    if encoding in ("gzip", "x-gzip", "deflate"):
        try:
            body, problem = _inflate(bytes(body), max_bytes, result.deadline)
        except zlib.error:
            result.error = "could not decompress the page"
            return
        if problem and not body:
            result.error = "could not decompress the page"
            return
        result.partial = result.partial or problem
    elif encoding != "identity":
        result.error = f"unsupported content encoding ({encoding})"
        return

    text, problem = charsets.decode(bytes(body), response.headers.get_content_charset())
    result.html = text
    result.partial = result.partial or problem


def _inflate(data, limit, deadline):
    """Unpack every gzip member. Returns (bytes, why it is incomplete or None)."""
    out, position = bytearray(), 0
    while True:
        unpacker = zlib.decompressobj(wbits=47)         # gzip or zlib header
        while not unpacker.eof and position < len(data):
            piece = data[position:position + 4096]      # small, so leftovers stay cheap to copy
            position += len(piece)
            out += unpacker.decompress(piece, limit + 1 - len(out))
            if len(out) > limit:
                return out[:limit], "the unpacked page is too large"
        if not unpacker.eof:
            return out, "the compressed page was cut short"
        position -= len(unpacker.unused_data)
        rest = data[position:position + 2]
        if rest != b"\x1f\x8b":
            if data[position:].strip(b"\0"):
                return out, "unreadable bytes follow the compressed page"
            return out, None
        if time.monotonic() >= deadline:
            return out, "unpacking ran out of time"
