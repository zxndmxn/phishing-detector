"""Parse a link the way a browser would, without any network access."""

import ipaddress
import re
import socket
import unicodedata
from dataclasses import dataclass
from urllib.parse import quote, unquote, urlsplit

MAX_URL = 4096
DEFAULT_PORTS = {"http": 80, "https": 443}

# Common suffixes under which unrelated people register names. This stands in
# for the Public Suffix List and is far from complete.
SUFFIXES = frozenset("""
co.uk org.uk ac.uk gov.uk com.au net.au org.au co.nz co.jp ne.jp or.jp
com.br com.cn com.mx com.ar com.tr co.in co.za co.kr com.sg com.hk com.tw
github.io gitlab.io pages.dev workers.dev web.app firebaseapp.com netlify.app
vercel.app herokuapp.com azurewebsites.net blogspot.com wordpress.com
weebly.com wixsite.com glitch.me repl.co r2.dev
""".split())


class BadURL(ValueError):
    pass


@dataclass(frozen=True)
class URL:
    scheme: str
    host: str            # ASCII (punycode) name, or a canonical IP address
    port: int
    target: str          # path and query, percent-encoded
    userinfo: str | None
    typed_host: str      # host as written, lowercased
    is_ip: bool

    @property
    def netloc(self):
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host if self.port == DEFAULT_PORTS[self.scheme] else f"{host}:{self.port}"

    def __str__(self):
        return f"{self.scheme}://{self.netloc}{self.target}"


def parse(raw):
    # Browsers trim the ends, drop tabs and newlines, and read "\" as "/".
    raw = re.sub(r"[\t\r\n]", "", raw.strip(" \t\r\n\x00"))
    if not raw:
        raise BadURL("empty URL")
    if len(raw) > MAX_URL:
        raise BadURL(f"URL is longer than {MAX_URL} characters")
    if not re.match(r"[a-zA-Z][a-zA-Z0-9+.-]*://", raw):
        if re.match(r"(?i)(javascript|data|mailto|file|tel):", raw):
            raise BadURL("only http and https links can be scored")
        raw = "http://" + raw.lstrip("/\\")
    head, sep, query = raw.partition("?")
    raw = head.replace("\\", "/") + sep + query
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        raise BadURL("invalid URL") from None
    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS:
        raise BadURL("only http and https links can be scored")
    userinfo, at, hostport = parts.netloc.rpartition("@")
    if hostport.startswith("["):
        typed = hostport[1:].partition("]")[0]
        try:
            host = ipaddress.IPv6Address(typed).compressed
        except ValueError:
            raise BadURL("invalid IPv6 address") from None
        is_ip = True
    else:
        typed = hostport.partition(":")[0].lower()
        host, is_ip = _host(typed)
    if port is None:
        port = DEFAULT_PORTS[scheme]
    if port == 0:
        raise BadURL("invalid port")
    target = quote(parts.path or "/", safe="!$%&'()*+,/:;=@-._~")
    if parts.query:
        target += "?" + quote(parts.query, safe="!$%&'()*+,/:;=?@-._~")
    return URL(scheme, host, port, target, userinfo if at else None, typed.lower(), is_ip)


def _host(typed):
    name = unicodedata.normalize("NFKC", unquote(typed)).lower()
    name = name.replace("\u3002", ".").rstrip(".")
    if not name or len(name) > 253:
        raise BadURL("missing or over-long host")
    labels = name.split(".")
    for i, label in enumerate(labels):
        if not label:
            raise BadURL("invalid host: empty label")
        if not label.isascii():
            if not all(c == "-" or unicodedata.category(c)[0] in "LMN" for c in label):
                raise BadURL("invalid character in host")
            labels[i] = "xn--" + label.encode("punycode").decode("ascii")
        elif not re.fullmatch(r"[a-z0-9_-]+", label):
            raise BadURL("invalid character in host")
    name = ".".join(labels)
    # Numbers in decimal, octal or hex all mean an IPv4 address to a browser.
    if re.fullmatch(r"(0x[0-9a-f]*|[0-9]+)", labels[-1]):
        try:
            return socket.inet_ntoa(socket.inet_aton(name)), True
        except OSError:
            raise BadURL("invalid IPv4 address") from None
    return name, False


def unicode_label(label):
    """Decode a punycode label; return it unchanged if it does not decode."""
    if label.startswith("xn--"):
        try:
            return label[4:].encode("ascii").decode("punycode")
        except (UnicodeError, IndexError, OverflowError):
            return label
    return label


def split_host(host):
    """Return (subdomain labels, registrable domain) for a host name."""
    labels = host.split(".")
    size = 2
    if len(labels) > 2 and ".".join(labels[-2:]) in SUFFIXES:
        size = 3
    return labels[:-size], ".".join(labels[-size:])


def site(url):
    """The part of a URL that decides whether two URLs belong to one owner."""
    return url.host if url.is_ip else split_host(url.host)[1]
