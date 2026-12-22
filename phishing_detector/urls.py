"""Parse a link the way a browser would, without any network access."""

import ipaddress
import re
import socket
import unicodedata
from dataclasses import dataclass
from urllib.parse import quote, unquote, urlsplit

MAX_URL = 4096
DEFAULT_PORTS = {"http": 80, "https": 443}

# Common two-part endings. This stands in for the Public Suffix List and is far
# from complete.
SUFFIXES = frozenset("""
ac.uk co.ao co.bw co.ck co.cr co.id co.il co.in co.jp co.ke co.kr co.ls co.ma co.mz
co.nz co.th co.tz co.ug co.uk co.uz co.ve co.vi co.za co.zm co.zw com.af com.ag com.ar
com.au com.bd com.be com.bh com.bn com.bo com.br com.bz com.cn com.co com.cu com.cy
com.do com.ec com.eg com.et com.fj com.gh com.gi com.gt com.hk com.jm com.kh com.kw
com.lb com.ly com.mm com.mt com.mx com.my com.na com.ng com.ni com.np com.om com.pa
com.pe com.pg com.ph com.pk com.pr com.py com.qa com.sa com.sb com.sg com.sl com.sv
com.tj com.tr com.tw com.ua com.uy com.vc com.vn gov.uk ne.jp net.au or.jp org.au org.uk
""".split())

# Platforms where each customer gets their own name, so a name under one of them
# belongs to the customer and not to the company that runs it.
HOSTED = frozenset("""
appspot.com azure-api.net azurecontainerapps.io azureedge.net azurefd.net
azurestaticapps.net azurewebsites.net blogspot.com cloudapp.net cloudfront.net
cloudfunctions.net firebaseapp.com github.io gitlab.io glitch.me googleusercontent.com
herokuapp.com netlify.app onmicrosoft.com pages.dev r2.dev repl.co run.app
sharepoint.com trafficmanager.net vercel.app web.app weebly.com wixsite.com
wordpress.com workers.dev
""".split())
_HOSTED_PATTERNS = tuple(re.compile(r"(?:^|\.)(" + p + r")$") for p in (
    r"(?:s3|s3-website|s3-accesspoint|s3-accelerate)(?:[.-][a-z0-9-]+)*\.amazonaws\.com",
    r"[a-z0-9-]+\.elb\.amazonaws\.com",
    r"execute-api\.[a-z0-9-]+\.amazonaws\.com",
    r"[a-z0-9-]+\.compute(?:-1)?\.amazonaws\.com",
    r"amazonaws\.com",
    r"(?:blob|web|file|table|queue|dfs)\.core\.windows\.net",
    r"z[0-9]+\.web\.core\.windows\.net",
    r"[a-z0-9-]+\.cloudapp\.azure\.com",
))


def hosting_suffix(host):
    """The platform part of a customer's host name, or None."""
    labels = host.split(".")
    for i in range(1, len(labels)):
        if ".".join(labels[i:]) in HOSTED:
            return ".".join(labels[i:])
    for pattern in _HOSTED_PATTERNS:
        match = pattern.search(host)
        if match and match.start(1) > 0:
            return match.group(1)
    return None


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
    # After "http:" and "https:", browsers take any run of slashes as "//".
    scheme = re.match(r"(?i)(https?):[/\\]*", raw)
    if scheme:
        raw = f"{scheme[1]}://{raw[scheme.end():]}"
    elif not re.match(r"[a-zA-Z][a-zA-Z0-9+.-]*://", raw):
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
    target = quote(_bytes(parts.path or "/"), safe="!$%&'()*+,/:;=@-._~")
    if parts.query:
        target += "?" + quote(_bytes(parts.query), safe="!$%&'()*+,/:;=?@-._~")
    return URL(scheme, host, port, target, userinfo if at else None, typed.lower(), is_ip)


def _bytes(text):
    """The bytes behind a path, including ones the shell passed that are not UTF-8."""
    try:
        return text.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return text.encode("utf-8", "surrogatepass")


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
    platform = hosting_suffix(host)
    if platform:
        size = platform.count(".") + 2
    elif len(labels) > 2 and ".".join(labels[-2:]) in SUFFIXES:
        size = 3
    else:
        size = 2
    return labels[:-size], ".".join(labels[-size:])


def site(url):
    """The part of a URL that decides whether two URLs belong to one owner."""
    return url.host if url.is_ip else split_host(url.host)[1]
