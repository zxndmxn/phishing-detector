"""Offline checks: everything that can be told from the link alone."""

import re
import unicodedata
from dataclasses import dataclass

from .brands import BRANDS
from .urls import DEFAULT_PORTS, hosting_suffix, split_host, unicode_label


@dataclass(frozen=True)
class Finding:
    id: str
    points: int
    reason: str


LURES = ("account", "help", "login", "logon", "secure", "security", "signin", "support", "update", "verify")

# Cyrillic and Greek letters that look like Latin ones, then ASCII swaps.
_HOMOGLYPHS = str.maketrans("аеорсухіјѕԁԛԝһӏɡαοερνιɑ", "aeopcyxijsdqwhlgaoepvia")
# Capitals whose small letters look nothing like the Latin one.
_CAPITALS = str.maketrans("АВЕКМНОРСТХУΑΒΕΖΗΙΚΜΝΟΡΤΥΧ", "abekmhopctxyabezhikmnoptyx")


def skeletons(label):
    """Forms of a label with lookalike characters folded together."""
    text = unicodedata.normalize("NFKD", label)
    text = "".join(c for c in text if not unicodedata.combining(c)).translate(_HOMOGLYPHS)
    text = text.replace("rn", "m").replace("vv", "w")
    return {text.translate(str.maketrans("0135", "o" + one + "es")) for one in "il"}


def one_edit(a, b):
    """True if a and b differ by one insert, delete, replace or swap."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    if len(a) != len(b):
        short, long = sorted((a, b), key=len)
        return short[i:] == long[i + 1:]
    return a[i + 1:] == b[i + 1:] or (
        a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:])


def fold(text):
    """Text with accents, hidden characters and lookalike letters undone."""
    text = unicodedata.normalize("NFKD", text)
    text = "".join(c for c in text if unicodedata.category(c) not in ("Mn", "Cf"))
    return text.translate(_CAPITALS).casefold().translate(_HOMOGLYPHS)


def _i_for_l(token, name):
    """True for "appie": a capital I, lowercased, standing in for an l."""
    return (len(name) >= 5 and token != name and len(token) == len(name)
            and all(a == b or (a, b) == ("i", "l") for a, b in zip(token, name)))


def _joined(token, name, want):
    """Sign of a brand written together with a sign-in word, or None."""
    for word in LURES:
        if token.startswith(word):
            rest = token[len(word):]
        elif token.endswith(word):
            rest = token[:-len(word)]
        else:
            continue
        if rest == name:
            return 30, f"brand '{name}' joined with a sign-in word ({token})"
        if rest and skeletons(rest) & want:
            return 45, f"'{token}' is made to look like '{name}' with a sign-in word"
    return None


def _lookalike(subdomain, domain, brands):
    """The strongest brand-imitation sign in a host name, or None."""
    main = unicode_label(domain.split(".")[0])
    ending = domain.partition(".")[2]
    hosted = hosting_suffix(".".join([*subdomain, domain])) is not None
    subs = [unicode_label(s) for s in subdomain]
    official = {d for b in brands for d in b.domains}
    if domain in official:
        return None
    found = []
    sub_tokens = [t for s in subs for t in (s, *s.split("-"))]
    for brand in brands:
        name = brand.name
        want = skeletons(name)
        tokens = [main, *main.split("-")]
        if any(t != name and skeletons(t) & want for t in tokens):
            found.append((45, f"'{main}' is made to look like '{name}'"))
        elif any("." + d + "." in "." + ".".join(subs) + "." for d in brand.domains):
            found.append((40, f"the real domain of '{name}' is used as a subdomain of {domain}"))
        elif main == name:
            if hosted:
                found.append((35, f"'{name}' is a customer's name on shared hosting ({domain})"))
            elif any(domain.startswith(d + ".") for d in brand.domains):
                found.append((40, f"the real domain of '{name}' has another ending added ({domain})"))
            elif ending in LURES:
                found.append((30, f"brand '{name}' with a sign-in word as the ending ({domain})"))
            else:       # flags a brand's own unlisted sites too: see README
                found.append((30, f"'{name}' on an ending not listed for that brand ({domain})"))
        elif any(_i_for_l(t, name) for t in tokens):
            found.append((35, f"'{main}' has an 'i' where '{name}' has an 'l'"))
        elif len(name) >= 6 and any(one_edit(t, name) for t in tokens):
            found.append((35, f"'{main}' is one character away from '{name}'"))
        elif name in main.split("-"):
            found.append((30, f"brand '{name}' inside another domain ({domain})"))
        elif len(name) >= 5 and name in main and any(w in main.replace(name, "") for w in LURES):
            found.append((30, f"brand '{name}' joined with a sign-in word ({domain})"))
        elif any(skeletons(t) & want for t in sub_tokens):
            found.append((35, f"brand '{name}' in a subdomain of {domain}"))
        found += filter(None, (_joined(t, name, want) for t in (*tokens, *sub_tokens)))
    return max(found, key=lambda f: f[0], default=None)


def _difference(host):
    """Name the letters that are not what they look like."""
    shown = "".join(map(unicode_label, host.split(".")))
    odd = list(dict.fromkeys(c for c in shown if not c.isascii()))[:3]
    if not odd:
        return ""
    names = ", ".join(f"{unicodedata.name(c, 'UNKNOWN')} (U+{ord(c):04X})" for c in odd)
    return f"; it uses {names}; the real address is {host}"


def _scripts(text):
    return {unicodedata.name(c, "UNKNOWN").split()[0] for c in text if c.isalpha()}


def check_url(url, brands=BRANDS):
    out = []

    def add(id, points, reason):
        out.append(Finding(id, points, reason))

    if url.userinfo is not None:
        add("at-sign", 35, f"text before '@' is not the destination; the link goes to {url.netloc}")
        if "." in url.userinfo.split(":")[0]:
            add("at-domain", 10, "the text before '@' is written to look like a domain")
    if url.port != DEFAULT_PORTS[url.scheme]:
        add("odd-port", 15, f"unusual port {url.port} for {url.scheme}")
    if url.is_ip:
        add("ip-host", 35, f"the host is an IP address ({url.host}), not a name")
        if ":" not in url.host and url.typed_host.rstrip(".") != url.host:
            add("ip-disguised", 15, "the IP address is written in a disguised form")
        return out

    subdomain, domain = split_host(url.host)
    if len(subdomain) >= 4 or len(".".join(subdomain)) > 30:
        add("long-subdomain", 15, f"long subdomain in front of {domain}")
    labels = url.host.split(".")
    encoded = [unicode_label(x) for x in labels if x.startswith("xn--")]
    if encoded:
        add("punycode", 20, f"internationalised (punycode) host, shown as '{'.'.join(map(unicode_label, labels))}'")
        if any(len(_scripts(x)) > 1 for x in encoded):
            add("mixed-script", 25, "one label mixes letters from different alphabets")
    hit = _lookalike(subdomain, domain, brands)
    if hit:
        add("lookalike", hit[0], hit[1] + _difference(url.host))
    return out
