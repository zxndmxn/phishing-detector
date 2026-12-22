"""Checks on a downloaded page. The page is parsed as text and never run."""

import re
import time
from html.parser import HTMLParser
from urllib.parse import urljoin

from . import urls
from .brands import BRANDS
from .checks import Finding, fold

# Each pattern is a sign of code that hides what it does. Ordinary minified
# code should match none of them.
OBFUSCATION = (
    (r"\beval\s*\(\s*(?:window\.)?(?:atob|unescape|decodeURIComponent|String\.fromCharCode)\s*\(", "eval of decoded text"),
    (r"\beval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k", "packed code"),
    (r"\bdocument\.write(?:ln)?\s*\(\s*(?:unescape|atob|decodeURIComponent)\s*\(", "page written from decoded text"),
    (r"String\.fromCharCode\s*\((?:\s*\d{1,5}\s*,){20}", "text built from character codes"),
    (r"(?:\\x[0-9a-fA-F]{2}){30}", "long run of escaped characters"),
    (r"\batob\s*\(\s*[\"'][A-Za-z0-9+/]{200}", "large encoded block"),
)


def refresh_target(value):
    """Where a Refresh header or meta refresh sends the browser, or None."""
    match = re.match(r"[\t\n\f\r ]*(?=[0-9.])[0-9]*[0-9.]*", value)
    if not match:
        return None
    rest = value[match.end():]
    if rest and rest[0] not in ";, \t\n\f\r":
        return None
    rest = rest.lstrip("\t\n\f\r ")
    if rest[:1] in (";", ","):
        rest = rest[1:].lstrip("\t\n\f\r ")
    named = re.match(r"(?i)url[\t\n\f\r ]*=[\t\n\f\r ]*", rest)    # "url=" is optional
    if named:
        rest = rest[named.end():]
    if rest[:1] in ("'", '"'):
        rest = rest[1:].partition(rest[0])[0]
    return rest.strip() or None


class Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []          # {"action", "post", "password"}
        self.loose_password = False
        self.headline = []       # title, h1, h2
        self.scripts = []
        self.base = None
        self.refresh = None
        self._form = None
        self._headline = 0
        self._script = False

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in reversed(attrs)}    # first one wins
        if tag == "form":
            if self._form is None:                      # browsers ignore nesting
                self._form = {"action": a.get("action", ""), "password": False,
                              "post": a.get("method", "").lower() == "post"}
                self.forms.append(self._form)
        elif tag == "input" and a.get("type", "").lower() == "password":
            if self._form is None:
                self.loose_password = True
            else:
                self._form["password"] = True
        elif tag == "base" and self.base is None:
            self.base = a.get("href") or None
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            self.refresh = self.refresh or refresh_target(a.get("content", ""))
        elif tag == "script":
            self._script = True
            self.scripts.append("")
        elif tag in ("title", "h1", "h2"):
            self._headline += 1
        if tag in ("button", "input") and "formaction" in a and self._form is not None:
            self.forms.append({"action": a["formaction"], "password": self._form["password"],
                               "post": self._form["post"] or a.get("formmethod", "").lower() == "post",
                               "parent": self._form})

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        elif tag == "script":
            self._script = False
        elif tag in ("title", "h1", "h2") and self._headline:
            self._headline -= 1

    def handle_data(self, data):
        if self._script:
            self.scripts[-1] += data
        elif self._headline:
            self.headline.append(data)


def parse(html):
    page = Page()
    page.feed(html)
    page.close()
    for form in page.forms:     # a password field may follow the button
        if "parent" in form:
            form["password"] = form["parent"]["password"]
    return page


def _destination(action, base, page_url):
    """Return (site, is_foreign) for a form action, or None if it goes nowhere."""
    action = action.strip()
    scheme = action.partition(":")[0].lower()
    if scheme in ("mailto", "data"):
        return f"a {scheme}: address", True
    if scheme == "javascript":
        return None
    try:
        target = urls.parse(urljoin(base, action.replace("\\", "/"))) if action else page_url
    except (urls.BadURL, ValueError):
        return None
    return urls.site(target), urls.site(target) != urls.site(page_url)


def check_page(html, url, brands=BRANDS):
    """Return (findings, parsed page) for the HTML served at url."""
    page = parse(html)
    out = []
    try:
        base = urljoin(str(url), page.base) if page.base else str(url)
    except ValueError:
        base = str(url)

    password = page.loose_password or any(f["password"] for f in page.forms)
    if password:
        out.append(Finding("password-form", 10, "the page asks for a password"))
        if url.scheme == "http":
            out.append(Finding("password-http", 20, "the password field is on an unencrypted page"))
    for form in page.forms:
        if not (form["post"] or form["password"]):
            continue
        where = _destination(form["action"], base, url)
        if where and where[1]:
            out.append(Finding("foreign-form", 15, f"a form sends data to another domain ({where[0]})"))
            if form["password"]:
                out.append(Finding("foreign-password", 25, f"the password is sent to another domain ({where[0]})"))

    written = " ".join(" ".join(page.headline).split())
    headline, plain = fold(written), written.lower()
    for brand in brands:
        if urls.site(url) in brand.domains:
            continue
        named = [w for w in brand.words if re.search(rf"\b{re.escape(w)}\b", headline)]
        if named:
            how = "" if any(w in plain for w in named) else ", spelled with hidden or lookalike characters"
            out.append(Finding("brand-words", 15,
                               f"the title or heading names '{brand.name}' on an unlisted domain{how}"))
            if password:
                out.append(Finding("brand-password", 20, f"a password is asked for under the name '{brand.name}'"))
            break

    code = "\n".join(page.scripts)
    signs = [name for pattern, name in OBFUSCATION if re.search(pattern, code)]
    if signs:
        out.append(Finding("obfuscated-js", 20, "obfuscated JavaScript: " + ", ".join(signs)))
    return out, page


def check_cert_age(start, now=None):
    days = int(((time.time() if now is None else now) - start) // 86400)
    if days < 7:
        return [Finding("new-cert", 15, f"the certificate is only {max(days, 0)} days old")]
    if days < 30:
        return [Finding("new-cert", 10, f"the certificate is only {days} days old")]
    return []
