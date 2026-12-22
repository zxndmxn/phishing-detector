"""Put the checks together into one report."""

import threading
import time
from dataclasses import asdict, dataclass, field

from . import fetch as fetcher
from . import page, urls
from .brands import BRANDS
from .checks import Finding, check_url

SUSPICIOUS = 30
DISCLAIMER = "A low score does not mean the link is safe."
PAGE_CHECKS = "password forms, forms to other domains, brand words, obfuscated JavaScript"


@dataclass
class Report:
    url: str
    score: int = 0
    verdict: str = "low"
    reasons: list = field(default_factory=list)
    not_checked: list = field(default_factory=list)
    final_url: str | None = None
    redirects: list = field(default_factory=list)
    http_status: int | None = None
    page_checked: bool = False      # True only if the whole intended page was read
    disclaimer: str = DISCLAIMER

    def as_dict(self):
        return asdict(self)

    def skip(self, check, why):
        self.not_checked.append({"check": check, "why": why})


def total(findings):
    """One entry per check, heaviest first, points adding up to at most 100."""
    best = {}
    for f in findings:
        if f.id not in best or f.points > best[f.id].points:
            best[f.id] = f
    score, kept = 0, []
    for f in sorted(best.values(), key=lambda f: -f.points):
        points = min(f.points, 100 - score)
        score += points
        kept.append(Finding(f.id, points, f.reason))
    return score, kept


def analyse(raw, fetch=False, brands=BRANDS, guard=None, context=None,
            timeout=fetcher.TIMEOUT, max_bytes=fetcher.MAX_BYTES, now=None):
    url = urls.parse(raw)
    report = Report(str(url))
    findings = check_url(url, brands)
    if not fetch:
        report.skip("page and certificate", "offline run; use --fetch")
    else:
        result = fetcher.fetch(url, guard=guard, context=context, timeout=timeout, max_bytes=max_bytes)
        findings += _fetched(report, url, result, brands, now)
    report.score, kept = total(findings)
    report.reasons = [asdict(f) for f in kept]
    report.verdict = "suspicious" if report.score >= SUSPICIOUS else "low"
    return report


def _within(deadline, work, *args):
    """Run work(*args), giving up at the deadline."""
    outcome = []

    def run():
        try:
            outcome.append((work(*args), None))
        except Exception as error:
            outcome.append((None, error))

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(max(deadline - time.monotonic(), 0.05))
    if not outcome:
        raise TimeoutError
    value, error = outcome[0]
    if error:
        raise error
    return value


def _fetched(report, url, result, brands, now):
    """Findings from a fetch. They only ever add to the offline ones."""
    findings = []
    report.redirects = [str(u) for u in result.hops]
    for hop in result.hops:
        findings += check_url(hop, brands)
    final = result.final
    if final:
        report.final_url = str(final)
        report.http_status = result.status
    if result.hops and urls.site(result.hops[-1]) != urls.site(url):
        findings.append(Finding("redirect-away", 10, f"redirects to another domain ({urls.site(result.hops[-1])})"))

    if result.cert_error:
        findings.append(Finding("bad-cert", 30, f"the certificate does not verify: {result.cert_error}"))
    if result.cert_start is not None:
        findings += page.check_cert_age(result.cert_start, now)
    elif final and final.scheme == "http" and not result.error:
        report.skip("certificate age", "plain HTTP, so there is no certificate")
    else:
        report.skip("certificate age", result.error or "no certificate details")

    if result.html is None:
        report.skip(PAGE_CHECKS, result.error or "no page was downloaded")
        return findings
    try:
        found, parsed = _within(result.deadline, page.check_page, result.html, final, brands)
    except TimeoutError:
        report.skip(PAGE_CHECKS, "reading the page took too long")
        return findings
    except Exception as error:      # hostile markup must not end the run
        report.skip(PAGE_CHECKS, f"the page could not be parsed ({type(error).__name__})")
        return findings
    findings += found
    if result.partial:
        report.skip("rest of the page", result.partial)
    if result.status >= 400:
        report.skip("the intended page", f"the server answered HTTP {result.status}; only its error page was read")
    refresh = page.refresh_target(result.refresh or "") or parsed.refresh
    if refresh:
        source = "meta refresh target" if refresh == parsed.refresh else "refresh target (Refresh header)"
        report.skip(source, f"not followed: {refresh[:200]}")
    report.page_checked = not (result.partial or result.status >= 400 or refresh)
    report.skip("external and runtime content", "scripts are not run and other files are not downloaded")
    return findings
