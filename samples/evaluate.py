"""Score the labelled samples and list the false alarms and misses.

No network is used: page files are read from disk and fed to the page checks.
"""

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from phishing_detector import urls  # noqa: E402
from phishing_detector.brands import BRANDS, Brand  # noqa: E402
from phishing_detector.checks import check_url  # noqa: E402
from phishing_detector.page import check_cert_age, check_page  # noqa: E402
from phishing_detector.score import SUSPICIOUS, total  # noqa: E402

# Page samples name a made-up bank, so no real brand's page is imitated.
SAMPLE_BRANDS = BRANDS + (Brand("examplebank", ("examplebank.test",), ("examplebank",)),)


def evaluate():
    """Yield (label, url, score)."""
    for line in (HERE / "samples.tsv").read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        label, raw, name, age = line.split("\t")
        url = urls.parse(raw)
        findings = check_url(url, SAMPLE_BRANDS)
        if name != "-":
            html = (HERE / "pages" / name).read_text(encoding="utf-8")
            findings += check_page(html, url, SAMPLE_BRANDS)[0]
        if age != "-":
            findings += check_cert_age(0, now=int(age) * 86400)
        yield label, raw, total(findings)[0]


def main():
    rows = list(evaluate())
    for label, title, wrong in (("phishing", "misses", lambda s: s < SUSPICIOUS),
                                ("benign", "false alarms", lambda s: s >= SUSPICIOUS)):
        group = [r for r in rows if r[0] == label]
        bad = [r for r in group if wrong(r[2])]
        print(f"{title}: {len(bad)} of {len(group)} {label} samples")
        for _, url, score in bad:
            print(f"  {score:3}  {url}")


if __name__ == "__main__":
    main()
