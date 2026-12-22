"""Command line. Exit codes: 0 low, 1 suspicious, 2 error."""

import argparse
import json
import os
import sys

from . import __version__, urls
from .score import analyse

ACCENT = "\x1b[38;5;205m"
GOOD = "\x1b[38;5;84m"
BAD = "\x1b[38;5;197m"
POINTS = "\x1b[38;5;222m"
DIM = "\x1b[38;5;245m"
BOLD = "\x1b[1m"
RESET = "\x1b[0m"


def clean(text, limit=500):
    """Make untrusted text safe to print: no control, format or bidi characters."""
    text = "".join(c if c.isprintable() else "?" for c in str(text))
    return text if len(text) <= limit else text[:limit - 1] + "…"


def use_color(stream, no_color):
    if no_color or os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        return False
    return stream.isatty()


def render(report, color):
    def paint(code, text):
        return code + text + RESET if color else text

    lines = [paint(ACCENT, clean(report.url))]
    if report.final_url and report.final_url != report.url:
        lines.append(paint(ACCENT, "  -> " + clean(report.final_url)))
    lines.append(paint((BAD if report.verdict == "suspicious" else GOOD) + BOLD, f"Score {report.score}/100  {report.verdict.upper()}"))
    for reason in report.reasons:
        # A reason found after the score reached 100 has no points to show.
        points = "+%-3d" % reason["points"] if reason["points"] else " " * 4
        lines.append(f"  {paint(POINTS, points)} {clean(reason['reason'])}")
    if not report.reasons:
        lines.append("  no signs found by the checks that ran")
    for item in report.not_checked:
        lines.append(paint(DIM, f"  not checked: {clean(item['check'], 120)} ({clean(item['why'], 240)})"))
    if report.verdict == "low":
        lines.append(report.disclaimer)
    return "\n".join(lines) + "\n"


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(2, f"{self.prog}: error: {clean(message)}\n")


def build_parser():
    p = Parser(prog="phishing-detector", allow_abbrev=False,
               description="Score how suspicious a link is, with reasons.",
               epilog="Exit codes: 0 low, 1 suspicious, 2 error. A low score does not mean safe.")
    p.add_argument("url", help="the link to score (quote it)")
    p.add_argument("--fetch", action="store_true",
                   help="also download the page and check it (the site sees your address)")
    p.add_argument("--json", action="store_true", help="print JSON")
    p.add_argument("--no-color", action="store_true", help="never colour the output")
    p.add_argument("--version", action="version", version=f"phishing-detector {__version__}")
    return p


def run(argv, **options):
    """options reach analyse() and are for tests; nothing on argv can set them."""
    args = build_parser().parse_args(argv)
    try:
        report = analyse(args.url, fetch=args.fetch, **options)
    except urls.BadURL as error:
        return _fail(args, str(error))
    except Exception as error:      # a traceback would exit 1, which means "suspicious"
        return _fail(args, f"internal error: {type(error).__name__}")
    if args.json:
        print(json.dumps(report.as_dict(), indent=2))
    else:
        sys.stdout.write(render(report, use_color(sys.stdout, args.no_color)))
    if report.verdict == "suspicious":
        return 1
    # A fetch that was asked for and did not read the page is not a "low" result.
    return 2 if args.fetch and not report.page_checked else 0


def _fail(args, message):
    if args.json:
        print(json.dumps({"error": message}))
    else:
        print("error:", clean(message), file=sys.stderr)
    return 2


def main():
    try:
        code = run(sys.argv[1:])
        sys.stdout.flush()
    except KeyboardInterrupt:
        code = 2
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        code = 2
    sys.exit(code)
