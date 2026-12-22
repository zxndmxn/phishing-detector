"""Command line. Exit codes: 0 low, 1 suspicious, 2 error."""

import argparse
import json
import os
import shutil
import sys
import textwrap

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


def wrap(text, width, first="", rest="  "):
    """Lines of first + text, continuation lines indented. No width: one line."""
    if not width:
        return [first + text]
    room = max(width - len(rest), 20) + len(rest)
    return textwrap.wrap(text, room, initial_indent=first, subsequent_indent=rest,
                         break_on_hyphens=False) or [first]


def render(report, color, width=None):
    def paint(code, text):
        return code + text + RESET if color else text

    lines = [paint(ACCENT, line) for line in wrap(clean(report.url), width)]
    if report.final_url and report.final_url != report.url:
        lines += [paint(ACCENT, line) for line in wrap(clean(report.final_url), width, "  -> ", "     ")]
    lines.append(paint((BAD if report.verdict == "suspicious" else GOOD) + BOLD,
                       f"Score {report.score}/100  {report.verdict.upper()}"))
    for reason in report.reasons:
        # A reason found after the score reached 100 has no points to show.
        points = "+%-3d" % reason["points"] if reason["points"] else " " * 4
        first, *more = wrap(clean(reason["reason"]), width, f"  {points} ", " " * 7)
        lines += [f"  {paint(POINTS, points)}{first[6:]}", *more]
    if not report.reasons:
        lines.append("  no signs found by the checks that ran")
    for item in report.not_checked:
        text = f"not checked: {clean(item['check'], 120)} ({clean(item['why'], 240)})"
        lines += [paint(DIM, line) for line in wrap(text, width, "  ", "    ")]
    if report.verdict == "low":
        lines += wrap(report.disclaimer, width)
    return "\n".join(lines) + "\n"


def emit(stream, text):
    """Write text, escaping what the stream's encoding cannot show."""
    if stream is None:
        raise OSError("no output stream")
    encoding = getattr(stream, "encoding", None) or "utf-8"
    stream.write(text.encode(encoding, "backslashreplace").decode(encoding))


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(2, f"{self.prog}: error: {clean(message)}\n")

    def _print_message(self, message, file=None):    # argparse would hide write errors
        if message:
            emit(file or sys.stderr, message)


def build_parser():
    p = Parser(prog="phishing-detector", allow_abbrev=False,
               description="Score how suspicious a link is, with reasons.",
               epilog="Exit codes: 0 low, 1 suspicious, 2 error, including a --fetch that could not read "
                      "the whole page and scored low. A low score does not mean safe.")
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
        emit(sys.stdout, json.dumps(report.as_dict(), indent=2) + "\n")
    else:
        width = shutil.get_terminal_size().columns if sys.stdout.isatty() else None
        emit(sys.stdout, render(report, use_color(sys.stdout, args.no_color), width))
    if report.verdict == "suspicious":
        return 1
    # A fetch that was asked for and did not read the page is not a "low" result.
    return 2 if args.fetch and not report.page_checked else 0


def _fail(args, message):
    if args.json:
        emit(sys.stdout, json.dumps({"error": message}) + "\n")
    else:
        emit(sys.stderr, f"error: {clean(message)}\n")
    return 2


def main():
    """Any failure, including one while writing the result, exits 2."""
    try:
        try:
            code = run(sys.argv[1:])
        except SystemExit as stop:          # argparse: --help, --version, bad usage
            code = stop.code
        if sys.stdout is None:
            raise OSError("standard output is closed")
        sys.stdout.flush()
    except BaseException as error:
        code = 2
        try:
            if sys.stderr is not None:
                sys.stderr.write(f"error: could not finish ({type(error).__name__})\n")
                sys.stderr.flush()
        except Exception:
            pass
        os._exit(code)          # a normal exit would retry the failed write and complain
    sys.exit(code)
