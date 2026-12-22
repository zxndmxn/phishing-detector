import io
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from phishing_detector import cli

from .support import LocalGuard, Server, run

ROOT = Path(__file__).resolve().parent.parent
HOSTILE = "\x1b[31m\x1b]0;x\x07\x9b2J\u202e\r\b\x7f"


class Tty(io.StringIO):
    def isatty(self):
        return True


def is_clean(text):
    return all(c == "\n" or c.isprintable() for c in text)


class Terminal(unittest.TestCase):
    def test_hostile_page_and_link_text(self):
        body = f'<form method=post action="mailto:{HOSTILE}"><input type=password></form>' \
               f'<meta http-equiv=refresh content="0;url=/{HOSTILE}">'
        server = Server({"/": (200, {}, body.encode()),
                         "/r": (302, {"Location": "http://a\x1b[31m.test/"}, b"")})
        self.addCleanup(server.close)
        for path in ("/", "/r"):
            for extra in ([], ["--json"]):
                with self.subTest(path=path, extra=extra):
                    _, out, err = run(["--fetch", *extra, server.url(path)], guard=LocalGuard(server.port))
                    self.assertTrue(is_clean(out + err), repr(out + err))

    def test_hostile_arguments(self):
        for argv in ([f"http://{HOSTILE}.test"], [f"http://a.test/{HOSTILE}"], [f"http://{HOSTILE}@a.test"],
                     ["a.test", HOSTILE], [f"--{HOSTILE}", "a.test"], [f"ftp://{HOSTILE}"]):
            with self.subTest(argv):
                _, out, err = run(argv)
                self.assertTrue(is_clean(out + err), repr(out + err))

    def colored(self, stream, env, *flags):
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(sys, "stdout", stream):
            cli.run([*flags, "http://10.0.0.1"])
        return "\x1b[" in stream.getvalue()

    def test_colour_only_in_a_terminal(self):
        self.assertTrue(self.colored(Tty(), {}))
        self.assertFalse(self.colored(io.StringIO(), {}))
        self.assertFalse(self.colored(Tty(), {"NO_COLOR": "1"}))
        self.assertFalse(self.colored(Tty(), {"TERM": "dumb"}))
        self.assertFalse(self.colored(Tty(), {}, "--no-color"))
        self.assertFalse(self.colored(Tty(), {}, "--json"))

    def test_accent_is_pink(self):
        self.assertEqual(cli.ACCENT, "\x1b[38;5;205m")


class CommandLine(unittest.TestCase):
    """The real program, as a user runs it."""

    def start(self, *argv, **env):
        return subprocess.run([sys.executable, "-m", "phishing_detector", *argv], cwd=ROOT,
                              capture_output=True, text=True, env={**os.environ, **env}, timeout=30)

    def test_exit_codes(self):
        self.assertEqual(self.start("https://other.test").returncode, 0)
        self.assertEqual(self.start("http://10.0.0.1").returncode, 1)
        self.assertEqual(self.start("ftp://other.test").returncode, 2)

    def test_nothing_on_the_command_line_reaches_local_addresses(self):
        server = Server({"/": (200, {}, b"secret")})
        self.addCleanup(server.close)
        env = {name: "1" for name in ("PHISHING_DETECTOR_ALLOW_LOCAL", "ALLOW_LOCAL", "ALLOW_PRIVATE", "DEBUG")}
        env["http_proxy"] = env["HTTP_PROXY"] = f"http://127.0.0.1:{server.port}"
        done = self.start("--fetch", "--json", f"http://127.0.0.1:{server.port}/", **env)
        self.assertIn("blocked", json.dumps(json.loads(done.stdout)["not_checked"]))
        for flag in ("--allow-local", "--allow-private", "--guard"):
            self.assertEqual(self.start(flag, "--fetch", "a.test").returncode, 2)
        self.assertEqual(server.requests, [])

    def test_the_flags_are_these(self):
        flags = {s for a in cli.build_parser()._actions for s in a.option_strings}
        self.assertEqual(flags, {"-h", "--help", "--fetch", "--json", "--no-color", "--version"})


class FetchExitCodes(unittest.TestCase):
    def test_no_page_is_an_error_unless_already_suspicious(self):
        server = Server({})
        server.close()
        guard = LocalGuard(server.port)
        self.assertEqual(run(["--fetch", server.url()], guard=guard)[0], 2)
        self.assertEqual(run(["--fetch", server.url(host="paypa1.test")], guard=guard)[0], 1)
