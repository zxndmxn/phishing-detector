"""One class per finding of the v0.1.2 review."""

import gzip
import json
import os
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

from phishing_detector import cli, urls
from phishing_detector.brands import BRANDS as DEFAULT
from phishing_detector.score import analyse

from .support import BRANDS, LocalGuard, Server, ids, run

ROOT = Path(__file__).resolve().parent.parent
LOGIN = ("<title>ExampleBank sign in</title><form method=post action=http://collect.test/x>"
         "<input type=password></form>")


class Page(unittest.TestCase):
    def fetch(self, body, headers=None, host="shop.test", **options):
        body = body.encode() if isinstance(body, str) else body
        server = Server({"/": (200, headers or {}, body)})
        self.addCleanup(server.close)
        options.setdefault("brands", BRANDS)
        return analyse(server.url(host=host), fetch=True, guard=LocalGuard(server.port), **options)

    def assert_read(self, report):
        self.assertTrue({"password-form", "foreign-password", "brand-words"} <= ids(report), ids(report))


class Item01Charset(Page):
    def test_a_charset_browsers_do_not_know_cannot_hide_the_page(self):
        for charset in ("cp037", "utf-32", "punycode", "utf-7", "rot13", "idna", "nonsense", "unicode_escape"):
            with self.subTest(charset):
                self.assert_read(self.fetch(LOGIN, {"Content-Type": f"text/html; charset={charset}"}))

    def test_web_charsets_and_meta_charset_still_work(self):
        for charset, codec in (("windows-1251", "cp1251"), ("shift_jis", "cp932"), ("utf-16le", "utf-16-le"),
                               ("gbk", "gb18030"), ("ISO-8859-1", "cp1252")):
            with self.subTest(charset):
                self.assert_read(self.fetch(LOGIN.encode(codec), {"Content-Type": f"text/html; charset={charset}"}))
        self.assert_read(self.fetch(b"<meta charset=windows-1251><!-- \xef -->" + LOGIN.encode()))

    def test_an_encoding_browsers_refuse_is_not_fully_read(self):
        report = self.fetch(LOGIN, {"Content-Type": "text/html; charset=iso-2022-kr"})
        self.assertFalse(report.page_checked)


class Item02Slashes(unittest.TestCase):
    def test_any_mix_of_slashes_after_the_scheme(self):
        for typed in (r"http:\\paypa1.test", "http:/paypa1.test", "http:paypa1.test", r"https:\/paypa1.test",
                      "http:///paypa1.test", "HTTPS:////paypa1.test/login", r"http:\/\paypa1.test"):
            with self.subTest(typed):
                self.assertEqual(urls.parse(typed).host, "paypa1.test")
                self.assertIn("lookalike", ids(analyse(typed)))


class Item03Hosted(Page):
    def test_customer_names_are_not_the_brand(self):
        for url in ("https://paypal-login.s3.amazonaws.com/", "https://paypal.s3.amazonaws.com/",
                    "https://paypal-login.s3.us-east-1.amazonaws.com/", "https://paypal.blob.core.windows.net/",
                    "https://paypal-login.eastus.cloudapp.azure.com/", "https://paypal.azureedge.net/",
                    "https://paypal.cloudfront.net/", "https://paypal-login.azurewebsites.net/",
                    "https://paypal.pages.dev/"):
            with self.subTest(url):
                self.assertEqual(analyse(url).verdict, "suspicious")

    def test_platform_addresses_are_still_quiet(self):
        for url in ("https://s3.us-east-1.amazonaws.com/", "https://portal.azure.com/",
                    "https://my-bucket.s3.dualstack.us-west-2.amazonaws.com/x", "https://contoso.sharepoint.com/"):
            with self.subTest(url):
                self.assertEqual(analyse(url).score, 0)

    def test_one_bucket_to_another_is_foreign(self):
        body = "<form method=post action=http://other.s3.amazonaws.com/c><input type=password></form>"
        report = self.fetch(body, host="evil.s3.amazonaws.com")
        self.assertIn("foreign-password", ids(report))


class Item04OfficialDomains(unittest.TestCase):
    def test_official_domains_are_not_flagged(self):
        for host in """google.fr google.co.in google.com.ph google.org google-analytics.com apple.co.uk
                apple.com.cn apple-cloudkit.com amazon.in amazon.fr amazon.com.au amazon.com.br amazon.science
                amazon-adsystem.com paypal.co.uk paypal.co paypal.net paypal-community.com github.blog
                yahoo.co.jp binance.us facebook.net instagram-engineering.com linkedin.cn adobe.io
                fedex.co.uk""".split():
            with self.subTest(host):
                self.assertEqual(analyse(f"https://www.{host}/").score, 0)

    def test_the_name_on_an_unlisted_ending_is_flagged(self):
        for url in ("https://paypal.example/", "https://netflix.de/", "https://examplebank.example/"):
            with self.subTest(url):
                report = analyse(url, brands=BRANDS if "examplebank" in url else DEFAULT)
                self.assertIn("lookalike", ids(report))
                self.assertEqual((report.score, report.verdict), (30, "suspicious"))

    def test_a_second_sign_still_counts(self):
        for url in ("http://paypal.support/", "http://paypal.com.co/", "http://paypal.example:8081/",
                    "http://paypal.com.evil.test/"):
            with self.subTest(url):
                self.assertEqual(analyse(url).verdict, "suspicious")


class Item05Encoding(unittest.TestCase):
    def test_output_that_cannot_show_a_letter(self):
        for argv, code in ((["http://exаmple.test"], 1), (["http://bücher.test"], 0),
                           (["--json", "http://exаmple.test"], 1)):
            for encoding in ("ascii", "latin-1", "cp437"):
                with self.subTest(argv=argv, encoding=encoding):
                    done = subprocess.run([sys.executable, "-m", "phishing_detector", *argv], cwd=ROOT,
                                          capture_output=True, env={**os.environ, "PYTHONIOENCODING": encoding})
                    self.assertEqual((done.returncode, b"Traceback" in done.stderr), (code, False))


class Item06Output(unittest.TestCase):
    def start(self, shell, *argv, **env):
        command = ["sh", "-c", f'exec "$0" -m phishing_detector "$@" {shell}', sys.executable, *argv]
        return subprocess.run(command, cwd=ROOT, capture_output=True, env={**os.environ, **env})

    def test_unwritable_or_closed_output_is_an_error(self):
        for shell in (">/dev/full", ">&-", ">/dev/full 2>&1", ">&- 2>&-"):
            for argv in (["https://other.test"], ["http://10.0.0.1"], ["--help"], ["--version"]):
                for env in ({}, {"PYTHONUNBUFFERED": "1"}):
                    with self.subTest(shell=shell, argv=argv, env=env):
                        done = self.start(shell, *argv, **env)
                        self.assertEqual(done.returncode, 2, done.stderr)
                        self.assertNotIn(b"Traceback", done.stderr)


class Item07Refresh(Page):
    def test_refresh_header_and_bare_meta_refresh(self):
        for name, body, headers in (
                ("header", "<p>x</p>", {"Refresh": "0;url=http://collect.test/"}),
                ("header without url=", "<p>x</p>", {"Refresh": "0; http://collect.test/"}),
                ("meta without url=", "<meta http-equiv=refresh content='0;http://collect.test/'>", {}),
                ("comma and quotes", "<meta http-equiv=refresh content=\"5, 'next'\">", {})):
            with self.subTest(name):
                report = self.fetch(body, headers)
                self.assertFalse(report.page_checked)
                self.assertIn("refresh target", " ".join(n["check"] for n in report.not_checked))

    def test_reloading_the_same_page_is_not_a_redirect(self):
        self.assertTrue(self.fetch("<meta http-equiv=refresh content='300'>").page_checked)


class Item08Gzip(Page):
    def test_every_member_is_read(self):
        body = gzip.compress(b"<p>hi</p>") + gzip.compress(LOGIN.encode())
        self.assert_read(self.fetch(body, {"Content-Encoding": "gzip"}))

    def test_trailing_rubbish_marks_the_page_partial(self):
        body = gzip.compress(b"<p>hi</p>") + b"rubbish"
        self.assertFalse(self.fetch(body, {"Content-Encoding": "gzip"}).page_checked)

    def test_very_many_members_stay_fast(self):
        start = time.monotonic()
        report = self.fetch(gzip.compress(b"a") * 40000, {"Content-Encoding": "gzip"})
        self.assertLess(time.monotonic() - start, 8)
        self.assertIsNotNone(report.final_url)


class Item09Difference(unittest.TestCase):
    def test_the_odd_letter_is_named(self):
        reason = next(r["reason"] for r in analyse("http://pаypal.test").reasons if r["id"] == "lookalike")
        self.assertIn("CYRILLIC SMALL LETTER A (U+0430)", reason)
        self.assertIn("xn--pypal-4ve.test", reason)


class Item10EasyMisses(unittest.TestCase):
    def test_easy_misses_are_caught(self):
        for host in ("paypa1secure.test", "paypa1login.test", "paypalhelp.test", "securepaypal.test",
                     "securepaypal.evil.test", "appie.test", "paypɑl.test"):
            with self.subTest(host):
                self.assertEqual(analyse(f"http://{host}").verdict, "suspicious")

    def test_ordinary_words_are_not(self):
        for host in ("snapple.test", "applebees.test", "appleinsider.test", "pineapple.test", "purchase.test",
                     "ample.test", "helpdesk.test", "gmall.test", "chasecenter.test"):
            with self.subTest(host):
                self.assertEqual(analyse(f"http://{host}").score, 0)


class Item11HiddenNames(Page):
    def test_zero_width_and_cyrillic_letters_in_titles(self):
        for title in ("Example&#8203;Bank", "Exam&#173;pleBank", "Ехаmрlе Вank", "Еxаmрlеbаnk"):
            with self.subTest(title):
                report = self.fetch(f"<meta charset=utf-8><title>{title}</title>")
                self.assertIn("brand-words", ids(report))


class Item12StrangeBytes(unittest.TestCase):
    def test_a_strange_byte_still_gets_a_score(self):
        for url in (os.fsdecode(b"http://10.0.0.1/\xff"), os.fsdecode(b"http://10.0.0.1/?q=\xfe"), "http://10.0.0.1/\ud800"):
            with self.subTest(ascii(url)):
                code, out, _ = run([url])
                self.assertEqual(code, 1, out)
                self.assertIn("%", out)


class Item13TimeLimit(Page):
    def test_slow_analysis_is_cut_off(self):
        with mock.patch("phishing_detector.page.check_page", side_effect=lambda *a: time.sleep(5)):
            start = time.monotonic()
            report = self.fetch(LOGIN, timeout=1)
        self.assertLess(time.monotonic() - start, 1.8)
        self.assertFalse(report.page_checked)
        self.assertIn("took too long", " ".join(n["why"] for n in report.not_checked))


class Item14Layout(unittest.TestCase):
    def test_wrapped_lines_are_indented(self):
        report = analyse("http://examplebank.test@a.b.c.d.pаypal.test:81/" + "x" * 120)
        text = cli.render(report, False, width=60)
        lines = text.splitlines()
        self.assertTrue(all(len(line) <= 60 for line in lines), text)
        after_score = lines[next(i for i, l in enumerate(lines) if l.startswith("Score")) + 1:]
        self.assertTrue(all(l.startswith("  ") or l.startswith("Score") for l in after_score), text)

    def test_help_says_an_incomplete_fetch_is_2(self):
        out = " ".join(run(["--help"])[1].split())
        self.assertIn("--fetch that could not read the whole page", out)


class Item15Readme(unittest.TestCase):
    def test_limits_are_listed(self):
        text = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
        for phrase in ("A link nested inside another link", "sites.google.com", "made for dark terminals",
                       "such as `netflix.de`"):
            self.assertIn(phrase, text)
