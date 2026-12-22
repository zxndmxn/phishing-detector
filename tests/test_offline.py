import json
import socket
import unittest
from unittest import mock

from phishing_detector import urls
from phishing_detector.score import analyse

from .support import BRANDS, ids, run


def score(url, brands=BRANDS):
    return analyse(url, brands=brands)


class Offline(unittest.TestCase):
    def test_no_network_without_fetch(self):
        def refuse(*args, **kwargs):
            raise AssertionError("network used")

        with mock.patch.object(socket, "socket", refuse), mock.patch.object(socket, "getaddrinfo", refuse):
            code, _, _ = run(["http://paypa1.test/login"])
        self.assertEqual(code, 1)

    def test_lookalikes(self):
        for url in ("http://examp1ebank.test", "http://exarnplebank.test", "http://examplebnak.test",
                    "http://exampelbank-login.test", "http://examplebank-secure.test",
                    "http://examplebanklogin.test", "http://examplebank.other.test",
                    "http://examplebank.test.other.test", "http://examplebank.example",
                    "http://exаmplebank.test"):     # Cyrillic а
            with self.subTest(url):
                self.assertIn("lookalike", ids(score(url)))

    def test_not_lookalikes(self):
        for url in ("https://examplebank.test", "https://www.examplebank.test/login",
                    "https://unrelated.test", "https://riverbank.test"):
            with self.subTest(url):
                self.assertNotIn("lookalike", ids(score(url)))

    def test_default_brand_list(self):
        self.assertIn("lookalike", ids(analyse("http://paypa1.test")))

    def test_punycode_and_mixed_script(self):
        typed = score("http://exаmple.test")
        encoded = score(typed.url)
        self.assertIn("xn--", typed.url)
        self.assertEqual(ids(typed), {"punycode", "mixed-script"})
        self.assertEqual(ids(encoded), ids(typed))
        self.assertEqual(ids(score("http://bücher.test")), {"punycode"})
        self.assertEqual(score("http://bücher.test").verdict, "low")

    def test_ip_hosts(self):
        self.assertEqual(ids(score("http://10.0.0.1/")), {"ip-host"})
        self.assertEqual(ids(score("http://[fd00::1]/")), {"ip-host"})
        for disguised in ("http://167772161/", "http://0xa.0.0.1/", "http://012.0.0.1/", "http://10.1/"):
            with self.subTest(disguised):
                report = score(disguised)
                self.assertEqual(ids(report), {"ip-host", "ip-disguised"})
                self.assertEqual(report.url, "http://10.0.0.1/")

    def test_long_subdomain(self):
        self.assertIn("long-subdomain", ids(score("http://a.b.c.d.other.test")))
        self.assertIn("long-subdomain", ids(score(f"http://{'a' * 40}.other.test")))
        self.assertNotIn("long-subdomain", ids(score("http://www.docs.other.test")))

    def test_at_sign(self):
        report = score("https://examplebank.test@other.test/")
        self.assertTrue({"at-sign", "at-domain"} <= ids(report))
        self.assertEqual(report.url, "https://other.test/")
        self.assertIn("at-sign", ids(score("https://user:pw@other.test/")))
        self.assertNotIn("at-sign", ids(score("https://other.test/a@b?c=d@e")))

    def test_backslash_reads_like_a_browser(self):
        self.assertEqual(urls.parse("http://a.test\\@b.test/").host, "a.test")

    def test_odd_ports(self):
        self.assertEqual(ids(score("http://other.test:8081/")), {"odd-port"})
        self.assertEqual(ids(score("https://other.test:80/")), {"odd-port"})
        self.assertEqual(ids(score("https://other.test:443/")), set())


class Scoring(unittest.TestCase):
    def test_every_point_has_a_reason(self):
        for url in ("http://other.test", "http://10.0.0.1:81", "http://a@examp1ebank.test",
                    "http://examplebank.test@a.b.c.d.exаmplebank.other.test:81/"):
            with self.subTest(url):
                report = score(url)
                self.assertEqual(report.score, sum(r["points"] for r in report.reasons))
                self.assertTrue(all(r["reason"] for r in report.reasons))
                self.assertTrue(0 <= report.score <= 100)

    def test_capped_at_100(self):
        report = score("http://x@0x7f.1:81/")
        self.assertEqual((report.score, sum(r["points"] for r in report.reasons)), (100, 100))

    def test_reasons_past_100_are_listed_without_points(self):
        url = "http://examplebank.test@0x7f.1:81/"       # 110 points of signs
        report = score(url)
        self.assertEqual((report.score, report.reasons[-1]["points"]), (100, 0))
        out = run([url])[1]
        self.assertNotIn("+0", out)
        self.assertIn("\n       " + report.reasons[-1]["reason"] + "\n", out)

    def test_exit_codes(self):
        self.assertEqual(run(["https://other.test"])[0], 0)
        self.assertEqual(run(["http://10.0.0.1"])[0], 1)
        for bad in ([], ["--nope", "a.test"], [""], ["ftp://a.test"], ["javascript:alert(1)"],
                    ["http://a..test"], ["http://[zz]/"], ["http://a.test:99999"], ["http://a b.test"],
                    ["http://999.999.999.999"]):
            with self.subTest(bad):
                self.assertEqual(run(bad)[0], 2)

    def test_internal_error_is_2_not_1(self):
        with mock.patch("phishing_detector.cli.analyse", side_effect=RuntimeError):
            self.assertEqual(run(["a.test"])[0], 2)

    def test_json(self):
        code, out, _ = run(["--json", "http://10.0.0.1"])
        report = json.loads(out)
        self.assertEqual((code, report["score"], report["verdict"]), (1, 35, "suspicious"))
        self.assertEqual(report["reasons"][0]["id"], "ip-host")
        self.assertTrue(report["not_checked"])
        code, out, _ = run(["--json", "ftp://a.test"])
        self.assertEqual(code, 2)
        self.assertIn("error", json.loads(out))

    def test_low_result_says_it_is_not_proof(self):
        self.assertIn("does not mean the link is safe", run(["https://other.test"])[1])
