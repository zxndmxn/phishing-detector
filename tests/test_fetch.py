import gzip
import shutil
import ssl
import time
import unittest
from unittest import mock

from phishing_detector import fetch as fetcher
from phishing_detector import urls
from phishing_detector.netguard import Blocked, Guard, is_public
from phishing_detector.score import analyse

from .support import BRANDS, LocalGuard, Server, ids, make_certificate

PASSWORD = b"<form method=post><input type=password></form>"


def page(body, status=200, **headers):
    return (status, headers, body if isinstance(body, bytes) else body.encode())


class Local(unittest.TestCase):
    def serve(self, routes, tls=None, names=None):
        server = Server(routes, tls)
        self.addCleanup(server.close)
        return server, LocalGuard(server.port, names)

    def look(self, body, **kwargs):
        server, guard = self.serve({"/": page(body)})
        return analyse(server.url(), fetch=True, guard=guard, brands=BRANDS, **kwargs)


class PageChecks(Local):
    def test_password_form(self):
        found = ids(self.look(PASSWORD))
        self.assertTrue({"password-form", "password-http"} <= found)
        self.assertNotIn("foreign-form", found)

    def test_post_to_another_domain(self):
        report = self.look('<form method="POST" action="http://collect.test/x"><input type=password></form>')
        self.assertTrue({"foreign-form", "foreign-password"} <= ids(report))
        self.assertEqual(report.verdict, "suspicious")

    def test_foreign_destinations(self):
        for body in ('<form method=post action="//collect.test/x"></form>',
                     '<base href="http://collect.test/"><form method=post action=x></form>',
                     '<form method=post action=x><button formaction="http://collect.test/">go</button></form>',
                     '<form method=post action="mailto:a@collect.test"></form>',
                     '<form action="http://collect.test/"><input type=password></form>'):
            with self.subTest(body):
                self.assertIn("foreign-form", ids(self.look(body)))

    def test_same_domain_and_search_forms_are_fine(self):
        for body in ('<form method=post action="/login"></form>',
                     '<form method=post action="http://www.site.test/x"></form>',
                     '<form method=get action="http://search.test/"></form>'):
            with self.subTest(body):
                self.assertNotIn("foreign-form", ids(self.look(body)))

    def test_brand_words(self):
        report = self.look("<title>Example Bank sign in</title>" + PASSWORD.decode())
        self.assertTrue({"brand-words", "brand-password"} <= ids(report))
        self.assertIn("brand-words", ids(self.look("<h1>examplebank</h1>")))
        self.assertNotIn("brand-words", ids(self.look("<p>we bank with examplebank</p>")))

    def test_obfuscated_javascript(self):
        for code in ('eval(atob("YWxlcnQoMSk="))', "eval(function(p,a,c,k,e,d){}())",
                     "document.write(unescape('%3C'))", "x=String.fromCharCode(" + "97," * 30 + "97)",
                     'var s="' + "\\x41" * 40 + '"', 'atob("' + "QUFB" * 80 + '")'):
            with self.subTest(code[:30]):
                self.assertIn("obfuscated-js", ids(self.look(f"<script>{code}</script>")))

    def test_ordinary_javascript(self):
        code = "!function(e,t){var n=String.fromCharCode(10);window.x=atob(t);retrieval(e)}(1,'aGk=')"
        self.assertNotIn("obfuscated-js", ids(self.look(f"<script>{code}</script>")))
        self.assertNotIn("obfuscated-js", ids(self.look("<p>eval(atob('x'))</p>")))


class Certificates(Local):
    @classmethod
    def setUpClass(cls):
        cls.directory, cls.tls = make_certificate(["site.test", "other.test"])
        cls.trust = ssl.create_default_context(cafile=cls.tls[0])

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.directory)

    def look(self, host="site.test", context=None, **kwargs):
        server, guard = self.serve({"/": page("<p>hi</p>")}, tls=self.tls)
        return analyse(server.url(host=host, scheme="https"), fetch=True, guard=guard,
                       context=context or self.trust, **kwargs)

    def test_certificate_age(self):
        for days, points in ((0, 15), (10, 10), (400, None)):
            with self.subTest(days):
                report = self.look(now=time.time() + days * 86400 + 60)
                self.assertEqual(report.http_status, 200)
                found = {r["id"]: r["points"] for r in report.reasons}
                self.assertEqual(found.get("new-cert"), points)

    def test_untrusted_certificate(self):
        server, guard = self.serve({"/": page(PASSWORD)}, tls=self.tls)
        report = analyse(server.url(scheme="https"), fetch=True, guard=guard)
        self.assertIn("bad-cert", ids(report))
        self.assertEqual(server.requests, [])
        self.assertIn("certificate age", [n["check"] for n in report.not_checked])

    def test_wrong_name(self):
        self.assertIn("bad-cert", ids(self.look(host="wrong.test")))

    def test_name_is_still_verified_when_connecting_by_address(self):
        self.assertNotIn("bad-cert", ids(self.look(host="other.test")))


class Safety(Local):
    BLOCKED = """127.0.0.1 127.9.9.9 0.0.0.0 10.0.0.1 172.16.0.1 192.168.1.1 169.254.1.1
        169.254.169.254 100.100.100.200 168.63.129.16 192.0.0.192 198.18.0.1 224.0.0.1
        255.255.255.255 ::1 :: fe80::1 fe80::1%1 fc00::1 fd00:ec2::254 fec0::1 ff02::1
        ::ffff:127.0.0.1 ::ffff:10.0.0.1 ::127.0.0.1 64:ff9b::7f00:1 2002:7f00:1:: 2001::1
        2001:db8::1 3fff::1 not-an-address""".split()

    def test_blocked_addresses(self):
        for address in self.BLOCKED:
            with self.subTest(address):
                self.assertFalse(is_public(address))
        for address in ("93.184.216.34", "1.1.1.1", "2606:4700::1111"):
            self.assertTrue(is_public(address), address)

    def test_default_guard_refuses_the_local_server(self):
        server, _ = self.serve({"/": page("secret")})
        for url in (f"http://127.0.0.1:{server.port}/", f"http://localhost:{server.port}/",
                    f"http://2130706433:{server.port}/", f"http://[::ffff:127.0.0.1]:{server.port}/"):
            with self.subTest(url):
                result = fetcher.fetch(urls.parse(url), timeout=3)
                self.assertIn("blocked", result.error)
        self.assertEqual(server.requests, [])

    def test_one_private_answer_rejects_the_name(self):
        class Mixed(Guard):
            def lookup(self, host, port):
                return ["93.184.216.34", "10.0.0.1"]

        with self.assertRaises(Blocked):
            Mixed().resolve("mixed.test", 80, 1)

    def test_every_redirect_is_rechecked(self):
        for target in ("http://inside.test/", "http://169.254.169.254/latest/", "http://[::1]/"):
            with self.subTest(target):
                server, guard = self.serve({"/": page("", 302, Location=target)},
                                           names={"inside.test": ["10.0.0.1"]})
                report = analyse(server.url(), fetch=True, guard=guard)
                self.assertEqual(len(server.requests), 1)
                self.assertIsNone(report.final_url)
                self.assertTrue(any("blocked" in n["why"] for n in report.not_checked))

    def test_redirect_to_another_scheme(self):
        server, guard = self.serve({"/": page("", 302, Location="file:///etc/passwd")})
        result = fetcher.fetch(urls.parse(server.url()), guard=guard)
        self.assertIn("bad redirect", result.error)

    def test_connects_to_the_checked_address_after_one_lookup(self):
        class Rebinding(LocalGuard):
            def lookup(self, host, port):       # a second lookup would go elsewhere
                self.lookups.append(host)
                return ["127.0.0.1"] if len(self.lookups) == 1 else ["10.0.0.1"]

        server, _ = self.serve({"/": page("ok")})
        guard = Rebinding(server.port)
        result = fetcher.fetch(urls.parse(server.url()), guard=guard, timeout=3)
        self.assertEqual((result.html, guard.lookups), ("ok", ["site.test"]))
        self.assertEqual(server.requests[0][2]["Host"], f"site.test:{server.port}")

    def test_redirect_limit(self):
        server, guard = self.serve({"/": page("", 302, Location="/")})
        result = fetcher.fetch(urls.parse(server.url()), guard=guard)
        self.assertIn("more than 5 redirects", result.error)
        self.assertEqual(len(server.requests), 6)

    def test_redirect_away_and_hop_urls_are_scored(self):
        server, guard = self.serve({"/end": page("ok")})
        server.routes["/"] = page("", 302, Location=server.url("/end", host="examp1ebank.test"))
        report = analyse(server.url(), fetch=True, guard=guard, brands=BRANDS)
        self.assertTrue({"redirect-away", "lookalike"} <= ids(report))
        self.assertIn("examp1ebank.test", report.final_url)

    def test_time_limit(self):
        def drip(head):
            def route(handler):
                handler.wfile.write(head)
                for _ in range(100):
                    handler.wfile.write(b"a")
                    handler.wfile.flush()
                    time.sleep(0.1)
            return route

        def silent(handler):
            time.sleep(3)

        for name, route in (("silent", silent),
                            ("headers", drip(b"HTTP/1.1 200 OK\r\nX-Slow: ")),
                            ("body", drip(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"))):
            with self.subTest(name):
                server, guard = self.serve({"/": route})
                start = time.monotonic()
                result = fetcher.fetch(urls.parse(server.url()), guard=guard, timeout=1)
                self.assertLess(time.monotonic() - start, 2.5)
                self.assertTrue(result.error or result.partial)

    def test_slow_name_lookup(self):
        class Slow(Guard):
            def lookup(self, host, port):
                time.sleep(3)

        result = fetcher.fetch(urls.parse("http://slow.test"), guard=Slow(), timeout=0.2)
        self.assertIn("timed out", result.error)

    def test_size_limit(self):
        for headers, body in (({}, b"a" * 5000), ({"Content-Encoding": "gzip"}, gzip.compress(b"a" * 100000))):
            with self.subTest(headers):
                server, guard = self.serve({"/": (200, headers, body)})
                result = fetcher.fetch(urls.parse(server.url()), guard=guard, max_bytes=1000)
                self.assertEqual(len(result.html), 1000)
                self.assertTrue(result.partial)

    def test_gzip_page_is_read(self):
        server, guard = self.serve({"/": (200, {"Content-Encoding": "gzip"}, gzip.compress(PASSWORD))})
        self.assertIn("password-form", ids(analyse(server.url(), fetch=True, guard=guard)))

    def test_only_get_no_cookies_nothing_run_or_submitted(self):
        body = (b'<script src="/x.js"></script><img src="/x.png"><link rel=stylesheet href="/x.css">'
                b'<form method=post action="/send"><input type=password></form>'
                b"<script>fetch('/ran')</script>")
        server, guard = self.serve({
            "/": page("", 302, **{"Location": "/next", "Set-Cookie": "id=1"}),
            "/next": page(body, **{"Set-Cookie": "id=2"}),
        })
        analyse(server.url().replace("//", "//user:secret@"), fetch=True, guard=guard)
        self.assertEqual([(m, p) for m, p, _ in server.requests], [("GET", "/"), ("GET", "/next")])
        for _, _, headers in server.requests:
            self.assertFalse({"cookie", "authorization", "referer"} & {h.lower() for h in headers})


class HonestResults(Local):
    def assert_not_lower(self, url, guard, **kwargs):
        offline = analyse(url)
        report = analyse(url, fetch=True, guard=guard, timeout=2, **kwargs)
        self.assertGreaterEqual(report.score, offline.score)
        self.assertTrue(report.not_checked)
        return report

    def test_failures_say_not_checked_and_keep_the_score(self):
        def hang_up(handler):
            handler.close_connection = True

        cases = {"hang up": hang_up, "not html": (200, {"Content-Type": "image/png"}, b"x"),
                 "brotli": (200, {"Content-Encoding": "br"}, b"x"),
                 "bad gzip": (200, {"Content-Encoding": "gzip"}, b"x"),
                 "bad redirect": page("", 302, Location="http://[zz]/")}
        for name, route in cases.items():
            with self.subTest(name):
                server, guard = self.serve({"/": route})
                url = server.url(host="examp1ebank.test")
                report = self.assert_not_lower(url, guard)
                self.assertTrue(any("password forms" in n["check"] for n in report.not_checked))

    def test_error_page_is_flagged(self):
        server, guard = self.serve({"/": page("gone", 404)})
        report = self.assert_not_lower(server.url(), guard)
        self.assertIn("the intended page", [n["check"] for n in report.not_checked])

    def test_meta_refresh_is_reported(self):
        report = self.look('<meta http-equiv=refresh content="0; url=http://next.test/">')
        self.assertIn("meta refresh target", [n["check"] for n in report.not_checked])

    def test_unparsable_page(self):
        with mock.patch("phishing_detector.page.check_page", side_effect=AssertionError):
            report = self.look(PASSWORD)
        self.assertFalse(report.page_checked)
        self.assertIn("could not be parsed", " ".join(n["why"] for n in report.not_checked))

    def test_incomplete_page_is_not_marked_checked(self):
        self.assertTrue(self.look("<p>ok</p>").page_checked)
        self.assertFalse(self.look("a" * 100, max_bytes=10).page_checked)
        self.assertFalse(self.look('<meta http-equiv=refresh content="0;url=/x">').page_checked)
        server, guard = self.serve({})
        self.assertFalse(analyse(server.url(), fetch=True, guard=guard).page_checked)
