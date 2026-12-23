"""Run with: python3 -m unittest discover tools"""
import gzip
import http.client
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import web_proxy as wp

PAGE = ('<!-- <a href="/c"> --><a href="/a?x=1&amp;y=2" title="caf\u00e9">a</a>'
        '<a href="#top">t</a><a href="mailto:x@y">m</a><img src=b.png '
        'srcset="b.png 1x, /c.png 2x"><style>p{background:url(/bg.png)}</style>'
        '<script src="/s.js" integrity="sha256-x">var a=\'<a href="/no">\';'
        '</script>').encode()


class Upstream(BaseHTTPRequestHandler):
    def do_GET(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.server.seen = (dict(self.headers), self.rfile.read(n))
        status, headers, body = {
            "/redirect": (302, [("Location", "/next")], b""),
            "/gzip": (200, [("Content-Encoding", "gzip")], gzip.compress(b"hi")),
            "/bin": (200, [], b"\xff\x00\xfe"),
            "/missing": (404, [], b"nope"),
        }.get(self.path, (200, [
            ("Content-Type", "text/html; charset=utf-8"),
            ("Set-Cookie", "a=1; Path=/; Domain=x.com; Secure; HttpOnly"),
            ("Set-Cookie", "b=2")], PAGE))
        self.send_response(status)
        for h in headers:
            self.send_header(*h)
        self.end_headers()
        self.wfile.write(body)
    do_POST = do_GET

    def log_message(self, *args):
        pass


class ProxyTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.log = wp.Log(os.path.join(tmp.name, "log.sqlite3"))
        self.addCleanup(self.log.close)
        wp.Handler.log_message = lambda *a: None
        self.up = self.serve(ThreadingHTTPServer(("127.0.0.1", 0), Upstream))
        self.px = self.serve(wp.Server(("127.0.0.1", 0), self.log))
        self.site = f"http://127.0.0.1:{self.up.server_port}"

    def serve(self, server):
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def req(self, path, method="GET", body=None, headers={}):
        c = http.client.HTTPConnection("127.0.0.1", self.px.server_port, timeout=10)
        self.addCleanup(c.close)
        c.request(method, path, body, headers)
        r = c.getresponse()
        return r, r.read()

    def test_html_is_rewritten_and_original_logged(self):
        r, body = self.req(f"/p/{self.site}/dir/")
        text, p = body.decode(), f"/p/{self.site}"
        self.assertIn(f'href="{p}/a?x=1&amp;y=2" title="caf\u00e9"', text)
        self.assertIn(f'src="{p}/dir/b.png"', text)
        self.assertIn(f'srcset="{p}/dir/b.png 1x, {p}/c.png 2x"', text)
        self.assertIn(f"url({p}/bg.png)", text)
        for same in ('<!-- <a href="/c"> -->', '"#top"', '"mailto:x@y"',
                     "'<a href=\"/no\">'"):
            self.assertIn(same, text)
        self.assertNotIn("integrity", text)
        self.assertIn("sandbox", r.getheader("Content-Security-Policy"))
        self.assertEqual(r.msg.get_all("Set-Cookie"), [
            f"a=1; Path={p}/; HttpOnly", f"b=2; Path={p}/"])
        self.assertEqual(self.log.get(1)["response_body"], PAGE)

    def test_post_is_forwarded_and_logged(self):
        self.req(f"/p/{self.site}/x", "POST", "k=<b>", {
            "Cookie": "s=1", "Origin": "null",
            "Content-Type": "application/x-www-form-urlencoded"})
        headers, body = self.up.seen
        self.assertEqual((headers["Cookie"], body), ("s=1", b"k=<b>"))
        self.assertNotIn("Origin", headers)
        row = self.log.get(1)
        self.assertEqual((row["method"], row["status"], row["request_body"]),
                         ("POST", 200, b"k=<b>"))
        self.assertIn(["Cookie", "s=1"], json.loads(row["request_headers"]))
        self.assertIn(b"k=&lt;b&gt;", self.req("/logs/1")[1])
        self.assertIn(b"/logs/1", self.req("/logs")[1])

    def test_status_redirect_gzip_binary(self):
        r, _ = self.req(f"/p/{self.site}/redirect")
        self.assertEqual((r.status, r.getheader("Location")),
                         (302, f"/p/{self.site}/next"))
        self.assertEqual(self.req(f"/p/{self.site}/gzip")[1], b"hi")
        self.assertEqual(self.req(f"/p/{self.site}/bin")[1], b"\xff\x00\xfe")
        r, body = self.req(f"/p/{self.site}/missing")
        self.assertEqual((r.status, body), (404, b"nope"))
        self.assertEqual([x["status"] for x in self.log.recent()],
                         [404, 200, 200, 302])

    def test_failures_are_logged(self):
        for url in ("file:///etc/passwd", "http://127.0.0.1:1/", "http://[bad/"):
            self.assertEqual(self.req("/p/" + url)[0].status, 502)
        self.assertTrue(all(r["error"] for r in self.log.recent()))
        self.assertEqual(len(self.log.recent()), 3)
        self.assertEqual(self.req("/logs/1")[0].status, 200)

    def test_go(self):
        r, _ = self.req("/go?url=example.com")
        self.assertEqual(r.getheader("Location"), "/p/https://example.com/")
        self.assertEqual(self.req("/go?url=file:///etc/passwd")[0].status, 400)

    def test_foreign_host_header_is_rejected(self):
        self.assertEqual(self.req("/logs", headers={"Host": "evil.com"})[0].status, 403)

    def test_log_file_is_private(self):
        self.assertEqual(os.stat(self.log.path).st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
