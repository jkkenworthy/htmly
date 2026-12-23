#!/usr/bin/env python3
"""A very simple web proxy site that logs every request and response.

    python3 tools/web_proxy.py            # then open http://127.0.0.1:8080
    python3 tools/web_proxy.py --help

Type a URL on the home page and the server fetches it for you. Links, images,
stylesheets and forms in the page are rewritten to go through the proxy too.
Everything is stored in a SQLite file and can be browsed at /logs.

The log holds complete headers and bodies, INCLUDING cookies and passwords.
There is no login, so keep the default 127.0.0.1 binding unless you trust
everyone who can reach the port.
"""
import argparse
import gzip
import html
import http.client
import json
import os
import re
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.request
import zlib
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urljoin, urlsplit

PREFIX = "/p/"
TIMEOUT = 30
LOOPBACK = {"127.0.0.1", "localhost", "::1"}

HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
}
# Host/length are recomputed; Referer/Origin would expose the proxy's address;
# conditional headers would yield body-less 304s in the log.
DROP_REQUEST = HOP_BY_HOP | {
    "host", "content-length", "accept-encoding", "referer", "origin",
    "if-none-match", "if-modified-since",
}
# Headers that are replaced below or only make sense on the original origin.
DROP_RESPONSE = HOP_BY_HOP | {
    "content-length", "content-encoding", "date", "server", "location",
    "set-cookie", "content-security-policy",
    "content-security-policy-report-only", "x-frame-options",
    "strict-transport-security", "alt-svc", "link", "refresh",
    "clear-site-data", "cache-control", "expires", "etag", "last-modified",
    "cross-origin-opener-policy", "cross-origin-embedder-policy",
    "access-control-allow-origin", "access-control-allow-credentials",
}
# "sandbox" without allow-same-origin stops scripts in proxied pages from
# reading /logs. "default-src 'self'" stops pages from loading anything
# directly, which would bypass the log.
PROXIED_CSP = (
    "sandbox allow-scripts allow-forms allow-popups allow-modals; "
    "default-src 'self' 'unsafe-inline' 'unsafe-eval' data: blob:; "
    "form-action 'self'"
)
OWN_CSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'"


# --- Rewriting -------------------------------------------------------------

def proxied(url, base):
    """Return url (possibly relative to base) as a path through the proxy."""
    url = url.strip()
    if not url or url.startswith("#"):
        return url
    try:
        absolute = urljoin(base, url)
        scheme = urlsplit(absolute).scheme
    except ValueError:
        return url
    return PREFIX + absolute if scheme in ("http", "https") else url


CSS_URL = re.compile(
    r"""(url\(\s*)("[^"]*"|'[^']*'|[^)"'\s]+)|(@import\s+)("[^"]*"|'[^']*')""",
    re.I)


def rewrite_css(css, base):
    def fix(m):
        lead, value = m.group(1) or m.group(3), m.group(2) or m.group(4)
        q = value[0] if value[0] in "\"'" else ""
        return lead + q + proxied(value.strip(q) if q else value, base) + q
    return CSS_URL.sub(fix, css)


MARKUP = re.compile(
    r"""<!--.*?-->"""
    r"""|(?P<open><(?P<raw>script|style)\b(?:[^>"']|"[^"]*"|'[^']*')*>)"""
    r"""(?P<body>.*?)(?=</(?P=raw))"""
    r"""|(?P<tag><[a-z](?:[^>"']|"[^"]*"|'[^']*')*>)""",
    re.I | re.S)
ATTR = re.compile(
    r"""(\s)([^\s=>"'/]+)(?:(\s*=\s*)("[^"]*"|'[^']*'|[^\s>]+))?""")
URL_ATTRS = {"href", "src", "action", "formaction", "poster", "data"}


def rewrite_html(page, base):
    def fix_attr(m):
        space, name, eq, value = m.groups()
        name = name.lower()
        if name in ("integrity", "crossorigin"):
            return space  # hashes and CORS no longer match once proxied
        if not eq or name not in URL_ATTRS | {"srcset", "style"}:
            return m.group(0)
        if value[0] in "\"'":
            value = value[1:-1]
        value = html.unescape(value)
        if name == "style":
            value = rewrite_css(value, base)
        elif name == "srcset":
            value = re.sub(r"(^|,\s+)([^\s,]\S*)",
                           lambda s: s[1] + proxied(s[2], base), value)
        else:
            value = proxied(value, base)
        return f'{space}{m.group(2)}{eq}"{html.escape(value)}"'

    def fix(m):
        if m["tag"]:
            return ATTR.sub(fix_attr, m["tag"])
        if m["open"]:
            body = m["body"]
            if m["raw"].lower() == "style":
                body = rewrite_css(body, base)
            return ATTR.sub(fix_attr, m["open"]) + body
        return m.group(0)
    return MARKUP.sub(fix, page)


def rewrite_body(body, content_type, base):
    kind = content_type.split(";")[0].strip().lower()
    rewriter = {"text/html": rewrite_html, "application/xhtml+xml": rewrite_html,
                "text/css": rewrite_css}.get(kind)
    if not rewriter:
        return body
    # latin-1 maps every byte to one character, so whatever we don't touch
    # survives unchanged regardless of the page's real charset.
    return rewriter(body.decode("latin-1"), base).encode(
        "latin-1", "xmlcharrefreplace")


def rewrite_cookie(cookie, url):
    """Confine a cookie to its own site's path beneath the proxy."""
    first, *attrs = [part.strip() for part in cookie.split(";")]
    path, kept = "/", []
    for attr in attrs:
        name, _, value = attr.partition("=")
        name = name.lower()
        if name == "path" and value.startswith("/"):
            path = value
        elif name not in ("path", "domain", "secure", "samesite", "partitioned"):
            kept.append(attr)
    parts = urlsplit(url)
    scoped = f"Path={PREFIX}{parts.scheme}://{parts.netloc}{path}"
    return "; ".join([first, scoped, *kept])


# --- Log storage -----------------------------------------------------------

class Log:
    def __init__(self, path):
        path = os.path.abspath(os.path.expanduser(path))
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        # Create it owner-only: it will contain credentials.
        os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
        self.path = path
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        with self.db:
            self.db.execute("""CREATE TABLE IF NOT EXISTS log (
                id INTEGER PRIMARY KEY, time TEXT, client TEXT, method TEXT,
                url TEXT, request_headers TEXT, request_body BLOB,
                status INTEGER, response_headers TEXT, response_body BLOB,
                error TEXT, ms INTEGER)""")

    def add(self, **row):
        names = ", ".join(row)
        marks = ", ".join("?" * len(row))
        with self.lock, self.db:
            self.db.execute(f"INSERT INTO log ({names}) VALUES ({marks})",
                            list(row.values()))

    def recent(self, limit=200):
        with self.lock:
            return self.db.execute(
                "SELECT id, time, method, url, status, error, ms, "
                "length(response_body) AS size "
                "FROM log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()

    def get(self, entry_id):
        with self.lock:
            return self.db.execute(
                "SELECT * FROM log WHERE id = ?", (entry_id,)).fetchone()

    def close(self):
        self.db.close()


# --- Fetching --------------------------------------------------------------

class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Hand redirects to the browser so that each hop is logged."""
    def redirect_request(self, *args):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def fetch(method, url, headers, body):
    """Return (status, headers, body), with any gzip/deflate undone."""
    request = urllib.request.Request(
        url, data=body or None, headers=dict(headers), method=method)
    try:
        response = OPENER.open(request, timeout=TIMEOUT)
    except urllib.error.HTTPError as e:  # any 3xx/4xx/5xx: still a response
        response = e
    with response:
        data = response.read()
        encoding = response.headers.get("Content-Encoding", "").lower()
        if data and encoding in ("gzip", "x-gzip"):
            data = gzip.decompress(data)
        elif data and encoding == "deflate":
            data = zlib.decompress(data)
        elif data and encoding not in ("", "identity"):
            raise ValueError(f"unsupported Content-Encoding: {encoding}")
        return response.status, response.headers.items(), data


# --- Web server ------------------------------------------------------------

STYLE = """
body{font:16px/1.5 system-ui,sans-serif;max-width:1000px;margin:2rem auto;
padding:0 1rem;color:#222} form{display:flex;gap:.5rem}
input{flex:1;min-width:0;font:inherit;padding:.5rem} button{font:inherit;padding:.5rem 1rem}
table{width:100%;border-collapse:collapse;font-size:14px}
td,th{text-align:left;padding:.3rem .6rem;border-bottom:1px solid #ddd;
vertical-align:top} td.url{word-break:break-all}
pre{background:#f4f4f4;padding:1rem;white-space:pre-wrap;
overflow-wrap:anywhere;max-height:30rem;overflow:auto}
"""


def show_body(body):
    if not body:
        return "(empty)"
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return f"({len(body)} bytes of non-UTF-8 data)"
    return html.escape(text)


class Handler(BaseHTTPRequestHandler):
    server_version = "WebProxy"
    timeout = 60

    def handle_request(self):
        if not self.host_allowed():
            return self.page("Forbidden", "<p>Unexpected Host header.</p>", 403)
        if self.path.startswith(PREFIX):
            return self.proxy(self.path[len(PREFIX):])
        if self.command not in ("GET", "HEAD"):
            return self.page("Not found", "", 404)
        parts = urlsplit(self.path)
        entry = re.fullmatch(r"/logs/(\d{1,18})", parts.path)
        if parts.path == "/":
            self.home()
        elif parts.path == "/go":
            self.go(parse_qs(parts.query).get("url", [""])[0].strip())
        elif parts.path == "/logs":
            self.log_list()
        elif entry:
            self.log_entry(int(entry[1]))
        else:
            self.page("Not found", "", 404)

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = \
        handle_request

    def host_allowed(self):
        """On loopback, block DNS rebinding (other sites reading the log)."""
        if self.server.server_address[0] not in LOOPBACK:
            return True
        try:
            return urlsplit("//" + self.headers.get("Host", "")).hostname in LOOPBACK
        except ValueError:
            return False

    # Our own pages

    def page(self, title, content, status=200):
        self.reply(status, [
            ("Content-Type", "text/html; charset=utf-8"),
            ("Content-Security-Policy", OWN_CSP),
            ("X-Frame-Options", "DENY"),
        ], f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width"><title>{title}</title>
<style>{STYLE}</style><h1>{title}</h1>
<p><a href="/">Home</a> | <a href="/logs">Logs</a></p>
{content}</html>""".encode())

    def reply(self, status, headers, body):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, re.sub(r"[\r\n]+", " ", value))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        if status not in (204, 304):
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD" and status not in (204, 304):
            self.wfile.write(body)

    def home(self):
        self.page("Web proxy", """<form action="/go">
<input name="url" aria-label="URL" placeholder="https://example.com" required autofocus>
<button>Go</button></form>
<p>Every request and response, including cookies and passwords, is logged.</p>""")

    def go(self, url):
        if not re.match(r"[a-z][a-z0-9+.-]*://", url, re.I):
            url = "https://" + url
        try:
            parts = urlsplit(url)
            valid = parts.scheme in ("http", "https") and parts.hostname
        except ValueError:
            valid = False
        if not valid:
            return self.page("Invalid URL", "<p>Enter an http or https URL.</p>", 400)
        target = parts._replace(path=parts.path or "/").geturl()
        self.reply(302, [("Location", PREFIX + quote(
            target, safe="%/:=&?~#+!$,;'@()*[]"))], b"")

    def log_list(self):
        rows = "".join(
            f"<tr><td><a href='/logs/{r['id']}'>{r['id']}</a><td>{r['time']}"
            f"<td>{html.escape(r['method'])}<td>{r['status'] or 'error'}"
            f"<td>{r['size'] or 0}<td>{r['ms']}"
            f"<td class=url>{html.escape(r['url'])}</tr>"
            for r in self.server.log.recent())
        self.page("Logs", "<p>Latest 200 entries, newest first.</p><table><tr>"
                  "<th>#<th>Time<th>Method<th>Status<th>Bytes<th>ms<th>URL</tr>"
                  f"{rows}</table>")

    def log_entry(self, entry_id):
        r = self.server.log.get(entry_id)
        if not r:
            return self.page("Not found", "", 404)

        def headers(column):
            return html.escape("\n".join(
                f"{k}: {v}" for k, v in json.loads(r[column] or "[]"))) or "(none)"
        error = f"<p><b>Error:</b> {html.escape(r['error'])}</p>" if r["error"] else ""
        self.page(f"Log entry {r['id']}", f"""
<p>{r['time']} from {html.escape(r['client'])}, {r['ms']} ms</p>{error}
<h2>Request</h2><pre>{html.escape(r['method'])} {html.escape(r['url'])}</pre>
<h3>Headers</h3><pre>{headers('request_headers')}</pre>
<h3>Body</h3><pre>{show_body(r['request_body'])}</pre>
<h2>Response: {r['status'] or 'none'}</h2>
<h3>Headers</h3><pre>{headers('response_headers')}</pre>
<h3>Body</h3><pre>{show_body(r['response_body'])}</pre>""")

    # The proxy

    def proxy(self, url):
        url = quote(url, safe="%/:=&?~#+!$,;'@()*[]|", encoding="latin-1")
        start = time.monotonic()
        headers = [(k, v) for k, v in self.headers.items()
                   if k.lower() not in DROP_REQUEST]
        headers.append(("Accept-Encoding", "identity"))
        entry = dict(
            time=datetime.now().astimezone().isoformat(timespec="seconds"),
            client=self.client_address[0], method=self.command, url=url,
            request_headers=json.dumps(headers))
        try:
            parts = urlsplit(url)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                raise ValueError("only http and https URLs are supported")
            if self.headers.get("Transfer-Encoding"):
                raise ValueError("chunked request bodies are not supported")
            length = int(self.headers.get("Content-Length") or 0)
            if length < 0:
                raise ValueError("invalid Content-Length")
            entry["request_body"] = self.rfile.read(length)
            status, received, body = fetch(
                self.command, url, headers, entry["request_body"])
        except (OSError, http.client.HTTPException, ValueError, EOFError,
                zlib.error) as e:
            entry.update(error=f"{type(e).__name__}: {e}",
                         ms=int((time.monotonic() - start) * 1000))
            self.server.log.add(**entry)
            return self.page("Could not fetch page",
                             f"<p>{html.escape(entry['error'])}</p>", 502)

        # Log what the site really sent, before we rewrite it.
        entry.update(status=status, response_headers=json.dumps(received),
                     response_body=body,
                     ms=int((time.monotonic() - start) * 1000))
        self.server.log.add(**entry)

        out, content_type = [], ""
        for name, value in received:
            lower = name.lower()
            if lower == "location":
                out.append((name, proxied(value, url)))
            elif lower == "set-cookie":
                out.append((name, rewrite_cookie(value, url)))
            elif lower not in DROP_RESPONSE:
                out.append((name, value))
            if lower == "content-type":
                content_type = value
        out.append(("Content-Security-Policy", PROXIED_CSP))
        self.reply(status, out, rewrite_body(body, content_type, url))


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, log):
        self.log = log
        super().__init__(address, Handler)


def main():
    parser = argparse.ArgumentParser(
        description="Simple web proxy that logs all requests and responses.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--log", default="~/.web_proxy/log.sqlite3",
                        help="SQLite log file (default: %(default)s)")
    args = parser.parse_args()
    log = Log(args.log)
    server = Server((args.host, args.port), log)
    if args.host not in LOOPBACK:
        print("WARNING: anyone who can reach this port can use the proxy "
              "and read the log.", file=sys.stderr)
    print(f"Open http://{args.host}:{args.port}  (logging to {log.path})",
          flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        log.close()


if __name__ == "__main__":
    main()
