"""The public web watch: robots.txt as RFC 9309 has it, polite and safe reading, copies inside long pages, and
the watch list on the server. No test speaks to the internet."""
import base64
import gzip
import json
import threading
import time
import urllib.error
import urllib.request

import pytest
from test_central import ADMIN, DIST, LOGK, dbpath  # noqa: F401
from test_leakwatch import synthetic_doc
from test_mail import Clock, http
from test_privacy import POLICY

from leaktrace import webwatch
from leaktrace.central import Central, make_server
from leaktrace.leakwatch import PASSAGE, Index
from leaktrace.webwatch import Known, Later, Refused, Reply, Robots, Visitor, Walk, clean, links, matches, texts

HTML = {"content-type": "text/html; charset=utf-8"}


class FakeWeb:
    """Pages by address: (status, body) or (status, body, headers). Remembers what was asked, and when."""

    def __init__(self, pages):
        self.pages, self.requests, self.asked, self.now = dict(pages), [], [], 0.0

    def __call__(self, url, headers):
        self.requests.append(url)
        self.asked.append((self.now, url, dict(headers)))
        status, body, *more = self.pages.get(url, (404, b""))
        return Reply(status, body.encode() if isinstance(body, str) else body, more[0] if more else {}, "no answer" if not status else "")

    def sleep(self, seconds):
        self.now += seconds

    def visitor(self):
        return Visitor(self, sleep=self.sleep, clock=lambda: self.now)


def page(*body, title="x", head=""):
    return 200, f"<!doctype html><html><head><title>{title}</title>{head}</head><body>{''.join(body)}</body></html>", HTML


def a(*addresses):
    return "".join(f'<a href="{x}">link</a>' for x in addresses)


def walked(web, starts, limit=50, follow=True, known={}):
    return [url for url, reply, _ in Walk(web.visitor(), starts, limit, follow, known) if reply is not None and reply.status == 200]


# --- robots.txt ---
@pytest.mark.parametrize("text, path, allowed", [
    ("User-agent: *\nDisallow: *.gif$\nDisallow: /example/\nAllow: /publications/", "/a/b.gif", False),
    ("User-agent: *\nDisallow: *.gif$", "/a/b.gif?x=1", True),
    ("User-agent: *\nAllow: /example/page/\nDisallow: /example/page/disallowed.gif", "/example/page/disallowed.gif", False),
    ("User-agent: *\nDisallow: /p\nAllow: /p", "/p", True),                          # equally long: allow
    ("User-agent: *\nDisallow: /this/*/exactly", "/this/a/b/exactly/more", False),
    ("User-agent: *\nDisallow: /exact$", "/exact/x", True),
    ("User-agent: *\nDisallow: /", "/robots.txt", True),
    ("User-agent: *\nDisallow:", "/a", True),
    ("Disallow: /", "/a", True),                                                      # a rule outside every group
    ("User-agent: *\nDisallow: /foo/bar/ツ", "/foo/bar/%E3%83%84", False),
    ("User-agent: *\nDisallow: /foo/bar/baz", "/foo/bar/%62%61%7A", False),
    ("User-agent: *\nDisallow: /a # not this", "/a", False),
    ("User-agent: OtherBot\nDisallow: /", "/a", True),
    ("User-agent: OtherBot\nUser-agent: *\nDisallow: /", "/a", False),               # two names, one group
    ("User-agent: *\nDisallow: /\n\nUser-agent: leaktrace-LEAKWATCH/1.0\nDisallow: /own", "/a", True),
    ("User-agent: LeakTrace-LeakWatch\nDisallow: /a\nUser-agent: X\nDisallow: /\nUser-agent: LeakTrace-LeakWatch\nDisallow: /b", "/b", False),
    ("\ufeffuser-agent:*\r\nDISALLOW:/a", "/a", False),
])
def test_robots_txt_is_read_as_the_standard_has_it(text, path, allowed):
    assert Robots.read(text).allows("https://site.example" + path) is allowed


def test_a_robots_txt_made_to_be_slow_is_answered_at_once():
    t = time.monotonic()
    assert Robots.read("User-agent: *\nDisallow: /" + "a*" * 3000 + "b$").allows("https://s.example/" + "a" * 20000)
    assert time.monotonic() - t < 1


def test_disallowed_pages_are_never_asked_for():
    web = FakeWeb({"https://site.example/robots.txt": (200, "User-agent: *\nDisallow: /private/\nDisallow: /*.pdf$"),
                   "https://site.example/pub/1": page("public"), "https://site.example/private/2": page("secret")})
    assert walked(web, ["https://site.example/pub/1", "https://site.example/private/2", "https://site.example/x.pdf"], follow=False) == ["https://site.example/pub/1"]
    assert web.requests == ["https://site.example/robots.txt", "https://site.example/pub/1"]


@pytest.mark.parametrize("robots", [(401, ""), (403, ""), (500, ""), (503, ""), (0, "")])
def test_a_robots_txt_that_cannot_be_read_closes_the_site(robots):
    web = FakeWeb({"https://site.example/robots.txt": robots, "https://site.example/a": page("x")})
    with pytest.raises(Refused, match="robots.txt"):
        web.visitor().get("https://site.example/a")
    assert web.requests == ["https://site.example/robots.txt"]


def test_no_robots_txt_leaves_the_site_open_and_it_is_asked_for_once_a_day():
    web = FakeWeb({"https://site.example/a": page("x")})
    v = web.visitor()
    v.get("https://site.example/a"), v.get("https://site.example/a")
    assert web.requests.count("https://site.example/robots.txt") == 1
    web.now += 86401
    v.get("https://site.example/a")
    assert web.requests.count("https://site.example/robots.txt") == 2


# --- polite and safe ---
def test_requests_to_one_site_keep_their_distance():
    web = FakeWeb({"https://slow.example/robots.txt": (200, "User-agent: *\nCrawl-delay: 7"),
                   **{f"https://{s}.example/{n}": page("x") for s in ("slow", "usual") for n in range(3)}})
    v = web.visitor()
    for s, gap in (("slow", 7), ("usual", 2)):
        for n in range(3):
            v.get(f"https://{s}.example/{n}")
        at = [t for t, url, _ in web.asked if url.startswith(f"https://{s}.")][1:]
        assert [y - x for x, y in zip(at, at[1:])] == [gap, gap]


@pytest.mark.parametrize("status, headers, wait", [(429, {"retry-after": "3600"}, 3600), (503, {}, 600), (429, {"retry-after": "soon"}, 600),
                                                   (429, {"retry-after": "99999999"}, 86400)])
def test_a_site_that_asks_for_a_pause_gets_it(status, headers, wait):
    web = FakeWeb({"https://site.example/": (status, "", headers), "https://site.example/b": page("x")})
    v = web.visitor()
    with pytest.raises(Later):
        v.get("https://site.example/")
    asked = len(web.requests)
    with pytest.raises(Later):
        v.get("https://site.example/b")
    assert len(web.requests) == asked
    web.now += wait
    assert v.get("https://site.example/b")[1].status == 200


@pytest.mark.parametrize("bad", ["http://site.example/a", "https://u:p@site.example/b", "ftp://site.example/", "javascript:alert(1)", "mailto:a@b.example",
                                 "https://", "https://site.example:99999/", "https://[::1/", "https://a..example/", ""])
def test_only_public_https_addresses_are_taken(bad):
    with pytest.raises(Refused):
        clean(bad)


@pytest.mark.parametrize("given, want", [
    ("https://Site.Example", "https://site.example/"), ("https://site.example:443/a b?q=ä#part", "https://site.example/a%20b?q=%C3%A4"),
    ("https://bücher.example/ü", "https://xn--bcher-kva.example/%C3%BC"), ("https://site.example/%7Ea?x=1&y=%20", "https://site.example/%7Ea?x=1&y=%20")])
def test_one_address_has_one_spelling(given, want):
    assert clean(given) == want and clean(want) == want


def test_a_redirect_has_to_pass_the_same_rules():
    web = FakeWeb({"https://a.example/ok": (302, "", {"location": "https://b.example/open"}),
                   "https://a.example/closed": (301, "", {"location": "https://b.example/shut/1"}),
                   "https://a.example/plain": (301, "", {"location": "http://a.example/"}),
                   "https://a.example/round": (302, "", {"location": "/round"}),
                   "https://b.example/robots.txt": (200, "User-agent: *\nDisallow: /shut/"), "https://b.example/open": page("x")})
    v = web.visitor()
    assert v.get("https://a.example/ok")[0] == "https://b.example/open"
    for path in ("closed", "plain", "round"):
        with pytest.raises(Refused):
            v.get("https://a.example/" + path)
    assert "https://b.example/shut/1" not in web.requests


@pytest.mark.parametrize("address, public", [("8.8.8.8", True), ("2606:4700::1111", True), ("127.0.0.1", False), ("10.1.2.3", False), ("192.168.1.1", False),
                                             ("169.254.169.254", False), ("::1", False), ("fe80::1%eth0", False), ("::ffff:10.0.0.1", False), ("100.64.0.1", False), ("64:ff9b::a00:1", False), ("64:ff9b::808:808", True), ("2002:c0a8:101::1", False)])
def test_addresses_inside_a_private_network_are_known(address, public):
    assert webwatch._global(address) is public


@pytest.fixture
def site(tmp_path, monkeypatch):
    """A real https server on this computer, and a fetch that trusts its certificate."""
    import datetime
    import ssl
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key, name = ec.generate_private_key(ec.SECP256R1()), x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False).sign(key, hashes.SHA256()))
    (tmp_path / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

    class Handler(BaseHTTPRequestHandler):
        seen = []

        def log_message(self, *a):
            pass

        def do_GET(self):
            self.seen.append(dict(self.headers))
            if self.path == "/drip":
                for byte in b"HTTP/1.1 200 OK\r\nX-Slow: " + b"a" * 40:
                    self.wfile.write(bytes([byte]))
                    time.sleep(0.2)
                return
            body, more = {"/zip": (gzip.compress(b"hello " * 1000), {"Content-Encoding": "gzip"}), "/bomb": (gzip.compress(bytes(30_000_000)), {"Content-Encoding": "gzip"}),
                          "/br": (b"x", {"Content-Encoding": "br"}), "/short": (b"half", {"Content-Length": "999"}), "/moved": (b"", {"Location": "/zip"}),
                          "/junk": (b"no gzip", {"Content-Encoding": "gzip"})}.get(self.path, (b"plain", {}))
            self.send_response(302 if self.path == "/moved" else 200)
            for k, v in ({"Content-Length": str(len(body))} | more).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(tmp_path / "cert.pem")
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"):
        monkeypatch.delenv(name, raising=False)
    server.url, server.seen, server.cert = f"https://localhost:{server.server_address[1]}", Handler.seen, str(tmp_path / "cert.pem")
    yield server
    server.shutdown()


def test_the_servers_own_network_is_not_read(site):
    got = webwatch.fetch(site.url + "/", {})
    assert (got.status, got.why) == (0, "the address is inside a private network") and site.seen == []


def test_real_answers_are_read_within_limits(site, monkeypatch):
    import ssl
    monkeypatch.setattr(webwatch, "_global", lambda address: True)
    assert webwatch.fetch(site.url + "/", {}).why == "its certificate is not valid"
    trusting = ssl.create_default_context(cafile=site.cert)
    monkeypatch.setattr(webwatch.ssl, "create_default_context", lambda: trusting)
    got = webwatch.fetch(site.url + "/zip", {"If-None-Match": '"x"'})
    assert got.status == 200 and got.body == b"hello " * 1000
    asked = {k.lower(): v for k, v in site.seen[-1].items()}
    assert asked["user-agent"] == "LeakTrace-LeakWatch" and asked["if-none-match"] == '"x"' and "cookie" not in asked
    assert webwatch.fetch(site.url + "/moved", {}).status == 302         # the visitor decides about redirects
    for path in ("/bomb", "/br", "/short", "/junk"):
        got = webwatch.fetch(site.url + path, {})
        assert got.status == 0 and got.why, path


def test_an_answer_that_never_ends_is_cut_off(site, monkeypatch):
    import ssl
    monkeypatch.setattr(webwatch, "_global", lambda address: True)
    trusting = ssl.create_default_context(cafile=site.cert)
    monkeypatch.setattr(webwatch.ssl, "create_default_context", lambda: trusting)
    monkeypatch.setattr(webwatch, "SECONDS", 1)
    t = time.monotonic()
    assert webwatch.fetch(site.url + "/drip", {}).status == 0
    assert time.monotonic() - t < 5


def test_behind_a_company_proxy_inside_names_are_refused(monkeypatch):
    monkeypatch.setattr(webwatch.urllib.request, "getproxies", lambda: {"https": "http://proxy.example:3128"})
    monkeypatch.setattr(webwatch.urllib.request, "proxy_bypass", lambda host: False)
    for host in ("intranet", "files.internal", "10.0.0.7", "[::1]", "localhost"):
        assert webwatch.fetch(f"https://{host}/", {}).why == "the address is inside a private network", host


# --- links ---
def test_links_of_a_page():
    reply = Reply(200, ("""<!DOCTYPE html><html><head><base href="/docs/"><script>var x = '<a href="/script">';</script></head><body>
        <!-- <a href="/comment">no</a> --><A HREF='one?a=1&amp;b=2#top'>1</A><a href=/two>2</a><a rel="nofollow ugc" href="/three">3</a>
        <iframe src="https://other.example/frame"></iframe><a href="style.css">c</a><a href="mailto:x@y.example">m</a><a>none</a>
        <a class="x" href="leak.PDF">f</a><a href="/two">again</a></body></html>""").encode(), HTML)
    assert links("https://site.example/start", reply) == [
        "https://site.example/docs/one?a=1&b=2", "https://site.example/two", "https://other.example/frame", "https://site.example/docs/leak.PDF"]
    assert links("https://s.example/", Reply(200, page(a("/x"), head='<meta name="ROBOTS" content="noindex, NoFollow">')[1].encode(), HTML)) == []


def test_sitemaps_and_feeds_give_the_newest_first():
    def url(n, day):
        return f"<url><loc>https://s.example/{n}</loc><lastmod>2026-12-{day}</lastmod></url>"
    head = '<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
    assert links("https://s.example/sitemap.xml", Reply(200, (head + url("old", "01") + url("new", "20") + "</urlset>").encode())) == [
        "https://s.example/new", "https://s.example/old"]
    rss = "<rss><channel><item><link>https://s.example/post?a=1&amp;b=2</link><enclosure url='https://s.example/f.pdf'/></item></channel></rss>"
    assert links("https://s.example/feed", Reply(200, rss.encode())) == ["https://s.example/post?a=1&b=2", "https://s.example/f.pdf"]


def test_a_hostile_page_does_not_hold_up_the_server():
    t = time.monotonic()
    for body in ("<a " * 300_000, "<!--" * 300_000, "<a href='" * 200_000, "<" * 900_000, "<html><td>" * 90_000, "<a " + "a" * 900_000 + ">",
                 "<urlset><loc>" + " " * 900_000, "<rss>" + "<link " * 90_000, "<a " + "a=" * 90_000 + ">"):
        reply = Reply(200, body.encode(), HTML)
        links("https://s.example/", reply), texts(reply)
    assert time.monotonic() - t < 20


# --- the order of a visit ---
def test_a_site_is_walked_on_its_own_links_only():
    web = FakeWeb({"https://site.example/": page(a("/1", "https://other.example/x", "/2")), "https://site.example/1": page(a("/3")),
                   "https://site.example/2": page(a("/")), "https://site.example/3": page("end"), "https://other.example/x": page("x")})
    assert walked(web, ["https://site.example/"]) == ["https://site.example/", "https://site.example/1", "https://site.example/2", "https://site.example/3"]
    assert not any("other.example" in u for u in web.requests)


def test_a_start_that_moves_to_www_is_followed_there():
    web = FakeWeb({"https://site.example/": (301, "", {"location": "https://www.site.example/"}), "https://www.site.example/": page(a("/1")),
                   "https://www.site.example/1": page("x")})
    assert walked(web, ["https://site.example/"]) == ["https://www.site.example/", "https://www.site.example/1"]


def test_pages_nobody_links_to_come_from_the_sitemap():
    web = FakeWeb({"https://site.example/robots.txt": (200, "User-agent: *\nAllow: /\nSitemap: https://site.example/maps.xml"),
                   "https://site.example/maps.xml": (200, "<sitemapindex><sitemap><loc>https://site.example/m1.xml.gz</loc></sitemap></sitemapindex>"),
                   "https://site.example/m1.xml.gz": (200, gzip.compress(b"<urlset><url><loc>https://site.example/hidden</loc></url></urlset>")),
                   "https://site.example/": page("start"), "https://site.example/hidden": page("x")})
    assert walked(web, ["https://site.example/"]) == ["https://site.example/", "https://site.example/hidden"]


def test_a_visit_reads_copies_first_then_new_pages_then_the_oldest():
    names = ("start", "copy", "old", "older", "new")
    web = FakeWeb({f"https://site.example/{n}": page("x") for n in names} | {"https://site.example/start": page(a("/old", "/older", "/new"))})
    known = {"https://site.example/copy": Known(50, {"D": 1}), "https://site.example/old": Known(20), "https://site.example/older": Known(10),
             "https://site.example/start": Known(60)}
    got = [u.rsplit("/", 1)[1] for u in walked(web, ["https://site.example/start"], known=known)]
    assert got == ["copy", "start", "new", "older", "old"]
    assert len(walked(web, ["https://site.example/start"], 2, known=known)) == 2


def test_a_visit_ends_when_the_site_asks_for_a_pause():
    web = FakeWeb({"https://site.example/": page(a("/1", "/2")), "https://site.example/1": (429, ""), "https://site.example/2": page("x")})
    walk = Walk(web.visitor(), ["https://site.example/"], 10, True)
    assert [u for u, *_ in walk] == ["https://site.example/", "https://site.example/1"]
    assert "later" in walk.stopped and walk.left() == ["https://site.example/2"]


# --- finding the copy ---
@pytest.fixture(scope="module")
def index():
    ix = Index()
    ix.register("DOC-A", synthetic_doc(1))
    ix.register("DOC-B", synthetic_doc(2, 5000))
    return ix


def test_a_passage_inside_a_long_page_is_found(index):
    long = synthetic_doc(7, 3000) + synthetic_doc(1)[200:1400] + synthetic_doc(8, 3000)
    assert index.match(long) == []
    [m] = index.match_inside(long)
    assert m.doc_id == "DOC-A" and m.passage and m.containment > 0.9


def test_a_whole_copy_is_reported_as_one_and_first(index):
    got = index.match_inside(synthetic_doc(1) + synthetic_doc(2, 5000)[:1500])
    assert [(m.doc_id, m.passage) for m in got] == [("DOC-A", False), ("DOC-B", True)]


def test_short_or_scattered_likeness_is_not_a_copy(index):
    doc = synthetic_doc(1)
    assert index.match_inside(synthetic_doc(7, 3000) + doc[:250] + synthetic_doc(8, 3000)) == []           # a sentence or two
    mixed = " ".join(doc[i:i + 60] + synthetic_doc(100 + i, 30) for i in range(0, len(doc), 60))
    assert index.match_inside(mixed) == []
    assert PASSAGE == 200


def test_text_is_read_in_the_alphabet_of_the_page(index):
    text = "секретный план закупок на следующий год и список поставщиков " * 12
    ix = Index()
    ix.register("RU", text)
    body = f"<html><head><meta charset='windows-1251'></head><body>{text}</body></html>".encode("cp1251")
    assert set(matches(ix, Reply(200, body, {"content-type": "text/html"}))[0]) == {"RU"}
    assert set(matches(ix, Reply(200, text.encode("cp1251"), {"content-type": "text/plain; charset=windows-1251"}))[0]) == {"RU"}
    assert texts(Reply(200, b"<p>hello</p>", {"content-type": "text/html; charset=no-such-thing"}))[0][0][0].strip() == "hello"


def test_a_page_built_with_javascript_says_so():
    got, why = texts(Reply(200, page('<div id="app"></div><script>render("text")</script>', title="")[1].encode(), HTML))
    assert got == [] and "JavaScript" in why


def test_files_are_opened_in_a_process_of_their_own(index, tmp_path):
    import io
    import zipfile

    from test_extract import FILES
    report = Index()
    from leaktrace.extract import text_of
    report.register("REPORT", text_of(FILES["report.docx"]))
    got, why = matches(report, Reply(200, FILES["report.pdf"], {"content-type": "application/pdf"}))
    assert set(got) == {"REPORT"} and not why
    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w") as z:
        z.writestr("inner/report.pdf", FILES["report.pdf"])
        z.writestr("other.bin", b"\0\1\2")
    got, why = matches(report, Reply(200, packed.getvalue(), {"content-type": "application/zip"}))
    assert set(got) == {"REPORT"} and "1 of the 2 parts" in why
    got, why = matches(report, Reply(200, b"%PDF-1.7 broken", {"content-type": "text/html"}))
    assert got == {} and why


def test_a_reader_that_breaks_or_hangs_is_ended(monkeypatch):
    import subprocess

    def hangs(*args, **more):
        raise subprocess.TimeoutExpired("read", 1)
    monkeypatch.setattr(webwatch.subprocess, "run", hangs)
    got, why = texts(Reply(200, b"PK\3\4xxxx", {}))
    assert got == [] and "could not be read" in why


# --- the web search ---
def test_the_search_sends_the_words_and_only_them():
    sent = []

    def post(url, body, headers):
        sent.append((url, json.loads(body), headers))
        return json.dumps({"success": True, "data": {"web": [{"url": "https://a.example/1", "title": "t"}, {"url": "http://b.example/"}]}}).encode()
    assert webwatch.search("Project Falcon budget", 20, "fc-key", post) == ["https://a.example/1"]
    assert sent == [("https://api.firecrawl.dev/v2/search", {"query": "Project Falcon budget", "limit": 20, "sources": ["web"]}, {"Authorization": "Bearer fc-key"})]


def test_a_search_that_fails_does_not_show_the_key():
    def post(url, body, headers):
        raise urllib.error.HTTPError(url + "?key=fc-key", 402, "fc-key", {}, None)
    with pytest.raises(Refused) as e:
        webwatch.search("words", 5, "fc-key", post)
    assert "402" in str(e.value) and "fc-key" not in str(e.value)


# --- the list on the server ---
@pytest.fixture
def c(dbpath):  # noqa: F811
    c = Central(dbpath, clock=Clock(), distributor=DIST, log_signer=LOGK, master_key=b"m" * 32)
    c.set_policy(POLICY)
    c.register_document("DOC-A", "Plan", synthetic_doc(1))
    return c


def events(c, prefix=("web.", "finding.", "hint.")):
    return [(k, json.loads(d)) for k, d in c.db.q("SELECT kind, detail FROM events ORDER BY idx") if k.startswith(prefix)]


SITE = {"kind": "site", "address": "https://forum.example/", "terms_checked": True}


def test_a_copy_on_a_site_is_logged_once_kept_and_followed_until_it_is_gone(c):
    leak = page("<nav>" + synthetic_doc(7, 2000) + "</nav>", synthetic_doc(1)[:1500], a("/"))
    web = FakeWeb({"https://forum.example/": page(a("/thread", "/other")), "https://forum.example/thread": leak, "https://forum.example/other": page(synthetic_doc(9))})
    w = webwatch.add(c, SITE)
    v = web.visitor()
    out = webwatch.visit(c, w, v)
    assert (out["read"], out["found"], out["gone"]) == (3, 1, 0)
    kind, detail = events(c)[-1]
    assert kind == "finding.public" and detail["source"] == "https://forum.example/thread" and detail["passage"] is True
    [found] = webwatch.report(c)["found"]
    entry = found["found"][0]["log_index"]
    assert found["found"][0]["doc_id"] == "DOC-A"
    kept = webwatch.copy(c, entry, None)
    assert base64.b64decode(kept["content_b64"]).decode() == leak[1] and kept["sha384"] == detail["sha384"] and kept["filename"] == f"found-{entry}-thread.html"
    assert leak[1][:400].encode() not in bytes(c.db.q("SELECT ciphertext FROM web_copies")[0][0])

    web.pages["https://forum.example/thread"] = page(leak[1], "seen 2 times")                 # changed around the copy: not a new finding
    assert webwatch.visit(c, w, v)["found"] == 0
    web.pages["https://forum.example/thread"] = (500, "")                                     # a fault says nothing
    assert webwatch.visit(c, w, v)["gone"] == 0 and webwatch.report(c)["found"]
    web.pages["https://forum.example/thread"] = (404, "")
    assert webwatch.visit(c, w, v)["gone"] == 1 and webwatch.report(c)["found"] == []
    assert events(c)[-1] == ("web.gone", {"source": "https://forum.example/thread", "finding": entry, "answer": 404})
    web.pages["https://forum.example/thread"] = leak                                          # it is back: that is news
    assert webwatch.visit(c, w, v)["found"] == 1
    assert c.verify_log()


def test_a_big_site_is_covered_over_several_visits(c):
    web = FakeWeb({"https://forum.example/": page(a(*(f"/{n}" for n in range(9))))} | {f"https://forum.example/{n}": page("x") for n in range(9)})
    w = webwatch.add(c, SITE | {"pages": 4})
    v = web.visitor()
    for _ in range(4):
        webwatch.visit(c, w, v)
        c.clock.now += 86400
    assert {f"https://forum.example/{n}" for n in range(9)} <= set(web.requests)
    [row] = webwatch.report(c)["watches"]
    assert (row["known"], row["waiting"]) == (10, 0)


def test_files_that_did_not_change_are_not_sent_again_until_there_is_a_new_document(c):
    text = {"content-type": "text/plain", "etag": '"v1"'}
    web = FakeWeb({"https://files.example/a.txt": (200, synthetic_doc(5), text)})
    w = webwatch.add(c, {"kind": "page", "address": "files.example/a.txt", "terms_checked": True})
    v = web.visitor()
    webwatch.visit(c, w, v)
    web.pages["https://files.example/a.txt"] = (304, b"", {})
    assert webwatch.visit(c, w, v)["read"] == 1 and web.asked[-1][2] == {"If-None-Match": '"v1"'}
    c.register_document("DOC-E", "Later", synthetic_doc(5))
    web.pages["https://files.example/a.txt"] = (200, synthetic_doc(5), text)
    assert webwatch.visit(c, w, v)["found"] == 1 and web.asked[-1][2] == {}


def test_the_result_says_why_pages_were_not_read(c):
    web = FakeWeb({"https://forum.example/robots.txt": (200, "User-agent: *\nDisallow: /in"),
                   "https://forum.example/": page(a("/in/1", "/in/2", "/app")), "https://forum.example/app": page("<div></div>", title="")})
    out = webwatch.visit(c, webwatch.add(c, SITE), web.visitor())
    assert (out["read"], out["not_read"]) == (1, 3) and out["why"]["robots.txt does not allow it"] == 2 and any("JavaScript" in w for w in out["why"])


@pytest.mark.parametrize("bad", [{"kind": "crawl"}, {"address": "http://forum.example/"}, {"address": ""}, {"address": "https://a:b@forum.example/"}, {"pages": 0}, {"pages": 501},
                                 {"hours": 721}, {"terms_checked": False}, {"terms_checked": "yes"}, {"kind": "search", "address": "Project Falcon"}])
def test_the_list_takes_only_what_the_rules_allow(c, bad):
    with pytest.raises(ValueError):
        webwatch.add(c, SITE | bad)
    assert webwatch.report(c)["watches"] == []


def test_adding_twice_is_refused_and_removing_is_logged(c):
    w = webwatch.add(c, SITE)
    with pytest.raises(ValueError, match="already"):
        webwatch.add(c, SITE)
    webwatch.visit(c, w, FakeWeb({"https://forum.example/": page("x")}).visitor())
    webwatch.remove(c, w)
    assert [k for k, _ in events(c)] == ["web.added", "web.removed"] and webwatch.report(c)["watches"] == []
    assert events(c)[0][1]["terms_checked"] is True
    with pytest.raises(ValueError):
        webwatch.remove(c, w)


def test_search_results_are_read_one_by_one_under_the_rules(c):
    c.web_key = "fc-key"
    web = FakeWeb({"https://paste.example/1": (200, synthetic_doc(1)), "https://shut.example/robots.txt": (200, "User-agent: *\nDisallow: /"),
                   "https://paste.example/linked": page("x")})

    def post(url, body, headers):
        return json.dumps({"data": {"web": [{"url": "https://shut.example/2"}, {"url": "https://paste.example/1"}]}}).encode()
    w = webwatch.add(c, {"kind": "search", "address": "Project  Falcon"})
    out = webwatch.visit(c, w, web.visitor(), post)
    assert (out["read"], out["not_read"], out["found"]) == (1, 1, 1) and "https://shut.example/2" not in web.requests
    assert webwatch.visit(c, w, web.visitor(), lambda *a: b"{}")["why"]          # no answer: said, and nothing is lost
    assert webwatch.report(c)["found"]


def test_what_is_due_is_visited_by_itself(c):
    web, w = FakeWeb({"https://forum.example/": page(synthetic_doc(1))}), webwatch.add(c, SITE | {"hours": 24})
    assert [i for i, _ in webwatch.due(c)] == [w]
    webwatch.keep(c, web.visitor(), every=0.05)
    end = threading.Event()
    for _ in range(200):
        if webwatch.report(c)["watches"][0]["result"] and not c.web_running:
            break
        end.wait(0.05)
    assert webwatch.report(c)["found"] and webwatch.due(c) == []
    asked = len(web.requests)
    webwatch.check_now(c, w)
    for _ in range(200):
        if len(web.requests) > asked:
            break
        end.wait(0.05)
    assert len(web.requests) > asked


def test_a_kept_page_goes_with_its_finding(c):
    webwatch.visit(c, webwatch.add(c, SITE), FakeWeb({"https://forum.example/": page(synthetic_doc(1))}).visitor())
    assert c.db.q("SELECT COUNT(*) FROM web_copies") == [(1,)]
    c.clock.now += 86400 * 400
    c.purge()
    assert c.db.q("SELECT COUNT(*) FROM web_copies") == [(0,)] and c.verify_log()


def test_who_may_see_and_change_the_list(c):
    s = make_server(c, ADMIN)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{s.server_address[1]}"
    soc, person = c.create_account("Sam", "soc"), c.create_account("Pia", "finance")
    tokens = {who: c.issue_user_token(i) for who, i in (("soc", soc), ("person", person))}
    for who in (soc, person):
        c.answer_notice(who, None, c.notice(who, None)["notice"]["version"] if "notice" in c.notice(who, None) else c.notice(who, None)["version"], "agreed")
    status, got = http(url, ADMIN, "POST", "/web", SITE)
    assert status == 200
    webwatch.visit(c, got["id"], FakeWeb({"https://forum.example/": page(synthetic_doc(1))}).visitor())
    for token, want in ((ADMIN, 200), (tokens["soc"], 200), (tokens["person"], 403), ("nobody", 401)):
        assert http(url, token, "GET", "/web")[0] == want
    entry = http(url, ADMIN, "GET", "/web")[1]["found"][0]["found"][0]["log_index"]
    assert http(url, tokens["person"], "GET", f"/web/copies/{entry}")[0] == 403
    assert http(url, tokens["soc"], "GET", f"/web/copies/{entry}")[1]["source"] == "https://forum.example/"
    assert c.timeline(soc)[-1]["kind"] == "web.copy_opened"
    assert http(url, tokens["soc"], "POST", "/web", SITE)[0] == 403
    assert http(url, tokens["soc"], "POST", f"/web/{got['id']}/remove", {})[0] == 403
    assert http(url, ADMIN, "GET", "/web/copies/99999")[0] == 400
    assert http(url, ADMIN, "POST", f"/web/{got['id']}/check", {})[1] == {"done": True}
    assert http(url, ADMIN, "POST", f"/web/{got['id']}/remove", {})[1] == {"done": True}
    s.shutdown()


def test_a_handed_in_page_with_a_passage_is_recognised(c):
    assert c.reported_copy(None, page(synthetic_doc(7, 3000), synthetic_doc(1)[:1500])[1].encode(), "forum")[0] == ["DOC-A"]


def test_the_command_line_reports_the_same(c):
    s = make_server(c, ADMIN)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{s.server_address[1]}"

    def call(method, path, body):
        return http(url, ADMIN, method, path, body)[1]
    web = FakeWeb({"https://paste.example/1": page(a("/2")), "https://paste.example/2": (200, synthetic_doc(1)), "https://files.example/x": page(synthetic_doc(9))})
    sent, why = webwatch.scan_to_server(["https://paste.example/1", "http://plain.example/", "https://files.example/x"], web.visitor(), call, 1766300000)
    assert sent == [] and list(why) == ["http://plain.example/"]
    sent, _ = webwatch.scan_to_server(["https://paste.example/1"], web.visitor(), call, 1766300000, 10)
    assert [f["source"] for f in sent] == ["https://paste.example/2"] and events(c)[-1][0] == "finding.public"
    s.shutdown()


def test_a_rewrite_on_a_page_is_a_hint_until_it_becomes_a_copy(c):
    from test_reworded import PLAN, REWRITE
    c.register_document("PLAN", "Plan", PLAN)
    web = FakeWeb({"https://forum.example/": page(a("/thread")), "https://forum.example/thread": page(synthetic_doc(9)[:900], REWRITE)})
    w, v = webwatch.add(c, SITE), web.visitor()
    assert webwatch.visit(c, w, v)["found"] == 1 and webwatch.visit(c, w, v)["found"] == 0        # said once
    kind, detail = events(c)[-1]
    assert kind == "hint.reworded" and detail["share"] >= 0.25 and "containment" not in detail and "reported_by" not in detail
    [found] = webwatch.report(c)["found"]
    assert found["found"][0]["reworded"] is True and webwatch.copy(c, found["found"][0]["log_index"], None)["content_b64"]
    web.pages["https://forum.example/thread"] = page(PLAN)
    assert webwatch.visit(c, w, v)["found"] == 1 and events(c)[-1][0] == "finding.public"
    assert webwatch.report(c)["found"][0]["found"][0]["reworded"] is False
    web.pages["https://forum.example/thread"] = page(REWRITE)                                     # the copy went, a hint stays with its finding
    assert webwatch.visit(c, w, v)["found"] == 0
    web.pages["https://forum.example/thread"] = (404, "")
    assert webwatch.visit(c, w, v)["gone"] == 1 and events(c)[-1][0] == "web.gone"
