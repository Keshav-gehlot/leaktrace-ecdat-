"""The public web watch of LeakWatch: read public pages on a schedule and look for copies of protected documents.

The administrator lists what to watch: one page, a site (its links and its sitemap are followed, on
that site only) or words for a web search. The server then reads those pages by itself and compares
them with the fingerprints (leakwatch.py). A copy found is an entry in the log and an alert, once per
page and document; the page as it was is kept encrypted, because the site can take it down.

Rules, all enforced here (docs/paper/LEGAL_NOTES.md section 2.1):
- public https pages only: no sign-in, no cookies, no forms, nothing behind a password;
- robots.txt as RFC 9309 has it, with the longest rule and with * and $. A robots.txt that cannot be
  read means "stay out". Here that includes 401 and 403, where the RFC would let a crawler in;
- one request at a time per site, with a pause (GAP, or the site's own Crawl-delay if that is longer),
  and a stop when the site answers 429 or 503;
- the crawler says who it is and never pretends to be a browser;
- it never connects to an address inside a private network, whatever a name or a redirect says.

Not read: pages that build their text with JavaScript, pages behind a sign-in, and private groups.

    LEAKTRACE_FIRECRAWL_KEY   API key of Firecrawl, only for the web search. Firecrawl sees the words
                              the administrator typed, never a document. The pages it names are read
                              from here, under the rules above.
"""

from __future__ import annotations

import base64
import codecs
import hashlib
import heapq
import html
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import zlib
from collections.abc import Callable, Iterable, Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path, PurePosixPath
from urllib.parse import quote, unquote, urljoin, urlsplit

from . import ocr as pictures
from . import reworded
from .extract import Unreadable, is_plain, tags, text_of
from .leakwatch import Index, Match

USER_AGENT = "LeakTrace-LeakWatch"
GAP = 2.0                     # seconds between two requests to one site
REDIRECTS = 5
SECONDS = 60                  # for one page, and again for reading one file
MAX_BYTES = 24 * 1024 * 1024
ROBOTS_BYTES = 512 * 1024     # RFC 9309 section 2.5 asks for 500 KiB or more
DAY = 86400
VISIT = 2 * 3600              # seconds one visit may take
PAGES, HOURS = 500, 720       # the most an administrator can ask for
WAITING = 5000                # addresses kept for the next visits
SITEMAPS = 5
KINDS = ("page", "site", "search")
FIRECRAWL = "https://api.firecrawl.dev/v2/search"
PICTURES = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tif", ".tiff"}
NOT_TEXT = {".css", ".js", ".mjs", ".map", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".m4a", ".m4v",
            ".webm", ".ogg", ".wav", ".avi", ".mov", ".mkv", ".exe", ".msi", ".dmg", ".pkg", ".apk", ".deb", ".rpm", ".iso", ".jar"}


class Refused(ValueError):
    """This page is not read; the message says why."""


class Later(Refused):
    """The site asked to come back later."""


@dataclass(frozen=True)
class Reply:
    status: int                      # 0: no answer that could be used
    body: bytes = b""
    headers: Mapping[str, str] = field(default_factory=dict)      # names in lower case
    why: str = ""


Fetch = Callable[[str, Mapping[str, str]], Reply]


# --- addresses ---------------------------------------------------------------------------
def clean(url: str, base: str = "") -> str:
    """The address as it is asked for and compared: https, no fragment. Refused says what is wrong with it."""
    try:
        u = urlsplit(urljoin(base, url.strip()))
        host, port = (u.hostname or "").rstrip("."), u.port
        if ":" not in host:
            host = host.encode("idna").decode()
    except ValueError as e:         # UnicodeError is one too
        raise Refused("not a web address") from e
    if u.scheme != "https" or not host:
        raise Refused("only addresses that start with https:// are read")
    if u.username is not None or u.password is not None:
        raise Refused("an address with a sign-in in it is never used")
    host = f"[{host}]" if ":" in host else host.lower()
    path, query = quote(u.path or "/", safe="/%:@!$&'()*+,;=~"), quote(u.query, safe="/%:@!$&'()*+,;=~?")
    return f"https://{host}{'' if port in (None, 443) else f':{port}'}{path}{'?' + query if query else ''}"


def _site(url: str) -> str:
    return urlsplit(url).netloc


def _worth_it(url: str) -> bool:
    end = PurePosixPath(unquote(urlsplit(url).path)).suffix.lower()
    return end not in NOT_TEXT and (end not in PICTURES or bool(pictures.program()))


# --- fetching ----------------------------------------------------------------------------
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def _global(address: str) -> bool:
    a = ipaddress.ip_address(address.partition("%")[0])
    if a.version == 6:        # an IPv4 address can be inside: then that one counts
        a = a.ipv4_mapped or a.sixtofour or (ipaddress.IPv4Address(int(a) & 0xFFFFFFFF) if a in _NAT64 else a)
    return a.is_global


class _Direct(http.client.HTTPSConnection):
    """Looks at the address it really reached before it says anything, so no name and no redirect leads
    into the server's own network."""

    def connect(self) -> None:
        self.sock = socket.create_connection((self.host, self.port), self.timeout)
        if not _global(self.sock.getpeername()[0]):
            self.sock.close()
            raise Refused("the address is inside a private network")
        self.sock = self.tls.wrap_socket(self.sock, server_hostname=self.host)


def _connection(host: str, port: int) -> http.client.HTTPSConnection:
    proxy = urllib.request.getproxies().get("https")
    if not proxy or urllib.request.proxy_bypass(host):
        c = _Direct(host, port, timeout=20)
        c.tls = ssl.create_default_context()
        return c
    # behind a company proxy the name is looked up there; what can be seen from here is refused here
    try:
        inside = not _global(host)
    except ValueError:
        inside = "." not in host or host.endswith((".local", ".localhost", ".internal", ".lan", ".home.arpa"))
        try:
            inside = inside or any(not _global(a[4][0]) for a in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
        except OSError:
            pass
    if inside:
        raise Refused("the address is inside a private network")
    p = urlsplit(proxy if "//" in proxy else "//" + proxy)
    c = http.client.HTTPSConnection(p.hostname or "", p.port or 80, timeout=20, context=ssl.create_default_context())
    login = f"{unquote(p.username)}:{unquote(p.password or '')}" if p.username else ""
    c.set_tunnel(host, port, {"Proxy-Authorization": "Basic " + base64.b64encode(login.encode()).decode()} if login else {})
    return c


def fetch(url: str, headers: Mapping[str, str]) -> Reply:
    """One GET, without following a redirect. Limited in size and time; never raises for what a site does."""
    u, end = urlsplit(url), time.monotonic() + SECONDS
    c = stop = None
    try:
        c = _connection(u.hostname or "", u.port or 443)
        c.connect()
        stop = threading.Timer(SECONDS, _cut, (c.sock,))       # a site can send one byte at a time for hours
        stop.daemon = True
        stop.start()
        c.request("GET", (u.path or "/") + ("?" + u.query if u.query else ""),
                  headers={"User-Agent": USER_AGENT, "Accept": "*/*", "Accept-Encoding": "gzip", **headers})
        r, body = c.getresponse(), bytearray()
        while part := r.read1(65536):
            body += part
            if len(body) > MAX_BYTES:
                return Reply(0, why="larger than 24 MB")
            if time.monotonic() > end:
                return Reply(0, why="the site was too slow")
        if r.length:
            return Reply(0, why="the answer was cut off")
        given = {k.lower(): v for k, v in r.getheaders()}
        packed = given.get("content-encoding", "").strip().lower()
        if packed in ("gzip", "x-gzip"):
            body = bytearray(_unpacked(bytes(body)))
        elif packed not in ("", "identity"):
            return Reply(0, why="packed in a way that was not asked for")
        return Reply(r.status, bytes(body), given)
    except Refused as e:
        return Reply(0, why=str(e))
    except ssl.SSLCertVerificationError:
        return Reply(0, why="its certificate is not valid")
    except (OSError, http.client.HTTPException, ValueError, zlib.error) as e:
        return Reply(0, why=f"no answer ({type(e).__name__})")
    finally:
        if stop:
            stop.cancel()
        if c:
            c.close()


def _cut(sock: socket.socket) -> None:
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def _unpacked(data: bytes) -> bytes:
    out = zlib.decompressobj(31).decompress(data, MAX_BYTES + 1)
    if len(out) > MAX_BYTES:
        raise ValueError("larger than 24 MB when unpacked")
    return out


# --- robots.txt (RFC 9309) ---------------------------------------------------------------
_PLAIN = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")


def _same(path: str) -> str:
    """One spelling for each path, so that %61 and a are compared as the same (section 2.2.2)."""
    def one(m: re.Match) -> str:
        c = chr(int(m[1], 16))
        return c if c in _PLAIN else m[0].upper()
    return re.sub(r"%([0-9a-fA-F]{2})", one, quote(path, safe="/%:@!$&'()*+,;=~?"))


def _fits(rule: str, path: str) -> bool:
    end = rule.endswith("$")
    first, *rest = (rule[:-1] if end else rule).split("*")
    if not path.startswith(first):
        return False
    if end and not rest:
        return path == first
    at = len(first)
    for n, part in enumerate(rest, 1):
        if end and n == len(rest):
            return path.endswith(part) and len(path) - len(part) >= at
        at = path.find(part, at)
        if at < 0:
            return False
        at += len(part)
    return True


@dataclass
class Robots:
    """What one site's robots.txt says to this crawler."""
    rules: list[tuple[str, bool]] = field(default_factory=list)
    delay: float = 0.0
    sitemaps: list[str] = field(default_factory=list)
    closed: str = ""          # why nothing on the site is read
    until: float = 0.0

    @classmethod
    def read(cls, text: str) -> Robots:
        groups: dict[str, list[tuple[str, str]]] = {}
        names: list[str] = []
        naming, sitemaps = False, []
        for line in text.lstrip("\ufeff").splitlines():
            key, colon, value = line.partition("#")[0].partition(":")
            key, value = key.strip().lower(), value.strip()
            if not colon:
                continue
            if key == "sitemap":
                sitemaps.append(value)
            elif key == "user-agent":
                names, naming = names if naming else [], True
                names.append("*" if value.startswith("*") else re.match(r"[\w-]*", value)[0].lower())
                groups.setdefault(names[-1], [])
            elif key in ("allow", "disallow", "crawl-delay"):
                naming = naming and key == "crawl-delay"
                for n in names:
                    groups[n].append((key, value))
        mine = groups.get(USER_AGENT.lower(), groups.get("*", []))
        delays = [float(v) for k, v in mine if k == "crawl-delay" and re.fullmatch(r"\d{1,5}(\.\d+)?", v)]
        return cls([(_same(v), k == "allow") for k, v in mine if k != "crawl-delay" and v], max(delays, default=0.0), sitemaps)

    def allows(self, url: str) -> bool:
        u = urlsplit(url)
        path = _same((u.path or "/") + ("?" + u.query if u.query else ""))
        if path == "/robots.txt":
            return True
        return max(((len(rule), allow) for rule, allow in self.rules if _fits(rule, path)), default=(0, True))[1]


# --- one visitor for all sites -----------------------------------------------------------
class Visitor:
    """Asks for pages under the rules of this module. Safe to use from several threads."""

    def __init__(self, fetch: Fetch = fetch, gap: float = GAP, sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.fetch, self.gap, self.sleep, self.clock = fetch, gap, sleep, clock
        self._robots: dict[str, Robots] = {}
        self._turn: dict[str, threading.Lock] = {}
        self._next: dict[str, float] = {}

    def _ask(self, url: str, headers: Mapping[str, str], gap: float) -> Reply:
        site = _site(url)
        with self._turn.setdefault(site, threading.Lock()):
            wait = self._next.get(site, 0.0) - self.clock()
            if wait > 300:           # do not hold a worker for that long: the next visit goes on
                raise Later("the site asked to come back later")
            if wait > 0:
                self.sleep(wait)
            reply = self.fetch(url, headers)
            self._next[site] = self.clock() + gap
            if reply.status in (429, 503):
                self._next[site] = self.clock() + _pause(reply.headers.get("retry-after", ""))
                raise Later("the site asked to come back later")
        return reply

    def robots(self, url: str) -> Robots:
        site = _site(url)
        kept = self._robots.get(site)
        if kept and self.clock() < kept.until:
            return kept
        at, reply = f"https://{site}/robots.txt", Reply(0)
        try:
            for _ in range(REDIRECTS + 1):
                reply = self._ask(at, {}, self.gap)
                if not _moved(reply):
                    break
                at = clean(reply.headers["location"], at)
            else:
                reply = Reply(0, why="too many redirects")
        except Refused as e:
            reply = Reply(0, why=str(e))
        if reply.status == 200:
            got, keep = Robots.read(reply.body[:ROBOTS_BYTES].decode("utf-8", "replace")), DAY
        elif reply.status in (401, 403):
            got, keep = Robots(closed="its robots.txt is not open to us"), DAY
        elif 400 <= reply.status < 500:
            got, keep = Robots(), DAY
        else:
            got, keep = Robots(closed=f"its robots.txt could not be read: {reply.why or f'answer {reply.status}'}"), 600
        got.until = self.clock() + keep
        self._robots[site] = got
        return got

    def get(self, url: str, headers: Mapping[str, str] = {}) -> tuple[str, Reply]:
        """The page and the address it came from in the end. Each step of a redirect has to pass the same rules."""
        for _ in range(REDIRECTS + 1):
            robots = self.robots(url)
            if robots.closed:
                raise Refused(robots.closed)
            if not robots.allows(url):
                raise Refused("robots.txt does not allow it")
            reply = self._ask(url, headers, max(self.gap, robots.delay))
            if not _moved(reply):
                return url, reply
            url, headers = clean(reply.headers["location"], url), {}
        raise Refused("too many redirects")


def _moved(reply: Reply) -> bool:
    return reply.status in (301, 302, 303, 307, 308) and bool(reply.headers.get("location"))


def _pause(retry_after: str) -> float:
    """Seconds to stay away: what the site says, at least ten minutes and at most a day."""
    try:
        seconds = float(retry_after) if retry_after.strip().isdigit() else (
            parsedate_to_datetime(retry_after) - datetime.now(timezone.utc)).total_seconds()
    except (TypeError, ValueError):
        seconds = 0
    return min(max(seconds, 600), DAY)


# --- what stands on a page ---------------------------------------------------------------
def _html_links(page: str) -> tuple[list[str], str]:
    """Where the links of an HTML page lead, and the address they are relative to. A page can ask in
    <meta name="robots"> that its links are not followed, and a link in rel="nofollow"."""
    base, found, script = "", [], False
    for name, rest in tags(page):
        name = name.lower()
        if name in ("script", "/script"):
            script = name == "script"
        if script or not rest or name not in ("a", "area", "base", "meta", "iframe", "frame", "embed", "object"):
            continue
        a = {k.lower(): html.unescape(v.strip("\"'")) for k, v in re.findall(r"(?<![\w:-])([\w:-]+)\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s\"']+)", rest)}
        if name == "base":
            base = base or a.get("href", "")
        elif name == "meta":
            if a.get("name", "").lower() in ("robots", USER_AGENT.lower()) and re.search(r"\b(nofollow|none)\b", a.get("content", ""), re.I):
                return [], ""
        elif "nofollow" not in a.get("rel", "").lower():
            found.append(a.get("href") or a.get("src") or a.get("data") or "")
    return found, base


def _decoded(reply: Reply) -> bytes:
    """The page in UTF-8, whatever alphabet the site wrote it in."""
    said = re.search(r"charset=[\"']?([\w-]+)", reply.headers.get("content-type", ""), re.I) or re.search(
        r"<meta[^<>]{0,200}charset=[\"']?([\w-]+)", reply.body[:2048].decode("latin-1"), re.I)
    try:
        if said and codecs.lookup(said[1]).name != "utf-8":
            return reply.body.decode(said[1], "replace").encode()
    except (LookupError, ValueError):       # an unknown name, or a codec that is not for text
        pass
    return reply.body


_HTML = re.compile(rb"<!doctype html|<html[\s>]", re.I)


def _is_html(reply: Reply) -> bool:
    """By what it is, and by what the site says it is only if nothing speaks against that."""
    head = reply.body[:8192]
    return b"\0" not in head and b"%PDF-" not in head[:1024] and (
        bool(_HTML.search(head[:1024])) or "html" in reply.headers.get("content-type", "").lower())


def links(url: str, reply: Reply) -> list[str]:
    """Addresses a page points to; for a sitemap or a feed those it lists, the newest first."""
    head, found = reply.body[:2048], []
    if re.search(rb"<(\w+:)?(urlset|sitemapindex|rss|feed|rdf)\b", head, re.I):
        text = _decoded(reply).decode("utf-8", "replace")
        listed = [(d[1] if (d := re.search(r"<(?:\w+:)?(?:lastmod|updated|published)>\s*([\dT:.+Z-]+)", block)) else "", block)
                  for block in re.split(r"</(?:\w+:)?(?:url|sitemap|item|entry)>", text)]
        for _, block in sorted(listed, key=lambda b: b[0], reverse=True):
            found += re.findall(r"<(?:\w+:)?(?:loc|link|guid)\b[^<>]*>(?:\s*<!\[CDATA\[)?\s*(https:[^<\]\s]+)", block)
            found += re.findall(r"<(?:\w+:)?(?:link|enclosure)\b[^<>]*?\b(?:href|url)=[\"']([^\"'<>]+)", block)
        found = [a.replace("&amp;", "&") for a in found]
    elif _is_html(reply):
        found, base = _html_links(_decoded(reply)[:4 * 1024 * 1024].decode("utf-8", "replace"))
        url = urljoin(url, base)
    out = {}
    for a in found:
        try:
            if a and _worth_it(there := clean(a, url)):
                out[there] = None
        except Refused:
            pass
    return list(out)


def texts(reply: Reply) -> tuple[list[tuple[str, str]], str]:
    """(text, SHA-384 of the part it is from) for a page, or for every file in an archive, and why some was not read."""
    page = _is_html(reply)
    try:
        if page or is_plain(reply.body):
            data = _decoded(reply)
            text = text_of(b"<html>" + data if page and not _HTML.search(data[:1024]) else data)
            if not text.strip():
                return [], "no text on the page as it is sent; it may be built with JavaScript"
            return [(text, hashlib.sha384(reply.body).hexdigest())], ""
        return _read_apart(reply.body)
    except Unreadable as e:
        return [], str(e)


def _read_apart(data: bytes) -> tuple[list[tuple[str, str]], str]:
    got = read_apart(data)
    return got["parts"], got["why"]


def read_apart(data: bytes, codes=None) -> dict:
    """Files from strangers are opened in a process of their own: one that hangs or takes all memory is
    ended, and the server goes on. Answers the text and hash of every part, why some was not read, and with
    `codes` (screencode.Issued) which views the parts are photos of."""
    here, more = str(Path(__file__).parents[1]), ["--codes"] if codes else []
    command = [sys.executable, "read", *more] if getattr(sys, "frozen", False) else [
        sys.executable, "-c", f"import sys; sys.path[0] = {here!r}; from leaktrace.extract import main; main({more})"]
    try:
        done = subprocess.run(command, input=(json.dumps(codes.codes).encode() + b"\n" if codes else b"") + data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=SECONDS + (90 if codes else 30),
                              cwd=tempfile.gettempdir(), creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        got = json.loads(done.stdout)
    except (subprocess.TimeoutExpired, ValueError, OSError) as e:
        raise Unreadable("the file could not be read in time or broke its reader") from e
    return got | {"parts": [tuple(p) for p in got["parts"]]}


# --- one visit ---------------------------------------------------------------------------
@dataclass
class Known:
    """What the last visits left about one address."""
    checked: int = 0                                  # 0: seen as a link, not read yet
    hits: dict[str, int] = field(default_factory=dict)       # document -> log entry of the finding
    seen: Mapping[str, str] = field(default_factory=dict)    # headers that ask "changed since?", for files only


class Walk:
    """The addresses of one visit in turn, with their answers: first pages that held a copy, then where to
    start, then new ones, then those that were read longest ago. So a big site is covered over several visits."""

    def __init__(self, visitor: Visitor, starts: Iterable[str], limit: int, follow: bool = False,
                 known: Mapping[str, Known] = {}, seconds: float = VISIT) -> None:
        self.visitor, self.limit, self.follow, self.known = visitor, limit, follow, known
        self.starts, self.end = list(dict.fromkeys(starts)), visitor.clock() + seconds
        self.queue: list[tuple[int, int, str]] = []
        self.queued: set[str] = set()
        self.done: set[str] = set()
        self.new = 0
        self.stopped = ""

    def _add(self, url: str, first: bool = False) -> None:
        if url not in self.queued and (first or url in self.known or self.new < WAITING):
            self.queued.add(url)
            self.new += url not in self.known
            k = self.known.get(url, Known())
            heapq.heappush(self.queue, (-2 if k.hits else -1 if first else k.checked, len(self.queued), url))

    def __iter__(self) -> Iterator[tuple[str, Reply | None, str]]:
        """(address, answer, why there is none)."""
        for url in [*self.starts, *self.known]:
            self._add(url, url in self.starts)
        sites = {_site(url) for url in self.starts}
        if self.follow and self.starts:
            self._sitemaps(self.starts[0], sites)
        read = 0
        while self.queue and read < self.limit:
            if self.visitor.clock() > self.end:
                self.stopped = "stopped after two hours; the rest is for the next visit"
                return
            url = heapq.heappop(self.queue)[2]
            if url in self.done:
                continue
            self.done.add(url)
            try:
                final, reply = self.visitor.get(url, self.known[url].seen if url in self.known else {})
            except Later as e:
                yield url, None, str(e)
                if self.follow:
                    self.stopped = str(e)
                    return
                continue
            except Refused as e:
                yield url, None, str(e)
                continue
            read += 1
            if url in self.starts:
                sites.add(_site(final))
            # a copy stood at this address, and now it leads somewhere else: what is there answers for this address,
            # or a page that was removed would count as found for ever
            held = final != url and url in self.known and bool(self.known[url].hits)
            if final != url and not held and (final in self.done or (self.follow and _site(final) not in sites)):
                continue
            if not held:
                self.done.add(final)
            if self.follow and reply.status == 200 and _site(final) in sites:
                for there in links(final, reply):
                    if _site(there) in sites:
                        self._add(there)
            yield (url if held or reply.status != 200 else final), reply, reply.why

    def _sitemaps(self, start: str, sites: set[str]) -> None:
        maps = [f"https://{_site(start)}/sitemap.xml"]
        try:
            maps = [clean(m, start) for m in self.visitor.robots(start).sitemaps] or maps
            for n, address in enumerate(maps):
                if n >= SITEMAPS:
                    break
                _, reply = self.visitor.get(address)
                if reply.body[:2] == b"\x1f\x8b":
                    reply = Reply(reply.status, _unpacked(reply.body), reply.headers)
                if reply.status == 200:
                    listed = links(address, reply)
                    if b"<sitemapindex" in reply.body[:2048]:
                        maps += listed
                    else:
                        for there in listed:
                            if _site(there) in sites:
                                self._add(there)
        except (Refused, ValueError, zlib.error):      # a site without a readable sitemap is walked by its links
            pass

    def left(self) -> list[str]:
        return [url for _, _, url in sorted(self.queue) if url not in self.done and url not in self.known]


def best(index: Index, parts: Iterable[tuple[str, str]]) -> dict[str, tuple[Match, str]]:
    """Protected documents in these texts, each with its closest match and the hash of the part that holds it."""
    out: dict[str, tuple[Match, str]] = {}
    for text, sha in parts:
        for m in index.match_inside(text):
            if m.doc_id not in out or (m.passage, -m.containment) < (out[m.doc_id][0].passage, -out[m.doc_id][0].containment):
                out[m.doc_id] = (m, sha)
    return out


def matches(index: Index, reply: Reply, rewrites: reworded.Index | None = None) -> tuple[dict[str, tuple[Match, str]], str]:
    """Protected documents in an answer, and why some of it was not read. With `rewrites`, also those it may be a rewrite of."""
    parts, why = texts(reply)
    out = best(index, parts)
    for text, sha in parts if rewrites else ():
        for doc_id, share, translated in rewrites.possible(text):
            if doc_id not in out or (out[doc_id][0].reworded and share > out[doc_id][0].containment):
                out[doc_id] = (Match(doc_id, share, reworded=True, translated=translated), sha)
    return out, why


def search(words: str, limit: int, key: str, post: Callable[[str, bytes, dict], bytes] | None = None) -> list[str]:
    """Addresses a web search gives for the administrator's words."""
    if post is None:
        from .pins import _post as post
    try:
        got = json.loads(post(FIRECRAWL, json.dumps({"query": words, "limit": min(limit, 100), "sources": ["web"]}).encode(),
                              {"Authorization": f"Bearer {key}"}))
        rows = got["data"]["web"] if isinstance(got["data"], dict) else got["data"]
        found = [str(r["url"]) for r in rows]
    except Exception as e:           # the key must not reach a message
        raise Refused(f"the web search did not work ({type(e).__name__}{f' {e.code}' if hasattr(e, 'code') else ''})") from None
    out = []
    for a in found:
        try:
            out.append(clean(a))
        except Refused:
            pass
    return out


# --- the watch list on the server --------------------------------------------------------
def _against(c) -> str:
    """Names the set of documents a page was compared with: with a new document, unchanged pages count as unread."""
    return hashlib.sha256("\0".join(d for (d,) in c.db.q("SELECT doc_id FROM documents ORDER BY doc_id")).encode()).hexdigest()[:16]


def add(c, given: Mapping) -> int:
    """Put a page, a site or search words on the list. The administrator says that they checked the site's terms."""
    kind, address = str(given.get("kind", "")), " ".join(str(given.get("address", "")).split())
    pages, hours = int(given.get("pages", 50)), int(given.get("hours", 24))
    if kind not in KINDS:
        raise ValueError("kind must be page, site or search")
    if not 1 <= pages <= PAGES or not 1 <= hours <= HOURS:
        raise ValueError(f"pages must be 1 to {PAGES} and hours 1 to {HOURS}")
    if kind == "search":
        if not 3 <= len(address) <= 200:
            raise ValueError("search words must have 3 to 200 characters")
        if not c.web_key:
            raise ValueError("the web search needs LEAKTRACE_FIRECRAWL_KEY in services.txt")
    else:
        address = clean(address if "//" in address else "https://" + address)
        if given.get("terms_checked") is not True:
            raise ValueError("check the site's terms of use first, then confirm it")

    def go():
        if c.db.q("SELECT 1 FROM watches WHERE kind=? AND address=?", (kind, address)):
            raise ValueError("this is on the list already")
        c._event("web.added", {"watch": kind, "address": address, "pages": pages, "hours": hours}
                 | ({"terms_checked": True} if kind != "search" else {}))
        return c.db.insert("INSERT INTO watches(kind, address, pages, hours, added_at) VALUES (?,?,?,?,?)",
                           (kind, address, pages, hours, int(c.clock())))
    got = c._tx(go)
    c.web_wake.set()
    return got


def _watch(c, watch: int) -> tuple:
    row = c.db.q("SELECT kind, address, pages, hours FROM watches WHERE id=?", (watch,))
    if not row:
        raise ValueError("no such entry on the list")
    return row[0]


def remove(c, watch: int) -> None:
    kind, address, *_ = _watch(c, watch)

    def go():
        c.db.q("DELETE FROM web_pages WHERE watch=?", (watch,))
        c.db.q("DELETE FROM watches WHERE id=?", (watch,))
        c._event("web.removed", {"watch": kind, "address": address})
    c._tx(go)


def check_now(c, watch: int) -> None:
    _watch(c, watch)
    c.db.q("UPDATE watches SET started=0 WHERE id=?", (watch,))
    c.web_wake.set()


def report(c) -> dict:
    """The list with the result of each last visit, and the pages that hold a copy now."""
    counts = dict(c.db.q("SELECT watch, COUNT(*) FROM web_pages WHERE checked > 0 GROUP BY watch"))
    waiting = dict(c.db.q("SELECT watch, COUNT(*) FROM web_pages WHERE checked = 0 GROUP BY watch"))
    rows = [{"id": i, "kind": k, "address": a, "pages": p, "hours": h, "added_at": at, "checked_at": done, "next_at": started + h * 3600,
             "running": i in c.web_running, "result": json.loads(result) if result else None,
             "known": counts.get(i, 0), "waiting": waiting.get(i, 0)}
            for i, k, a, p, h, at, started, done, result in
            c.db.q("SELECT id, kind, address, pages, hours, added_at, started, finished, result FROM watches ORDER BY id")]
    hints = {i for (i,) in c.db.q("SELECT idx FROM events WHERE kind='hint.reworded'")}
    found = [{"watch": w, "url": u, "checked_at": at, "found": [{"doc_id": d, "log_index": i, "reworded": i in hints} for d, i in json.loads(h).items()]}
             for w, u, at, h in c.db.q("SELECT watch, url, checked, hits FROM web_pages WHERE hits <> '{}' ORDER BY url")]
    from . import takedown
    return {"watches": rows, "found": found, "search": bool(c.web_key), "places": takedown.places(c)}


def visit(c, watch: int, visitor: Visitor, post=None) -> dict:
    """Read the pages of one entry of the list, compare them and write down what changed. Returns the result it stores."""
    kind, address, limit, _ = _watch(c, watch)
    c.db.q("UPDATE watches SET started=? WHERE id=?", (int(c.clock()), watch))
    index, rewrites, against, why = Index.load(c.prints()), reworded.index(c), _against(c), {}
    known = {u: Known(at, json.loads(h), json.loads(s) if same == against else {})
             for u, at, h, s, same in c.db.q("SELECT url, checked, hits, seen, against FROM web_pages WHERE watch=?", (watch,))}
    out = {"read": 0, "not_read": 0, "found": 0, "gone": 0}
    try:
        starts = search(address, limit, c.web_key, post) if kind == "search" else [address]
        walk = Walk(visitor, starts, limit, kind == "site", known if kind != "page" else {u: k for u, k in known.items() if u == address or k.hits})
        for url, reply, note in walk:
            if not c.db.q("SELECT 1 FROM watches WHERE id=?", (watch,)):
                return out             # taken off the list in the meantime
            before = known.get(url, Known())
            if reply is None or reply.status not in (200, 304, 404, 410):
                note = note or f"answer {reply.status}"
                out["not_read"] += 1
                why[note] = why.get(note, 0) + 1
                if url in known or url in starts:
                    _keep(c, watch, url, before.hits, {}, "")
                continue
            hits, trouble = (before.hits, "") if reply.status == 304 else ({}, "") if reply.status != 200 else matches(index, reply, rewrites)
            if trouble:
                why[trouble] = why.get(trouble, 0) + 1
            out["not_read" if trouble and not hits else "read"] += 1
            if reply.status != 304:
                hits = _write(c, watch, url, before.hits, hits, reply, bool(trouble), out)
            again = {} if _is_html(reply) and reply.status == 200 else before.seen if reply.status == 304 else {
                ask: reply.headers[has] for ask, has in (("If-None-Match", "etag"), ("If-Modified-Since", "last-modified")) if has in reply.headers}
            _keep(c, watch, url, hits, again, against)
        if walk.stopped:
            why[walk.stopped] = why.get(walk.stopped, 0) + 1
        if kind == "site":
            room = max(0, WAITING - sum(not k.checked for k in known.values()))
            c._tx(lambda: [c.db.q("INSERT INTO web_pages(watch, url) VALUES (?,?) ON CONFLICT DO NOTHING", (watch, u)) for u in walk.left()[:room]])
    except Refused as e:
        why[str(e)] = 1
    out["why"] = dict(sorted(why.items(), key=lambda w: -w[1])[:6])
    c.db.q("UPDATE watches SET finished=?, result=? WHERE id=?", (int(c.clock()), json.dumps(out), watch))
    return out


def _keep(c, watch: int, url: str, hits: Mapping[str, int], seen: Mapping[str, str], against: str) -> None:
    c.db.q("INSERT INTO web_pages(watch, url, checked, hits, seen, against) VALUES (?,?,?,?,?,?) ON CONFLICT(watch, url) DO UPDATE SET "
           "checked=excluded.checked, hits=excluded.hits, seen=excluded.seen, against=excluded.against",
           (watch, url, int(c.clock()), json.dumps(dict(hits)), json.dumps(dict(seen)), against))


def _write(c, watch: int, url: str, before: Mapping[str, int], now: Mapping[str, tuple[Match, str]], reply: Reply,
           partly: bool, out: dict) -> dict[str, int]:
    """Log what is new on a page and what is no longer there. Returns document -> log entry of its finding."""
    from .central import _seal

    def only_hint(entry: int) -> bool:          # a page that was a possible rewrite can become a copy later
        return c.db.q("SELECT kind FROM events WHERE idx=?", (entry,)) == [("hint.reworded",)]

    def go():
        hits = {}
        for doc_id, (m, sha) in now.items():
            if doc_id in before and (m.reworded or not only_hint(before[doc_id])):
                hits[doc_id] = before[doc_id]
                continue
            # another entry of the list may have found the same page
            other = [json.loads(h)[doc_id] for (h,) in c.db.q("SELECT hits FROM web_pages WHERE url=? AND watch<>?", (url, watch)) if doc_id in json.loads(h)]
            if other and (m.reworded or not only_hint(other[0])):
                hits[doc_id] = other[0]
                continue
            whole = hashlib.sha384(reply.body).hexdigest()
            hits[doc_id] = i = c._event("hint.reworded" if m.reworded else "finding.public", {
                "sha384": sha, "share" if m.reworded else "containment": round(m.containment, 3), "seen_at": int(c.clock()), "source": url[:2048]} | ({"translated": True} if m.translated else {})
                | ({"passage": True} if m.passage else {}) | ({"inside": whole} if sha != whole else {}), doc_id=doc_id)
            out["found"] += 1
            if c.master_key:
                key = os.urandom(32)
                aad = f"leaktrace/web-copy/{i}".encode()
                c.db.q("INSERT INTO web_copies(idx, url, kind, wrapped_key, ciphertext) VALUES (?,?,?,?,?)",
                       (i, url[:2048], reply.headers.get("content-type", "")[:200], _seal(c.master_key, key, aad), _seal(key, reply.body, aad)))
        for doc_id in before.keys() - now.keys():
            if partly:           # what could not be read may still hold it
                hits[doc_id] = before[doc_id]
                continue
            c._event("web.gone", {"source": url[:2048], "finding": before[doc_id], "answer": reply.status}, doc_id=doc_id)
            out["gone"] += 1
        return hits
    return c._tx(go)


def kept(c, index: int) -> tuple[str, bytes] | None:
    """Kind and bytes of the page as it was, for the server's own work."""
    from .central import _open
    row = c.db.q("SELECT kind, wrapped_key, ciphertext FROM web_copies WHERE idx=?", (index,))
    if not row or not c.master_key:
        return None
    kind, wrapped, sealed = row[0]
    aad = f"leaktrace/web-copy/{index}".encode()
    return kind, _open(_open(c.master_key, bytes(wrapped), aad), bytes(sealed), aad)


def copy(c, index: int, analyst: int | None) -> dict:
    """The page as it was when the copy was found. Every look is logged."""
    got = kept(c, index)
    if got is None:
        raise ValueError("no copy of this page is kept")
    (kind, data), url = got, c.db.q("SELECT url FROM web_copies WHERE idx=?", (index,))[0][0]
    c._tx(lambda: c._event("web.copy_opened", {"finding": index}, account_id=analyst))
    name = re.sub(r"[^\w.-]+", "_", unquote(PurePosixPath(urlsplit(url).path).name))[-80:].strip("._") or "page"
    if "html" in kind.lower() and not name.lower().endswith((".html", ".htm")):
        name += ".html"
    return {"filename": f"found-{index}-{name}", "content_b64": base64.b64encode(data).decode(),
            "sha384": hashlib.sha384(data).hexdigest(), "source": url}


def route(c, admin: bool, analyst: int | None, method: str, parts: list[str], body: Callable[[], dict], k: int = 1):
    if method == "GET" and not parts:
        if analyst is not None:
            c._soc_view(analyst, "public web")
        return report(c)
    if method == "GET" and len(parts) == 2 and parts[0] == "copies":
        return copy(c, int(parts[1]), analyst)
    if not admin:
        return 403, {"error": "administrator only"}
    if method == "POST" and not parts:
        return {"id": add(c, body())}
    if method == "POST" and len(parts) == 3 and parts[0] == "copies":
        from . import takedown
        return takedown.route(c, int(parts[1]), parts[2], body(), k)
    if method == "POST" and len(parts) == 2 and parts[1] in ("remove", "check"):
        body()
        (remove if parts[1] == "remove" else check_now)(c, int(parts[0]))
        return {"done": True}
    return 404, {"error": "not found"}


def due(c) -> list[tuple[int, str]]:
    now = int(c.clock())
    return [(i, _site(a) if k != "search" else f"search {i}") for i, k, a, started, hours in
            c.db.q("SELECT id, kind, address, started, hours FROM watches ORDER BY started, id")
            if started + hours * 3600 <= now and i not in c.web_running]


def keep(c, visitor: Visitor | None = None, every: float = 60) -> None:
    """Visit what is due, for as long as the server runs: up to four sites at the same time, each by one request at a time."""
    visitor, pool = visitor or Visitor(), ThreadPoolExecutor(4, "web")

    def one(watches: list[int]) -> None:
        for watch in watches:
            try:
                visit(c, watch, visitor)
            except Exception as e:           # say so and go on with the next; the list shows an old date
                print(f"reading entry {watch} of the web list failed: {type(e).__name__}", file=sys.stderr)
            finally:
                c.web_running.discard(watch)

    def loop() -> None:
        while True:
            c.web_wake.wait(every)
            c.web_wake.clear()
            try:
                sites: dict[str, list[int]] = {}
                for watch, site in due(c):
                    sites.setdefault(site, []).append(watch)
                for watches in sites.values():
                    c.web_running.update(watches)
                    pool.submit(one, watches)
            except Exception as e:
                print(f"the web watch could not read its list: {type(e).__name__}", file=sys.stderr)
    threading.Thread(target=loop, daemon=True, name="web watch").start()


def scan_to_server(urls: Iterable[str], visitor: Visitor, http, now: int, pages: int = 0) -> tuple[list[dict], dict[str, str]]:
    """The same from another computer (`leaktrace scan`): fingerprints from GET /prints, each copy found goes to
    POST /findings/public. `http(method, path, body)` -> JSON. With `pages`, links on each site are followed.
    Returns what was sent, and why pages were not read."""
    index = Index.load(http("GET", "/prints", None))
    sent, why, starts = [], {}, []
    for u in urls:
        try:
            starts.append(clean(u))
        except Refused as e:
            why[u] = str(e)
    for walk in [Walk(visitor, [u], pages, True) for u in starts] if pages else [Walk(visitor, starts, len(starts))]:
        for url, reply, note in walk:
            if reply is None or reply.status != 200:
                why[url] = note or f"answer {reply.status}"
                continue
            hits, trouble = matches(index, reply)
            if trouble:
                why[url] = trouble
            for doc_id, (m, sha) in hits.items():
                sent.append({"doc_id": doc_id, "source": url, "sha384": sha, "containment": round(m.containment, 3), "seen_at": now}
                            | ({"passage": True} if m.passage else {}))
                http("POST", "/findings/public", sent[-1])
    return sent, why
