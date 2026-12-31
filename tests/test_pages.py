"""The console in a real browser. No other test runs its scripts, so a page could stop working and every test would still pass.

Needs `pip install -e ".[dev,browser]"` and LEAKTRACE_TEST_BROWSER=chrome (the Chrome of this computer) or the path of a Chromium.
"""
import json
import os
import threading
import time

import pytest

from leaktrace import evidence, sharing, workspaces
from leaktrace.central import Central, make_server

from test_central import ADMIN, DIST, LOGK, POLICY, agree
from test_leakwatch import synthetic_doc

BROWSER = os.environ.get("LEAKTRACE_TEST_BROWSER")
pytestmark = pytest.mark.skipif(not BROWSER, reason="LEAKTRACE_TEST_BROWSER is not set")
PAGE = 60                       # as many records come at once here; on a real server 2,000


@pytest.fixture(scope="module")
def site():
    """120 people, and a log in which everything about Alice is older than the newest records."""
    evidence.own_inventory()    # the server does this when it starts
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(workspaces, "NEWEST", PAGE)
        c = Central(":memory:", distributor=DIST, log_signer=LOGK, master_key=bytes(32))
        c.set_policy(POLICY)
        ids = {n: c.create_account(n, r) for n, r in (("Alice", "finance"), ("Bob", "sales"), ("Sam", "soc"), *((f"Person {i:03d}", "board") for i in range(117)))}
        for doc, title, role in (("DOC-A", "Q4 budget", "finance"), ("DOC-B", "Plan", "sales")):
            c.register_document(doc, title, synthetic_doc(ord(doc[-1])), [role])
        for i in range(3):
            c.record_release("DOC-A", ids["Alice"], f"session-{i}")
        device, _ = c.enrol_device(ids["Alice"], "machine-7f3a")
        c.device_finding(device, ids["Alice"], {"sha384": "ab" * 48, "containment": .97, "seen_at": 1, "doc_id": "DOC-A", "path": "Downloads/budget.txt"})
        srv = make_server(c, ADMIN, k=1)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        url, tokens = f"http://127.0.0.1:{srv.server_address[1]}", {n: c.issue_user_token(ids[n]) for n in ("Alice", "Bob", "Sam")}
        agree(url, *tokens.values())
        sharing.add_member(c, sharing.make_group(c, "Board office"), ids["Bob"])
        for _ in range(3 * PAGE):
            c._event("access.denied", {"why": "role"}, account_id=ids["Bob"], doc_id="DOC-A")
        yield c, url, ids, tokens | {"administrator": ADMIN}
        srv.shutdown()
        srv.server_close()


@pytest.fixture(scope="module")
def browser():
    from playwright.sync_api import sync_playwright     # whoever names a browser wants these tests to run: no skipping if it is missing
    with sync_playwright() as p:
        b = p.chromium.launch(**({"executable_path": BROWSER} if os.path.exists(BROWSER) else {"channel": BROWSER}))
        yield b
        b.close()


class Console:
    """One window of the console that writes down everything that goes wrong in it."""

    def __init__(self, browser, url: str) -> None:
        self.page = p = browser.new_context(viewport={"width": 1280, "height": 900}).new_page()
        self.wrong, self.open = [], 0
        p.on("pageerror", lambda e: self.wrong.append(f"script: {e}"))
        p.on("console", lambda m: m.type == "error" and self.wrong.append(f"console: {m.text}"))
        p.on("response", lambda r: r.status >= 400 and self.wrong.append(f"{r.status} {r.url}"))
        p.on("request", lambda r: self._count(1))
        p.on("requestfinished", lambda r: self._count(-1))
        p.on("requestfailed", lambda r: self._count(-1))
        p.goto(url)
        self.settle()

    def _count(self, n: int) -> None:
        self.open += n

    def settle(self) -> None:
        """Until the page has asked for nothing for a moment. A message about a mistake counts as something wrong."""
        quiet, until = 0, time.monotonic() + 20
        while quiet < 4 and time.monotonic() < until:
            self.page.wait_for_timeout(40)
            quiet = quiet + 1 if self.open == 0 else 0
        assert quiet == 4, "the page never stops asking"
        if said := self.page.evaluate("$('toast').matches('.bad:popover-open') ? $('msg').textContent : ''"):
            self.wrong.append(f"message: {said}")
            self.page.evaluate("$('toast').hidePopover()")

    def sign_in(self, token: str) -> None:
        self.page.fill("#token", token)
        self.page.keyboard.press("Enter")
        self.settle()

    def go(self, address: str) -> None:
        self.page.evaluate("a => { location.hash = a; }", address)
        self.settle()

    def text(self, selector: str) -> str:
        return " | ".join(" ".join(e.inner_text().split()) for e in self.page.locator(selector).all() if e.is_visible())


@pytest.fixture
def console(site, browser):
    c = Console(browser, site[1])
    yield c
    c.page.context.close()


def walk(console: Console, more: list[str], at_least: int) -> list[tuple]:
    """Opens every page there is for whoever is signed in, wide and as on a phone, and says what is wrong with them."""
    # the console's own lists say which pages there are, so a new one is tried without a change here
    pages = console.page.evaluate("VIEWS.filter(v => may(v[2])).flatMap(([v]) => { const t = (TABS[v] || []).filter(t => may(t[2])); return t.length ? t.map(([n]) => v + '?tab=' + n) : [v]; })")
    assert len(pages) >= at_least
    bad = []
    for width in (1280, 390):
        console.page.set_viewport_size({"width": width, "height": 844})
        for address in pages + more:
            console.go(address)
            assert console.page.evaluate("location.hash").startswith("#" + address.split("?")[0].split("/")[0]), address
            empty = console.page.evaluate("(s => !s.length || s.some(x => x.matches('.card') && !x.innerText.trim()))([...document.querySelectorAll('main>section:not([hidden])')])")
            wide = console.page.evaluate("document.documentElement.scrollWidth - innerWidth")
            bad += [(width, address, w) for w in [*console.wrong, *(["an empty part"] if empty else []), *([f"{wide} points too wide"] if wide > 0 else [])]]
            console.wrong.clear()
    return bad


@pytest.mark.parametrize("who, pages", [("administrator", 30), ("Sam", 20), ("Alice", 6)])
def test_every_page_opens_without_a_mistake_and_fits_a_phone(site, console, who, pages):
    _, _, ids, tokens = site
    console.sign_in(tokens[who])
    more = ["timeline/doc:DOC-A", f"timeline/person:{ids['Alice']}", f"timeline/person:{ids['Bob']}", "audit?doc=DOC-B"] if who != "Alice" else []
    assert walk(console, more, pages) == []


def test_every_page_of_a_new_server_opens_without_a_mistake(browser):
    """No people, no documents, no privacy notice yet: that is what everybody sees first."""
    c = Central(":memory:", distributor=DIST, log_signer=LOGK, master_key=bytes(32))
    srv = make_server(c, ADMIN, k=1)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    console = Console(browser, f"http://127.0.0.1:{srv.server_address[1]}")
    try:
        console.sign_in(ADMIN)
        assert walk(console, [], 30) == []
    finally:
        console.page.context.close()
        srv.shutdown()
        srv.server_close()


@pytest.mark.parametrize("who", ["administrator", "Sam"])
def test_a_person_with_only_old_records_is_found_and_a_part_is_never_shown_as_all(site, console, who):
    _, _, ids, tokens = site
    page = console.page
    console.sign_in(tokens[who])
    console.go("timeline")
    assert "Copy found on a device" not in console.text("#tlbody .events") and "of the newest" in console.text("#tlfilters .out")
    page.select_option("#tlfilters select[name=person]", str(ids["Alice"]))
    console.settle()
    assert "Copy found on a device" in console.text("#tlbody .events") and "newest" not in console.text("#tlfilters .out")
    page.select_option("#tlfilters select[name=person]", "")
    console.settle()
    page.fill("#tlfilters input[name=q]", "budget.txt")         # an old record says that, but words are looked for in what is loaded
    console.settle()
    page.wait_for_timeout(300)
    assert "Older ones are not loaded yet" in console.text("#tlbody .events")
    for address, only_a_part in (("audit", True), ("audit?doc=DOC-B", False)):
        console.go(address)
        with page.expect_download() as saved:
            page.click("#abody_records button:has-text('Save as JSON')")
        with open(saved.value.path()) as f:
            assert (json.load(f)["searched"]["first_entry"] > 0) == ("-entries-" in saved.value.suggested_filename) == only_a_part, address
    assert console.wrong == []


def test_a_long_list_of_people_comes_in_parts_and_is_searched_as_a_whole(site, console):
    page = console.page
    console.sign_in(ADMIN)
    console.go("settings?tab=people")
    rows = page.locator("#people tbody tr")
    assert rows.count() == 100 and "120 of 120" in console.text("#people .out")
    page.click("#people button:has-text('Show 20 more of 20')")
    assert rows.count() == 120
    page.fill("#people input[type=search]", "board person.116@")
    assert rows.count() == 1 and "Person 116" in console.text("#people tbody tr") and "1 of 120" in console.text("#people .out")
    page.fill("#people input[type=search]", "nobody like this")
    assert "Nothing here fits these words" in console.text("#people") and console.wrong == []


def test_nothing_that_was_shown_stays_in_the_page_after_signing_out(site, console):
    """The next person at the same computer could read it there, although the page no longer shows it."""
    private = ["Alice", "Bob", "Person 0", "@leaktrace", "DOC-A", "Q4 budget", "machine-7f3a", "Downloads/budget.txt"]
    left = "names => names.filter(n => document.documentElement.outerHTML.includes(n))"
    console.sign_in(ADMIN)
    for address in ("settings?tab=people", "settings?tab=devices", "timeline", f"timeline/person:{site[2]['Alice']}", "evidence?tab=share", "audit"):
        console.go(address)
    assert len(console.page.evaluate(left, private)) > 5        # it was there
    console.page.keyboard.press("Escape")
    with console.page.expect_event("load"):                     # the page is loaded anew
        console.page.click("#signout")
    console.settle()
    assert console.page.evaluate(left, private) == [] and "Sign in" in console.text("#door") and not console.page.evaluate("kind")
    assert console.page.evaluate("[sessionStorage.length, location.hash]") == [0, ""]
    console.page.go_back()                                      # nor does the browser's own way back bring it up again
    console.settle()
    assert console.page.evaluate(left, private) == [] and "Sign in" in console.text("#door") and not console.page.evaluate("kind")
    console.sign_in(site[3]["Alice"])                           # and somebody else in the same window sees only what is theirs
    assert console.page.evaluate(left, ["Bob", "Person 0", "DOC-B"]) == [] and console.wrong == []


def test_a_wrong_token_shows_a_reason_and_no_data(site, console):
    console.sign_in("not-a-token")
    assert any("not valid here" in w for w in console.wrong) and "Sign in" in console.text("#door")
    assert console.page.evaluate("sessionStorage.length") == 0 and "DOC-A" not in console.page.content()
