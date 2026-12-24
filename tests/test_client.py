"""What both apps show a person: receipts, news, their own data in words, and the folders they look in."""
import json
import os
import re

import pytest
from test_central import ADMIN, call
from test_fetch import TEXT, net  # noqa: F401  (the fixture)
from test_watch import DOC, answers

from leaktrace import network, privacy, sharing, watch
from leaktrace.device import default_roots

pytestmark = pytest.mark.skipif(not network.supported(), reason="the device listener needs Python 3.13")


def checked(app, folder):
    folder.mkdir(exist_ok=True)
    return app.check([folder], power=lambda: False, sleep=lambda x: None)


def test_receipts_have_a_title_and_a_state(net):
    app = net.app["Asha"]
    got = app.receipts()
    assert got["receipts"] == [] and got["trouble"] == "" and "nothing in it was changed" in got["says"]
    app.open_document(DOC)
    got = app.receipts()
    [r] = got["receipts"]
    assert r["doc_id"] == DOC and r["title"] and r["state"] == "In the log" and watch.brief(app.home) == "Nothing changed or removed, 1 receipt found"
    kept = json.loads(open(r["path"]).read())
    assert kept["receipt"]["doc_id"] if "receipt" in kept else kept


def test_receipts_are_shown_without_the_server(net):
    app = net.app["Asha"]
    app.open_document(DOC)

    def away(*_, **__):
        raise OSError("no answer")
    app.call = away
    got = app.receipts()
    assert got["receipts"][0]["state"] == "Not checked yet" and got["says"].startswith("no answer")


def test_trouble_is_shown_until_it_is_settled(net):
    app = net.app["Asha"]
    app.open_document(DOC)
    app.receipts()
    real = app.call
    answers(app, trust=lambda got: got | {"log": {"alg": "ml-dsa-87", "public_key": "00"}})
    got = app.receipts()
    assert "other signing keys" in got["trouble"] and "says" not in got and app.receipts()["trouble"]
    app.call = real
    assert app.receipts()["trouble"]                                            # an honest answer later does not make it go away
    app.settle()
    got = app.receipts()
    assert got["trouble"] == "" and [r["state"] for r in got["receipts"]] == ["From before the server changed"]


def test_news_is_told_once_and_names_nobody(net, tmp_path):
    app, folder = net.app["Asha"], tmp_path / "folder"
    assert checked(app, folder)["news"] == []                                   # what was there at the first check is no news
    net.app["Ben"].send_mail(["asha"], "Very secret subject", "text", [])
    net.register_document("NEW-7", "Merger with Somebody Ltd", TEXT + " seven", content=TEXT.encode())
    sharing.share(net, "NEW-7", "person", net.who["Asha"], None)
    news = checked(app, folder)["news"]
    assert [n[0] for n in news] == ["mail", "documents"]
    assert not re.search("secret|Merger|Ben|NEW-7", json.dumps(news))
    assert checked(app, folder)["news"] == []
    app.read_mail(app.mail()["messages"][0]["id"])                              # one read and one more: as many unread as before
    net.app["Ben"].send_mail(["asha"], "Another", "text", [])
    assert checked(app, folder)["news"] == [["mail", "New mail in LeakTrace", "A new message"]]


def test_a_server_that_does_not_fit_is_news_once(net, tmp_path):
    app = net.app["Asha"]
    checked(app, tmp_path / "folder")
    answers(app, trust=lambda got: got | {"log": {"alg": "ml-dsa-87", "public_key": "00"}})
    assert [n[0] for n in checked(app, tmp_path / "folder")["news"]] == ["server"]
    assert checked(app, tmp_path / "folder")["news"] == []


def test_the_own_data_reads_in_words(net):
    app = net.app["Asha"]
    app.open_document(DOC)
    app.ask("correct", "My name is spelled Aasha")
    app.ask("erase")
    [first] = [r for r in net.privacy_requests() if r["kind"] == "correct"]
    call(net.url, f"/privacy/requests/{first['log_index']}", ADMIN, "POST", {"reply": "Corrected today."})
    words, whole = app.my_data()
    assert json.loads(whole)["name"] == "Asha" and words.startswith("YOU\n• Asha")
    assert "My name is spelled Aasha" in words and re.search(r"Answer of .*: Corrected today\.", words)
    assert "No answer yet. It is due by" in words and f"You got the document {DOC}" in words
    assert "{" not in words and "(not noted)" not in words
    assert words.index("WHAT YOU ASKED") < words.index("WHAT HAPPENED")


def test_every_kind_of_event_about_a_person_has_words():
    import ast
    from pathlib import Path
    found = set()
    for f in Path(privacy.__file__).parent.glob("*.py"):
        for n in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
            if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "_event" and any(k.arg == "account_id" for k in n.keywords) and n.args:
                found |= {c.value for c in ast.walk(n.args[0]) if isinstance(c, ast.Constant) and isinstance(c.value, str)}
    assert found | {"document.released", "finding.mail", "finding.drive"} == set(privacy.HAPPENED)       # connect.py names its two by variable
    assert set(privacy.ASK) == set(privacy.REQUESTS)


linux = pytest.mark.skipif(os.name == "nt", reason="Windows keeps these folders in the registry")


@linux
def test_folders_with_other_names_are_found(tmp_path):
    home, disk = tmp_path / "home", tmp_path / "disk"
    for d in (home / "Desktop", home / "Téléchargements", disk / "Papers", home / ".config"):
        d.mkdir(parents=True)
    (home / ".config" / "user-dirs.dirs").write_text(
        f'# made by the system\nXDG_DESKTOP_DIR="$HOME/Desktop"\nXDG_DOWNLOAD_DIR="$HOME/Téléchargements"\nXDG_DOCUMENTS_DIR="{disk}/Papers"\nXDG_MUSIC_DIR="$HOME/Music"\n',
        encoding="utf-8")
    assert default_roots(home) == [home / "Desktop", home / "Téléchargements", disk / "Papers"]


@linux
def test_the_whole_home_folder_is_never_looked_in(tmp_path):
    (tmp_path / ".config").mkdir()
    (tmp_path / "Documents" / "Desk").mkdir(parents=True)
    (tmp_path / ".config" / "user-dirs.dirs").write_text(f'XDG_DOWNLOAD_DIR="$HOME/"\nXDG_DOCUMENTS_DIR="{tmp_path.parent}"\nXDG_DESKTOP_DIR="$HOME/Documents/Desk"\n')
    assert default_roots(tmp_path) == [tmp_path / "Documents"]                  # and a folder inside another only once


@pytest.mark.skipif(os.name != "nt", reason="Windows only")
def test_windows_says_where_the_folders_are():
    from pathlib import Path
    assert {p.name for p in default_roots()} >= {p.name for p in (Path.home() / "Downloads", Path.home() / "Documents") if p.is_dir()}


def test_the_background_process_tells_the_news(net, tmp_path, monkeypatch):
    import threading

    import leaktrace.device_app as desk
    app, told = net.app["Asha"], []
    checked(app, tmp_path / "folder")
    net.app["Ben"].send_mail(["asha"], "Hello", "text", [])
    monkeypatch.setattr(desk, "TICK", 0.01)
    monkeypatch.setattr(desk, "lowest_priority", lambda: None)
    monkeypatch.setattr(desk, "on_battery", lambda: True)                       # news is told on battery too; only the files wait
    monkeypatch.setattr(desk, "default_roots", lambda: [tmp_path / "folder"])
    monkeypatch.setattr(desk, "notify", lambda title, text: told.append((title, text)))
    t = threading.Thread(target=desk.background, args=(app.home,))
    t.start()
    for _ in range(500):
        if told:
            break
        t.join(0.01)
    (app.home / "check-now").touch()
    t.join(1)
    app.stop()
    t.join(10)
    assert told == [("New mail in LeakTrace", "A new message")] and not t.is_alive()
