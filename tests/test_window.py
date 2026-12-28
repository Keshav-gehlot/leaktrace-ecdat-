"""The desktop app's real window (device_app.py), on a screen of its own where there is none."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

START = """
import gc, json, sys, threading, tkinter
from pathlib import Path
from leaktrace import device_app as app
app.autostart = app.launch = lambda *a: None
(Path(sys.argv[1]) / "device.json").write_text(json.dumps({"token": "t", "server": "http://127.0.0.1:9", "agreed": True}))
w = app.Window(Path(sys.argv[1]))
say = lambda word: print("SAYS", word, flush=True)
"""


def _window(home, script: str) -> list[str]:
    """What the script says that uses the app's window ``w``, in a process of its own: a frozen window can only be ended from outside."""
    pytest.importorskip("tkinter")
    cmd = [sys.executable, "-c", START + script + "\nw.root.mainloop()", str(home)]
    if sys.platform == "linux" and not os.environ.get("DISPLAY"):
        if not shutil.which("xvfb-run"):
            pytest.skip("no screen")
        cmd = ["xvfb-run", "-a", *cmd]
    env = os.environ | {"PYTHONPATH": str(Path(__file__).parents[1] / "src")}
    out = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, text=True, timeout=60, check=True).stdout
    return [line.split(maxsplit=1)[1] for line in out.splitlines() if line.startswith("SAYS")]


def test_the_window_does_not_freeze_when_python_looks_for_garbage(tmp_path):
    """A new worker that found a picture of an old page waited for the window to free it, and the window for the worker to start."""
    assert _window(tmp_path, """
begin = threading.Thread._bootstrap_inner
def at_once(self):
    if gc.isenabled():          # then Python may look for garbage at any moment, so here too
        gc.collect()
    begin(self)
threading.Thread._bootstrap_inner = at_once

def go():
    page = type("Page", (), {})()
    page.itself, page.picture = page, tkinter.PhotoImage(master=w.root, width=8, height=8)
    del page                    # nobody uses it any more, but only a look for garbage can find that out
    w.show_status()
    say("the page is there")
    w.root.after(500, w.root.destroy)
w.root.after(300, go)
""") == ["the page is there"]


def test_the_pictures_of_old_pages_do_not_pile_up(tmp_path):
    left = _window(tmp_path, """
def turn(n=0):
    if n == 400:                # the last animations end, then count
        return w.root.after(2500, lambda: (say(sum(isinstance(o, tkinter.PhotoImage) for o in gc.get_objects())), w.root.destroy()))
    w.show_status() if n % 2 else w.show_text("A page", "words")
    w.root.after(5, turn, n + 1)
turn()
""")
    assert int(left[0]) < 100   # 200 pages with a picture of their own came and went


def test_a_result_for_a_page_that_is_gone_does_not_stop_the_next_ones(tmp_path):
    """The person saves a file and leaves the page before "Saved" can be shown: mail and documents still have to arrive."""
    assert _window(tmp_path, """
w.show_text("A page", "words")
said = w.line("")
w.work(lambda: "saved", lambda value, error: w.tell(said, value))
w.show_text("Another page", "words")
w.root.after(600, lambda: w.work(lambda: "mail", lambda value, error: say(value)))
w.root.after(1800, w.root.destroy)
""") == ["mail"]
