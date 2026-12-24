"""What Windows makes of LeakTrace's notifications: its own list, its state, and the call made in several ways. Prints; changes nothing.

    python scripts/notification_check.py SCREENSHOT_FOLDER
"""
import ctypes
import inspect
import sys
import threading
import time
import winreg
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import desktop_e2e as run

import leaktrace.device_app as app


def settings(path: str) -> None:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as k:
            subs, values, _ = winreg.QueryInfoKey(k)
            print(path.rsplit("\\", 1)[-1], [winreg.EnumValue(k, i)[:2] for i in range(values)], [winreg.EnumKey(k, i) for i in range(subs)], flush=True)
    except OSError as e:
        print(path, e, flush=True)


def main() -> None:
    state = ctypes.c_int()
    ctypes.windll.shell32.SHQueryUserNotificationState(ctypes.byref(state))
    print("state (5 = shows notifications, 6 = quiet time, 2/3/4 = busy, 7 = app):", state.value, flush=True)
    settings(r"Software\Microsoft\Windows\CurrentVersion\PushNotifications")
    settings(r"Software\Microsoft\Windows\CurrentVersion\Notifications\Settings")
    print("before:", run.windows_list(), flush=True)
    source = inspect.getsource(app._balloon)
    for name, old, new in (("as in the app", "", ""), ("ordinary hidden window", "w.HWND(-3)", "None"), ("no icon of its own kind", "kind=1", "kind=0")):
        assert old in source
        space = dict(vars(app))
        exec(source.replace(old, new) if old else source, space)
        said: list = []
        t = threading.Thread(target=lambda: said.append(space["_balloon"](f"Probe {name}", "Hello", 8)))
        t.start()
        time.sleep(4)
        run.shot(Path(sys.argv[1]) / f"probe-{name.replace(' ', '-')}.png")
        during = [n for n in run.windows_list() if "Probe" in str(n)]
        t.join()
        print(name, "- accepted:", said, "- in the list while shown:", during, "- afterwards:", [n for n in run.windows_list() if "Probe" in str(n)], flush=True)


if __name__ == "__main__":
    main()
