"""The look and the motion of the desktop app: colours for light and dark, rounded buttons and fields,
the drawn seal, and one animation loop with easing curves from pytweening.

Tk draws hard, stepped curves on Windows and Linux. Corners and the seal are therefore small pictures
whose edge pixels are mixed here. Every button works with Tab, Return and Space. When a person has
switched animations off in their system, everything appears at once in its final state."""

from __future__ import annotations

import ctypes
import math
import os
import subprocess
import sys
import time
import tkinter as tk
from tkinter import font, ttk

import darkdetect
import pytweening

LIGHT = {"bg": "#f1f4ef", "card": "#ffffff", "lift": "#f6f8f4", "press": "#e7ece4", "ink": "#0e1913", "soft": "#506058", "line": "#dce3d9", "edge": "#87958c",
         "accent": "#08704d", "on": "#ffffff", "tint": "#e0f2e9", "bad": "#b0241b"}
DARK = {"bg": "#0a0e0c", "card": "#111714", "lift": "#18201c", "press": "#212b26", "ink": "#e9f1ec", "soft": "#9aaba1", "line": "#2b3731", "edge": "#5f7067",
        "accent": "#3ddc97", "on": "#04160d", "tint": "#12291f", "bad": "#ff9486"}
TICK, BAR = ((.31, .52), (.45, .66), (.70, .37)), ((.34, .5), (.66, .5))


def mix(a: str, b: str, t: float) -> str:
    """The colour t of the way from a to b."""
    t = min(1.0, max(0.0, t))
    return "#" + "".join(f"{round(int(a[i:i + 2], 16) + (int(b[i:i + 2], 16) - int(a[i:i + 2], 16)) * t):02x}" for i in (1, 3, 5))


def wants_calm() -> bool:
    """True when the person has switched animations off in their system."""
    try:
        if os.name == "nt":
            on = ctypes.c_int(1)
            ctypes.windll.user32.SystemParametersInfoW(0x1042, 0, ctypes.byref(on), 0)       # SPI_GETCLIENTAREAANIMATION
            return not on.value
        ask = (["defaults", "read", "com.apple.universalaccess", "reduceMotion"] if sys.platform == "darwin"
               else ["gsettings", "get", "org.gnome.desktop.interface", "enable-animations"])
        said = subprocess.run(ask, capture_output=True, text=True, timeout=2).stdout.strip()
        return said == ("1" if sys.platform == "darwin" else "false")
    except (OSError, AttributeError, subprocess.SubprocessError):
        return False


def seal_map(size: int, glyph) -> list[tuple[float, float, float, float]]:
    """For every pixel: how much of it the ring covers and where on the ring it is (0 to 1 from the top), and the same for the glyph."""
    out, mid, r, half = [], size / 2, size / 2 - size * .07, size * .04
    legs = [(a[0] * size, a[1] * size, b[0] * size, b[1] * size) for a, b in zip(glyph, glyph[1:])]
    whole = sum(math.hypot(c - a, d - b) for a, b, c, d in legs)
    for y in range(size):
        for x in range(size):
            px, py = x + .5, y + .5
            ring = min(1.0, max(0.0, half + .5 - abs(math.hypot(px - mid, py - mid) - r)))
            near, along, done = 1e9, 0.0, 0.0
            for a, b, c, d in legs:
                n = math.hypot(c - a, d - b)
                t = min(1.0, max(0.0, ((px - a) * (c - a) + (py - b) * (d - b)) / n / n))
                far = math.hypot(px - a - t * (c - a), py - b - t * (d - b))
                if far < near:
                    near, along = far, (done + t * n) / whole
                done += n
            out.append((ring, (math.atan2(px - mid, mid - py) / 2 / math.pi) % 1, min(1.0, max(0.0, half * 1.15 + .5 - near)), along))
    return out


class Look:
    """Colours, fonts and the animation loop of one window."""

    def __init__(self, root: tk.Tk) -> None:
        self.root, self.calm = root, wants_calm()
        self.scale = max(1.0, root.winfo_fpixels("1i") / 96) if os.name == "nt" else 1.0
        self.dark = bool(darkdetect.isDark())
        self.c = DARK if self.dark else LIGHT
        have = set(font.families(root))
        face = next((f for f in ("Segoe UI Variable Text", "Segoe UI", "SF Pro Text", ".AppleSystemUIFont", "Cantarell", "Ubuntu", "Noto Sans", "DejaVu Sans") if f in have), font.nametofont("TkDefaultFont").actual("family"))
        head = next((f for f in ("Segoe UI Variable Display", "SF Pro Display") if f in have), face)
        n = 13 if sys.platform == "darwin" else 10
        self.text, self.bold, self.small, self.big = (face, n), (face, n, "bold"), (face, n - 1), (head, round(n * 1.8), "bold")
        self.corners: dict = {}
        self.maps: dict = {}
        self.style()

    def px(self, n: float) -> int:
        return round(n * self.scale)

    def style(self) -> None:
        c, s, root = self.c, ttk.Style(self.root), self.root
        root.config(bg=c["bg"])
        s.theme_use("clam")
        s.configure(".", background=c["bg"], foreground=c["ink"], font=self.text, bordercolor=c["line"], lightcolor=c["card"], darkcolor=c["card"], troughcolor=c["card"], focuscolor=c["accent"])
        s.configure("Vertical.TScrollbar", arrowsize=0, width=self.px(9), background=c["line"], bordercolor=c["card"], relief="flat")
        s.layout("Vertical.TScrollbar", [("Vertical.Scrollbar.trough", {"sticky": "ns", "children": [("Vertical.Scrollbar.thumb", {"expand": "1", "sticky": "nswe"})]})])
        s.map("Vertical.TScrollbar", background=[("active", c["edge"])])
        s.configure("Treeview", background=c["card"], fieldbackground=c["card"], foreground=c["ink"], rowheight=self.px(36), borderwidth=0, relief="flat")
        s.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        s.map("Treeview", background=[("selected", c["tint"])], foreground=[("selected", c["ink"])])
        s.configure("Treeview.Heading", background=c["card"], foreground=c["soft"], font=self.small, relief="flat", borderwidth=0, padding=self.px(6))
        s.map("Treeview.Heading", background=[("active", c["card"])])
        s.configure("TCombobox", fieldbackground=c["card"], background=c["card"], foreground=c["ink"], arrowcolor=c["soft"], bordercolor=c["edge"], padding=self.px(6), arrowsize=self.px(14))
        s.map("TCombobox", fieldbackground=[("readonly", c["card"])], foreground=[("readonly", c["ink"])], selectbackground=[("readonly", c["card"])], selectforeground=[("readonly", c["ink"])],
              bordercolor=[("focus", c["accent"]), ("active", c["ink"])])
        for k, v in {"background": c["card"], "foreground": c["ink"], "selectBackground": c["tint"], "selectForeground": c["ink"]}.items():
            root.option_add(f"*TCombobox*Listbox.{k}", v)
        if os.name == "nt":                                         # a dark title bar for a dark window
            root.update_idletasks()
            on = ctypes.c_int(self.dark)
            try:
                ctypes.windll.dwmapi.DwmSetWindowAttribute(ctypes.c_void_p(ctypes.windll.user32.GetParent(root.winfo_id())), 20, ctypes.byref(on), 4)
            except (OSError, AttributeError):
                pass

    # --- motion ---
    def run(self, ms: float, step, ease=pytweening.easeOutQuint, then=None, wait: float = 0) -> None:
        """Call step with 0 to 1 along the curve. It ends early when what it moves is gone."""
        if self.calm:
            ms = wait = 0
        start = time.perf_counter() + wait / 1000

        def frame():
            t = 1.0 if ms <= 0 else min(1.0, (time.perf_counter() - start) * 1000 / ms)
            try:
                if t >= 0:
                    step(ease(t) if t < 1 else 1.0)
            except tk.TclError:
                return
            if t < 1:
                self.root.after(15, frame)
            elif then:
                then()
        frame()

    def shake(self, w: tk.Widget) -> None:
        """A short no: only for a widget laid out with pack."""
        pad = w.pack_info().get("padx", 0)
        self.run(340, lambda t: w.pack_configure(padx=pad if t == 1 else (max(0, round(self.px(9) * (1 + math.sin(t * 6 * math.pi)) * (1 - t))), 0)), ease=pytweening.linear)

    # --- drawing ---
    def corner(self, r: int, fill: str, edge: str, back: str) -> list[tk.PhotoImage]:
        """The four rounded corners of a box, with mixed edge pixels."""
        key = (r, fill, edge, back)
        if key not in self.corners:
            if len(self.corners) > 400:
                self.corners.clear()
            rows = []
            for y in range(r):
                row = []
                for x in range(r):
                    d = math.hypot(r - x - .5, r - y - .5)
                    row.append(mix(mix(fill, edge, d - (r - self.scale) + .5), back, d - r + .5))
                rows.append(row)
            out = []
            for grid in (rows, [q[::-1] for q in rows], rows[::-1], [q[::-1] for q in rows[::-1]]):
                p = tk.PhotoImage(master=self.root, width=r, height=r)
                p.put(" ".join("{" + " ".join(q) + "}" for q in grid))
                out.append(p)
            self.corners[key] = out
        return self.corners[key]

    def box(self, cv: tk.Canvas, w: int, h: int, r: int, fill: str, edge: str, back: str, inset: int = 0) -> None:
        cv.delete("box")
        a, b, x, y, t = inset, inset, w - inset, h - inset, max(1, round(self.scale))
        cv.create_rectangle(a, b, x, y, fill=edge, width=0, tags="box")
        cv.create_rectangle(a + t, b + t, x - t, y - t, fill=fill, width=0, tags="box")
        for p, (i, j) in zip(self.corner(r, fill, edge, back), ((a, b), (x - r, b), (a, y - r), (x - r, y - r))):
            cv.create_image(i, j, image=p, anchor="nw", tags="box")
        cv.tag_lower("box")

    def seal(self, image: tk.PhotoImage, glyph, colour: str, back: str, ring: float = 1, mark: float = 1, turn: float = 0) -> None:
        size = image.width()
        px = self.maps.setdefault((size, glyph), None) or seal_map(size, glyph)
        self.maps[size, glyph] = px
        shades = [mix(back, colour, i / 15) for i in range(16)]
        flat = [shades[int(15 * max(a if (b - turn) % 1 <= ring else 0, c if d <= mark else 0))] for a, b, c, d in px]
        image.put(" ".join("{" + " ".join(flat[i:i + size]) + "}" for i in range(0, size * size, size)))


class Button(tk.Canvas):
    """kind: "main", "quiet" or "danger"."""

    def __init__(self, look: Look, parent, text: str, command, kind: str = "quiet") -> None:
        c = look.c
        super().__init__(parent, height=look.px(40), bg=parent["bg"], highlightthickness=0, bd=0, takefocus=1, cursor="hand2")
        self.look, self.command, self.on, self.busy, self.lit, self.down, self.back, self.here = look, command, True, False, 0.0, False, parent["bg"], False
        self.fill, self.over, self.ink, self.edge = {"main": (c["accent"], mix(c["accent"], c["on"], .16), c["on"], c["accent"]), "quiet": (c["card"], c["press"], c["ink"], c["edge"]),
                                                     "danger": (c["card"], mix(c["card"], c["bad"], .12), c["bad"], c["edge"])}[kind]
        self.label = self.create_text(0, 0, font=look.bold, fill=self.ink)
        self.wheel = None
        self.set(text=text)
        for e, f in (("<Enter>", lambda _: self.light(1)), ("<Leave>", lambda _: self.light(0)), ("<ButtonPress-1>", lambda _: self.press(True)), ("<ButtonRelease-1>", self.release),
                     ("<Return>", lambda _: self.key()), ("<space>", lambda _: self.key()), ("<FocusIn>", lambda _: self.focused(True)), ("<FocusOut>", lambda _: self.focused(False)), ("<Configure>", lambda _: self.draw())):
            self.bind(e, f)

    def set(self, text: str | None = None, on: bool | None = None, busy: bool | None = None) -> None:
        if text is not None:
            self.itemconfig(self.label, text=text)
            self.config(width=font.Font(self, self.look.bold).measure(text) + self.look.px(27))
        if on is not None:
            self.on = on
            self.config(takefocus=int(on), cursor="hand2" if on else "arrow")
        if busy is not None and busy != self.busy:
            self.busy = busy
            if busy:
                self.spin(tk.PhotoImage(master=self, width=self.look.px(20), height=self.look.px(20)), time.perf_counter())
            elif self.wheel:
                self.delete(self.wheel)
                self.wheel = None
        self.draw()

    def spin(self, image, start) -> None:
        if self.wheel is None:
            self.picture, self.wheel = image, self.create_image(0, 0, image=image)
            self.draw()
        if self.busy and self.winfo_exists():
            self.look.seal(image, BAR, self.ink, self.fill, .3, -1, 0 if self.look.calm else (time.perf_counter() - start) * 1.3 % 1)
            self.after(33, lambda: self.wheel and self.spin(image, start))

    def draw(self) -> None:
        look, w, h = self.look, self.winfo_width(), self.winfo_height()
        if w < 4:
            return
        fill = mix(self.fill, self.over, self.lit) if self.on else mix(self.fill, self.back, .55)
        if self.here:                                               # a second outline around the button
            look.box(self, w, h, look.px(11), self.back, look.c["accent"], self.back)
            self.itemconfig("box", tags="ring")
        else:
            self.delete("ring")
        look.box(self, w, h, look.px(9), fill, self.edge if self.on else look.c["line"], self.back, look.px(3) + (1 if self.down else 0))
        self.tag_lower("ring")
        self.itemconfig(self.label, fill=fill if self.busy else self.ink if self.on else look.c["soft"])
        self.coords(self.label, w / 2, h / 2 + (1 if self.down else 0))
        if self.wheel:
            self.coords(self.wheel, w / 2, h / 2)

    def focused(self, here: bool) -> None:
        self.here = here
        self.draw()

    def light(self, to: float) -> None:
        if self.on:
            start = self.lit

            def step(t):
                self.lit = start + (to - start) * t
                self.draw()
            self.look.run(160, step)

    def press(self, down: bool) -> None:
        self.down = down and self.on
        self.draw()

    def release(self, e) -> None:
        was = self.down
        self.press(False)
        if was and 0 <= e.x < self.winfo_width() and 0 <= e.y < self.winfo_height():
            self.invoke()

    def key(self) -> str:
        self.press(True)
        self.after(90, lambda: self.winfo_exists() and self.press(False))
        self.invoke()
        return "break"

    def invoke(self) -> None:
        if self.on and not self.busy:
            self.focus_set()
            self.command()


class Card(tk.Canvas):
    """A rounded surface around one widget (`put`). Its outline takes the accent colour while the widget has the focus."""

    def __init__(self, look: Look, parent, pad: int = 12, field: bool = False) -> None:
        super().__init__(parent, bg=parent["bg"], highlightthickness=0, bd=0, takefocus=0)
        self.look, self.pad, self.back, self.edge = look, look.px(pad), parent["bg"], look.c["edge" if field else "line"]
        self.now, self.field, self.item = self.edge, field, None
        self.bind("<Configure>", lambda _: self.draw())

    def put(self, w: tk.Widget, grow: bool = False) -> tk.Widget:
        """grow: the card takes the height the widget asks for."""
        self.item = self.create_window(self.pad, self.pad, window=w, anchor="nw")
        if grow:
            w.bind("<Configure>", lambda _: self.config(height=w.winfo_reqheight() + 2 * self.pad), add=True)
            w.update_idletasks()
            self.config(height=w.winfo_reqheight() + 2 * self.pad, width=w.winfo_reqwidth() + 2 * self.pad)
        self.grow = grow
        if self.field:
            w.bind("<FocusIn>", lambda _: self.glow(self.look.c["accent"]), add=True)
            w.bind("<FocusOut>", lambda _: self.glow(self.edge), add=True)
        return w

    def glow(self, to: str) -> None:
        start = self.now

        def step(t):
            self.now = mix(start, to, t)
            self.draw()
        self.look.run(180, step)

    def draw(self) -> None:
        w, h = self.winfo_width(), self.winfo_height()
        if w < 30 or h < 24:
            return
        self.look.box(self, w, h, self.look.px(11), self.look.c["card"], self.now, self.back)
        if self.item:
            self.itemconfig(self.item, width=w - 2 * self.pad, **({} if self.grow else {"height": h - 2 * self.pad}))


class Progress(tk.Canvas):
    """A thin line that shows how far something has been read."""

    def __init__(self, look: Look, parent) -> None:
        super().__init__(parent, height=look.px(3), bg=look.c["press"], highlightthickness=0, bd=0, takefocus=0)
        self.bar, self.at = self.create_rectangle(0, 0, 0, 9, fill=look.c["accent"], width=0), 0.0

    def set(self, part: float) -> None:
        self.at = part
        self.coords(self.bar, 0, 0, self.winfo_width() * part, 9)
