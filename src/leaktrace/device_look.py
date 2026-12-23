"""The look and the motion of the desktop app: colours for dark (the normal look) and light, rounded buttons
and fields, the drawn mark and seal, and one animation loop with easing curves from pytweening.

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

import pytweening

# Obsidian Evidence, as in web/look.css. fill carries white text, accent and copper are for signs and outlines.
DARK = {"bg": "#101719", "card": "#192326", "lift": "#243236", "press": "#344448", "ink": "#f0f1eb", "soft": "#b6c0bd", "line": "#2b3a3e", "edge": "#64736f",
        "fill": "#397c78", "over": "#2f6b67", "on": "#ffffff", "accent": "#55a69b", "tint": "#1e3536", "copper": "#c18b65", "bad": "#c66f70"}
LIGHT = {"bg": "#eceee8", "card": "#ffffff", "lift": "#f4f5f1", "press": "#e0e4dd", "ink": "#101719", "soft": "#43524f", "line": "#d3d9d1", "edge": "#7a8985",
         "fill": "#397c78", "over": "#2b6662", "on": "#ffffff", "accent": "#2b6661", "tint": "#dcebe7", "copper": "#8a5333", "bad": "#a24446"}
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

    def __init__(self, root: tk.Tk, light: bool = False) -> None:
        self.root, self.calm = root, wants_calm()
        self.scale = max(1.0, root.winfo_fpixels("1i") / 96) if os.name == "nt" else 1.0
        self.c = LIGHT if light else DARK
        have = set(font.families(root))
        face = next((f for f in ("Segoe UI Variable Text", "Segoe UI", "SF Pro Text", ".AppleSystemUIFont", "Cantarell", "Ubuntu", "Noto Sans", "DejaVu Sans") if f in have), font.nametofont("TkDefaultFont").actual("family"))
        head = next((f for f in ("Segoe UI Variable Display", "SF Pro Display") if f in have), face)
        fixed = next((f for f in ("Cascadia Mono", "Consolas", "SF Mono", "Menlo", "JetBrains Mono", "DejaVu Sans Mono", "Ubuntu Mono") if f in have), font.nametofont("TkFixedFont").actual("family"))
        n = 13 if sys.platform == "darwin" else 10
        self.text, self.bold, self.small, self.big, self.data = (face, n), (face, n, "bold"), (face, n - 1), (head, round(n * 1.7), "bold"), (fixed, n)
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
            on = ctypes.c_int(self.c is DARK)
            try:
                ctypes.windll.dwmapi.DwmSetWindowAttribute(ctypes.c_void_p(ctypes.windll.user32.GetParent(root.winfo_id())), 20, ctypes.byref(on), 4)
            except (OSError, AttributeError):
                pass

    def repaint(self, light: bool) -> None:
        """Change between dark and light in place: the open page and what was typed in it stay."""
        old, self.c = self.c, LIGHT if light else DARK
        # surfaces and text apart: the background of one look is the text colour of the other
        under, words = ({old[k]: self.c[k] for k in ks} for ks in (("bg", "card", "lift", "press"), ("ink", "soft", "accent", "bad")))
        self.style()

        def go(w) -> None:
            for o, new in (("background", under), ("foreground", words), ("insertbackground", words)):
                try:
                    w[o] = new.get(str(w[o]), w[o])
                except tk.TclError:                                 # ttk widgets take theirs from style()
                    pass
            if isinstance(w, ttk.Treeview):
                w.tag_configure("over", background=self.c["lift"])
            if isinstance(w, ttk.Combobox):                         # its list was coloured when it was made
                self.root.tk.call(str(self.root.tk.call("ttk::combobox::PopdownWindow", w)) + ".f.l", "configure", "-background", self.c["card"], "-foreground", self.c["ink"],
                                  "-selectbackground", self.c["tint"], "-selectforeground", self.c["ink"])
            if hasattr(w, "paint"):
                w.paint()
            for x in w.winfo_children():
                go(x)
        for x in self.root.winfo_children():                        # the window itself is coloured by style()
            go(x)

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

    def mark(self, image: tk.PhotoImage, back: str, ring: float = 1) -> None:
        """LeakTrace's own mark: a piece of evidence in copper inside its sealed ring."""
        size, rows = image.width(), []
        px = self.maps.setdefault((size, BAR), None) or seal_map(size, BAR)
        self.maps[size, BAR] = px
        for y in range(size):
            row = []
            for x in range(size):
                u, v, (a, b, *_) = (x + .5) / size - .5, (y + .5) / size - .5, px[y * size + x]
                paper = min(1.0, max(0.0, .5 - max(abs(u) - .15, abs(v) - .1875, (u - v - .2625) / math.sqrt(2)) * size))      # one corner is cut off
                row.append(mix(mix(back, self.c["accent"], a if b <= ring else 0), self.c["copper"], paper))
            rows.append("{" + " ".join(row) + "}")
        image.put(" ".join(rows))


class Seal(tk.Label):
    """The large seal of a page: it draws itself, then breathes slowly while LeakTrace runs."""

    def __init__(self, look: Look, parent, on: bool) -> None:
        n = look.px(60)
        self.look, self.on, self.image = look, on, tk.PhotoImage(master=parent, width=n, height=n)
        super().__init__(parent, image=self.image, bg=parent["bg"], bd=0)
        look.run(850, lambda t: self.draw(min(1, t * 1.6), max(0, t * 2.2 - 1.2) or -1), ease=pytweening.easeInOutCubic, then=self.breathe)

    def draw(self, ring: float = 1, sign: float = 1, faint: float = 0) -> None:
        if self.winfo_exists():
            c = self.look.c
            self.look.seal(self.image, TICK if self.on else BAR, mix(c["accent" if self.on else "edge"], c["bg"], faint), c["bg"], ring, sign)

    paint = draw

    def breathe(self) -> None:
        if self.winfo_exists() and self.on and not self.look.calm:
            self.look.run(1800, lambda t: self.draw(faint=.38 * (1 - abs(2 * t - 1))), ease=pytweening.easeInOutSine, then=lambda: self.look.root.after(1400, self.breathe))


class Button(tk.Canvas):
    """kind: "main", "quiet" or "danger"."""

    def __init__(self, look: Look, parent, text: str, command, kind: str = "quiet") -> None:
        super().__init__(parent, height=look.px(40), bg=parent["bg"], highlightthickness=0, bd=0, takefocus=1, cursor="hand2")
        self.look, self.command, self.kind, self.on, self.busy, self.lit, self.down, self.here = look, command, kind, True, False, 0.0, False, False
        self.colours()
        self.label = self.create_text(0, 0, font=look.bold, fill=self.ink)
        self.wheel = None
        self.set(text=text)
        for e, f in (("<Enter>", lambda _: self.light(1)), ("<Leave>", lambda _: self.light(0)), ("<ButtonPress-1>", lambda _: self.press(True)), ("<ButtonRelease-1>", self.release),
                     ("<Return>", lambda _: self.key()), ("<space>", lambda _: self.key()), ("<FocusIn>", lambda _: self.focused(True)), ("<FocusOut>", lambda _: self.focused(False)), ("<Configure>", lambda _: self.draw())):
            self.bind(e, f)

    def colours(self) -> None:
        c, self.back = self.look.c, self["bg"]
        self.fill, self.over, self.ink, self.edge = {"main": (c["fill"], c["over"], c["on"], c["fill"]), "quiet": (c["card"], c["press"], c["ink"], c["edge"]),
                                                     "danger": (c["card"], mix(c["card"], c["bad"], .12), c["bad"], c["edge"])}[self.kind]

    def paint(self) -> None:
        self.colours()
        self.draw()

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
            self.look.root.after(33, lambda: self.wheel and self.winfo_exists() and self.spin(image, start))      # see press()

    def draw(self) -> None:
        look, w, h = self.look, self.winfo_width(), self.winfo_height()
        if w < 4:
            return
        fill = mix(self.fill, self.over, self.lit) if self.on else mix(self.fill, self.back, .55)
        self.delete("ring")
        if self.here:                                               # a second outline around the button
            look.box(self, w, h, look.px(9), self.back, look.c["accent"], self.back)
            self.itemconfig("box", tags="ring")
        look.box(self, w, h, look.px(6), fill, self.edge if self.on else look.c["line"], self.back, look.px(3) + (1 if self.down else 0))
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
        # the window's timer, not this button's: tkinter forgets the name of a removed widget's timer, a new widget can get the
        # same name, and the old timer would then call that one
        self.look.root.after(90, lambda: self.winfo_exists() and self.press(False))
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
        self.look, self.pad, self.field, self.item = look, look.px(pad), field, None
        self.now = self.edge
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

    @property
    def edge(self) -> str:
        return self.look.c["edge" if self.field else "line"]

    def paint(self) -> None:
        self.now = self.edge
        self.draw()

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
        self.look.box(self, w, h, self.look.px(8), self.look.c["card"], self.now, self["bg"])
        if self.item:
            self.itemconfig(self.item, width=w - 2 * self.pad, **({} if self.grow else {"height": h - 2 * self.pad}))


class Progress(tk.Canvas):
    """A thin line that shows how far something has been read."""

    def __init__(self, look: Look, parent) -> None:
        super().__init__(parent, height=look.px(3), bg=look.c["press"], highlightthickness=0, bd=0, takefocus=0)
        self.look, self.bar, self.at = look, self.create_rectangle(0, 0, 0, 9, fill=look.c["accent"], width=0), 0.0

    def paint(self) -> None:
        self.itemconfig(self.bar, fill=self.look.c["accent"])

    def set(self, part: float) -> None:
        self.at = part
        self.coords(self.bar, 0, 0, self.winfo_width() * part, 9)
