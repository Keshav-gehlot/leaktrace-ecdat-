"""How many two-version positions does one text page carry, and how many survive a capture?

Embedding direction 5 (docs/paper/EMBEDDING_PROTOCOL.md) needs a page cut into many blocks, each in
two versions. This measures the cheap question first: how many positions fit on an A4 page of text
and how often one is misread after a screenshot, a phone photo or print and scan.

Four ways to make two versions of a block. None is new; they are here to measure capacity:
  words    a word sits slightly left or right between two fixed words
  letters  a letter sits slightly left or right between two fixed letters
  weight   a letter is drawn slightly thinner or thicker (every letter can carry a symbol)
  tiles    the left or the right half of a small square of paper is slightly darker
Every position gets a random strength, so one capture measures all strengths of a method at once.
Reading is informed: whoever judges has both versions of the page.

  python scripts/page_capacity.py                 simulated captures -> docs/paper/generated/
  python scripts/page_capacity.py make DIR        test pages (PNG, PDF) to show, photograph, print
  python scripts/page_capacity.py read DIR PHOTO...   read real photos with the same decoder

Needs numpy, pillow and opencv-python-headless (not project dependencies) and Liberation Serif.
The simulation takes about two minutes on four cores. Simulated captures are [SYNTHETIC]. Deliberate removal of a mark is NOT measured: retyping, OCR or
cleaning the background removes every mark here.
"""
import argparse
import math
import random
import sys
from concurrent.futures import ProcessPoolExecutor
from functools import lru_cache
from pathlib import Path

import cv2
import numpy as np
from PIL import Image, ImageDraw, ImageFont

from leaktrace.accusation import P_ONE, SCALE, _weights, draw_bias, threshold_for

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "paper" / "generated" / "page_capacity_synthetic.md"
FONT = "/usr/share/fonts/truetype/liberation/LiberationSerif-Regular.ttf"
DPI, W, H = 192, 1588, 2246             # A4 at twice the usual 96 px per inch
SS = 4                                  # letters are drawn four times larger, then averaged down
MM = 25.4 / DPI
POINTS, LEADING, MARGIN = 11, 1.25, 192
STRENGTHS = {"words": (1, 2, 3, 4), "letters": (0.5, 1.0, 1.5, 2.0), "weight": (0.25, 0.5, 0.75, 1.0),
             "tiles16": (1, 2, 4, 8), "tiles24": (1, 2, 4, 8)}
UNIT = {"words": (MM, "mm shift each way"), "letters": (MM, "mm shift each way"),
        "weight": (MM, "mm stroke width difference"), "tiles16": (1, "of 255 grey levels"),
        "tiles24": (1, "of 255 grey levels")}
KINDS = tuple(STRENGTHS)
SHOTS = 3                               # simulated photos or scans per cell
WORDS = ("the committee met in the small room on the second floor and agreed that every copy of this report "
         "must be handed back before the end of the week because several figures were still open and nobody "
         "wanted an early version to reach the press while questions about cost safety and timing remained "
         "without a clear answer members asked for a shorter summary with plain tables and a list of names "
         "responsible for each task the chair thanked everyone and said that next month a new draft would "
         "follow after legal advice had been received from two outside offices").split()


# ---------------------------------------------------------------- pages

@lru_cache(maxsize=None)
def layout():
    """[(char, x, baseline y, word number)] in supersampled pixels, plus the marker-free text area."""
    rng = random.Random(7)
    font = ImageFont.truetype(FONT, round(POINTS / 72 * DPI * SS))
    space, line = font.getlength(" "), round(POINTS / 72 * DPI * SS * LEADING)
    left, right, y, word = MARGIN * SS, (W - MARGIN) * SS, (MARGIN + 60) * SS, 0
    glyphs, x = [], left
    while True:
        w = rng.choice(WORDS)
        if x + font.getlength(w) > right:
            x, y = left, y + line
            if y > (H - MARGIN) * SS:
                return glyphs, font
        for i, c in enumerate(w):
            glyphs.append((c, x + font.getlength(w[:i]), y, word))
        x += font.getlength(w) + space
        word += 1


def draw(moves=None, widths=None):
    """The text page as grey levels; moves/widths are per glyph, in final pixels."""
    glyphs, font = layout()
    img = Image.new("L", (W * SS, H * SS), 255)
    d = ImageDraw.Draw(img)
    for k, (c, x, y, _) in enumerate(glyphs):
        dx = 0 if moves is None else moves[k]
        if widths is None or not widths[k]:
            d.text((round(x + dx * SS), y), c, fill=0, font=font, anchor="ls")
        else:                                       # thicker strokes: the glyph drawn a few times, spread out
            extra = round(widths[k] * SS)
            for o in range(-(extra // 2), extra - extra // 2 + 1):
                d.text((round(x) + o, y), c, fill=0, font=font, anchor="ls")
    return np.asarray(img.resize((W, H), Image.Resampling.BOX)).copy()


def marker(img, number):
    """A printed number (ArUco) so that a photo is matched to its page even when reading fails."""
    code = cv2.aruco.generateImageMarker(cv2.aruco.getPredefinedDictionary(cv2.aruco.DICT_4X4_50), number, 96)
    img[60:156, 60:156] = code


@lru_cache(maxsize=None)
def page(kind):
    """Neutral page, both versions, and per position: box to paste, box to read, strength index."""
    glyphs, _ = layout()
    rng = np.random.default_rng(KINDS.index(kind) + 1)
    levels = STRENGTHS[kind]
    neutral = draw()
    xs = np.array([g[1] / SS for g in glyphs])
    ys = np.array([g[2] / SS for g in glyphs])
    word = np.array([g[3] for g in glyphs])
    ends = np.append(xs[1:], xs[-1] + 10)
    same_line = np.append(ys[1:] == ys[:-1], False)
    last = np.append(word[1:] != word[:-1], True)
    font = layout()[1]
    ends[last] = xs[last] + np.array([font.getlength(glyphs[k][0]) / SS for k in np.flatnonzero(last)])
    up, down = round(POINTS / 72 * DPI * 0.8), round(POINTS / 72 * DPI * 0.28)
    boxes, reads, strength = [], [], []
    moves = np.zeros(len(glyphs))
    if kind == "letters":                           # inside a word, every second letter, never first or last
        k = 1
        while k < len(glyphs) - 1:
            if word[k - 1] == word[k] == word[k + 1]:
                s = int(rng.integers(len(levels)))
                moves[k] = levels[s]
                boxes.append(((xs[k - 1] + ends[k - 1]) / 2, (xs[k + 1] + ends[k + 1]) / 2, ys[k]))
                reads.append((xs[k - 1] - 1, ends[k + 1] + 1, ys[k]))
                strength.append(s)
                k += 2
            else:
                k += 1
    elif kind == "words":                           # every second word, with a fixed word on both sides
        starts = np.flatnonzero(np.append(True, word[1:] != word[:-1]))
        stops = np.append(starts[1:], len(glyphs)) - 1
        n = 1
        while n < len(starts) - 1:
            if ys[starts[n - 1]] == ys[starts[n]] == ys[starts[n + 1]]:
                s = int(rng.integers(len(levels)))
                moves[starts[n]:stops[n] + 1] = levels[s]
                boxes.append(((ends[stops[n - 1]] + xs[starts[n]]) / 2, (ends[stops[n]] + xs[starts[n + 1]]) / 2, ys[starts[n]]))
                reads.append((xs[starts[n - 1]] - 1, ends[stops[n + 1]] + 1, ys[starts[n]]))
                strength.append(s)
                n += 2
            else:
                n += 1
    elif kind == "weight":
        for k in range(len(glyphs)):
            s = int(rng.integers(len(levels)))
            moves[k] = levels[s]
            a = xs[k] - 2 if k == 0 or word[k - 1] != word[k] else xs[k]
            b = ends[k] + 2 if last[k] else ends[k]
            boxes.append((a, b, ys[k]))
            strength.append(s)
        reads = boxes
    if kind.startswith("tiles"):
        size = int(kind[5:])
        zero, one = neutral.copy(), neutral.copy()
        paper = cv2.erode(neutral, np.ones((9, 9), np.uint8)) >= 250       # well away from ink
        for y in range(48, H - 48 - size, size):
            for x in range(48, W - 48 - size, size):
                if y < 168 and x < 168:
                    continue                                                # the page marker
                half = size // 2
                if min(paper[y:y + size, x:x + half].mean(), paper[y:y + size, x + half:x + size].mean()) < 0.4:
                    continue                                                # chosen before release: too much text
                s = int(rng.integers(len(levels)))
                for img, at in ((zero, x), (one, x + half)):
                    cell = img[y:y + size, at:at + half]
                    cell[cell > 200] -= levels[s]
                boxes.append((x, y, size))
                strength.append(s)
        reads = boxes
        out = (neutral, zero, one, np.array(boxes, int), np.array(reads, int), np.array(strength), paper)
    else:
        if kind == "weight":
            zero, one = neutral.copy(), draw(widths=moves)
        else:
            zero, one = draw(-moves), draw(moves)
        rect = lambda rows: np.array([(round(a), round(y - up), round(b), round(y + down)) for a, b, y in rows], int)
        out = (neutral, zero, one, rect(boxes), rect(reads), np.array(strength), None)
    for img in out[:3]:
        marker(img, KINDS.index(kind))
    return out


def assemble(kind, bits):
    """What a recipient's client does: paste version 0 or 1 of every block."""
    _, zero, one, boxes, *_ = page(kind)
    img = zero.copy()
    for b, box in zip(bits, boxes):
        if b:
            if len(box) == 3:
                x, y, s = box
                img[y:y + s, x:x + s] = one[y:y + s, x:x + s]
            else:
                x0, y0, x1, y1 = box
                img[y0:y1, x0:x1] = one[y0:y1, x0:x1]
    return img


def secret(kind):
    return np.random.default_rng(100 + KINDS.index(kind)).integers(0, 2, len(page(kind)[3]))


# ---------------------------------------------------------------- simulated captures

def jpeg(img, quality):
    return cv2.imdecode(cv2.imencode(".jpg", img, [cv2.IMWRITE_JPEG_QUALITY, quality])[1], cv2.IMREAD_UNCHANGED)


def shrink(img, longest):
    f = longest / max(img.shape[:2])
    return cv2.resize(img, None, fx=f, fy=f, interpolation=cv2.INTER_AREA) if f < 1 else img


def screen_photo(img, rng, shown, tall=3100):
    """Phone photo of an LCD: page `shown` pixels tall on the screen, about `tall` pixels in the photo.

    Striped red, green and blue subpixels, lens blur, tilt, barrel distortion, uneven light, a Bayer
    sensor with shot noise, then JPEG 90. Focus, exposure and phone processing are assumed to be decent."""
    disp = cv2.resize(img, (round(W * shown / H), shown), interpolation=cv2.INTER_AREA)
    light = (disp.astype(np.float32) / 255) ** 2.2
    n = 3 if shown > 1500 else 6
    big = np.repeat(np.repeat(light, n, 0), n, 1)
    third = np.arange(big.shape[1]) % n // (n // 3)
    big[np.arange(big.shape[0]) % n == n - 1] *= 0.5                        # dark gap between rows
    wide = round(tall * W / H)
    cw, ch = wide + 200, tall + 200
    a, b, r = np.radians([rng.uniform(-8, 8), rng.uniform(-8, 8), rng.uniform(-2, 2)])
    corners = np.array([[-W, -H], [W, -H], [W, H], [-W, H]], float) / (2 * H)
    pts = []
    for x, y in corners:
        z = 1 + 0.6 * (x * math.sin(a) + y * math.sin(b))
        x, y = x * math.cos(a) / z, y * math.cos(b) / z
        pts.append((cw / 2 + tall * (x * math.cos(r) - y * math.sin(r)), ch / 2 + tall * (x * math.sin(r) + y * math.cos(r))))
    src = np.array([[0, 0], [big.shape[1], 0], [big.shape[1], big.shape[0]], [0, big.shape[0]]], np.float32)
    back = np.linalg.inv(cv2.getPerspectiveTransform(src, np.array(pts, np.float32)))
    v, u = np.mgrid[0:ch, 0:cw].astype(np.float32)
    nx, ny = (u - cw / 2) / tall, (v - ch / 2) / tall
    k = 1 + rng.uniform(-0.02, 0.02) * (nx * nx + ny * ny)
    u2, v2 = nx * k * tall + cw / 2, ny * k * tall + ch / 2
    d = back[2, 0] * u2 + back[2, 1] * v2 + back[2, 2]
    mx = ((back[0, 0] * u2 + back[0, 1] * v2 + back[0, 2]) / d).astype(np.float32)
    my = ((back[1, 0] * u2 + back[1, 1] * v2 + back[1, 2]) / d).astype(np.float32)
    sigma = rng.uniform(0.7, 1.3) * big.shape[0] / tall
    shade = 1 + rng.uniform(-0.15, 0.15) * nx + rng.uniform(-0.15, 0.15) * ny - 0.2 * (nx * nx + ny * ny)
    sensor = np.zeros((ch, cw), np.float32)
    for c, spots in enumerate((((0, 0),), ((0, 1), (1, 0)), ((1, 1),))):     # RGGB
        part = cv2.GaussianBlur(np.where(third == c, big, 0).astype(np.float32) * 3 / 0.9, (0, 0), sigma)
        seen = cv2.remap(part, mx, my, cv2.INTER_LINEAR, borderValue=0.05)
        for i, j in spots:
            sensor[i::2, j::2] = seen[i::2, j::2]
    sensor *= 0.75 * shade
    full = 3000                                                             # electrons at white
    sensor += rng.standard_normal(sensor.shape).astype(np.float32) * np.sqrt(np.maximum(sensor, 0) / full + 1e-6)
    raw = (np.clip(sensor, 0, 1) * 65535).astype(np.uint16)
    rgb = cv2.demosaicing(raw, cv2.COLOR_BayerBG2BGR).astype(np.float32) / 65535
    return jpeg((255 * np.clip(rgb, 0, 1) ** (1 / 2.2) + 0.5).astype(np.uint8), 90)


def clean(photo):
    """Scanner-app look: background divided out and pushed to white."""
    g = cv2.cvtColor(photo, cv2.COLOR_BGR2GRAY)
    back = cv2.GaussianBlur(cv2.dilate(shrink(g, 800), np.ones((9, 9), np.uint8)), (0, 0), 8)
    flat = g / np.maximum(cv2.resize(back, g.shape[::-1]).astype(np.float32), 1)
    return (np.clip((flat - 0.35) / 0.5, 0, 1) * 255).astype(np.uint8)


def print_scan(img, rng, single_dots=True):
    """600 dpi black-only laser print, then a 300 dpi grey scan. Real printers differ in whether a lone
    600 dpi dot leaves toner, which decides whether a faint tint prints at all, so both cases are run."""
    f = 600 / DPI
    big = cv2.resize(img, None, fx=f, fy=f, interpolation=cv2.INTER_LINEAR).astype(np.float32) / 255
    rank = np.array([[34, 25, 26, 27, 28, 35], [24, 13, 14, 15, 16, 29], [23, 12, 1, 2, 17, 30],
                     [22, 11, 4, 3, 18, 31], [33, 10, 9, 20, 19, 32], [36, 21, 8, 7, 6, 5]], np.float32) - 1
    h, w = big.shape
    cells = np.repeat(np.repeat(rng.random((h // 6 + 1, w // 6 + 1), np.float32), 6, 0), 6, 1)[:h, :w]
    ink = (1 - big) > (np.tile(rank, (h // 6 + 1, w // 6 + 1))[:h, :w] + cells) / 36
    if not single_dots:
        ink &= cv2.filter2D(ink.astype(np.uint8), -1, np.array([[0, 1, 0], [1, 0, 1], [0, 1, 0]], np.uint8)) > 0
    seen = cv2.GaussianBlur(1 - 0.92 * ink.astype(np.float32), (0, 0), 1.1)
    m = cv2.getRotationMatrix2D((w / 2, h / 2), rng.uniform(-1, 1), 0.5)
    m[:, 2] += (w // 2 + 60) / 2 - w / 2, (h // 2 + 60) / 2 - h / 2
    seen = cv2.warpAffine(cv2.GaussianBlur(seen, (0, 0), 0.8), m, (w // 2 + 60, h // 2 + 60), flags=cv2.INTER_LINEAR, borderValue=1.0)
    out = 255 * np.clip(seen, 0, 1) ** (1 / 1.8) * 0.97 + rng.standard_normal(seen.shape) * 1.5
    return jpeg(np.clip(out, 0, 255).astype(np.uint8), 85)


CAPTURES = {
    "screenshot": lambda p, rng: p,
    "screenshot, resized to 1600 px, JPEG 70": lambda p, rng: jpeg(shrink(p, 1600), 70),
    "photo of a sharp screen (page 1900 px tall)": lambda p, rng: screen_photo(p, rng, 1900),
    "photo of a 1080p screen (page 1000 px tall)": lambda p, rng: screen_photo(p, rng, 1000),
    "same 1080p photo, resized to 1600 px, JPEG 70": lambda p, rng: jpeg(shrink(screen_photo(p, rng, 1000), 1600), 70),
    "photo of a sharp screen, scanner-app filter": lambda p, rng: clean(screen_photo(p, rng, 1900)),
    "print and scan, lone dots kept": print_scan,
    "print and scan, lone dots lost": lambda p, rng: print_scan(p, rng, single_dots=False),
}


# ---------------------------------------------------------------- reading

def grey(img):
    return img if img.ndim == 2 else cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)


def align(photo, neutral, up):
    """The photo laid over the reference page at `up` times its size, and which page pixels the photo
    shows; None when it cannot be matched."""
    cv2.setRNGSeed(1)                                  # the matcher draws random numbers: same photo, same answer
    g = grey(photo)
    # small and blurred, so that whole words are matched: single letters repeat all over a page
    fs = min(1.0, 1000 / max(g.shape))
    small, ref = (cv2.GaussianBlur(cv2.resize(v, None, fx=f, fy=f, interpolation=cv2.INTER_AREA), (0, 0), 2.0)
                  for v, f in ((g, fs), (neutral, 0.35)))
    sift = cv2.SIFT_create(12000, contrastThreshold=0.01)
    ka, da = sift.detectAndCompute(ref, None)
    kb, db = sift.detectAndCompute(small, None)
    if db is None or len(kb) < 20:
        return None
    pairs = [m for m, *n in cv2.FlannBasedMatcher({"algorithm": 1, "trees": 4}, {"checks": 48}).knnMatch(da, db, k=2)
             if n and m.distance < 0.85 * n[0].distance]
    if len(pairs) < 20:
        return None
    a = np.float32([ka[m.queryIdx].pt for m in pairs]) / 0.35
    b = np.float32([kb[m.trainIdx].pt for m in pairs]) / fs
    hom, ok = cv2.findHomography(a, b, cv2.RANSAC, 10.0, maxIters=20000, confidence=0.9999)
    if hom is None or ok.sum() < 20:
        return None
    v, u = np.mgrid[0:H, 0:W].astype(np.float32)
    dx = dy = np.zeros_like(u)

    def lay(scale):
        size = (scale * W, scale * H)
        x, y = (cv2.resize(m, size, interpolation=cv2.INTER_LINEAR) for m in (u + dx, v + dy))
        d = hom[2, 0] * x + hom[2, 1] * y + hom[2, 2]
        mx = ((hom[0, 0] * x + hom[0, 1] * y + hom[0, 2]) / d).astype(np.float32)
        my = ((hom[1, 0] * x + hom[1, 1] * y + hom[1, 2]) / d).astype(np.float32)
        return cv2.remap(g, mx, my, cv2.INTER_CUBIC, borderValue=255), (mx >= 0) & (my >= 0) & (mx < g.shape[1]) & (my < g.shape[0])

    for step in (110, 110, 75):                        # local corrections: lens distortion, paper, model error
        flat = lay(1)[0]
        ny, nx = H // step, W // step
        shift = np.zeros((2, ny, nx), np.float32)
        weight = np.full((ny, nx), 1e-3, np.float32)
        window = cv2.createHanningWindow((step, step), cv2.CV_32F)
        for i in range(ny):
            for j in range(nx):
                cut = np.s_[i * step:(i + 1) * step, j * step:(j + 1) * step]
                if neutral[cut].std() > 20:
                    (sx, sy), peak = cv2.phaseCorrelate(neutral[cut].astype(np.float32), flat[cut].astype(np.float32), window)
                    if peak > 0.1 and max(abs(sx), abs(sy)) < 10:
                        shift[:, i, j], weight[i, j] = (sx, sy), peak
        mass = cv2.GaussianBlur(weight, (0, 0), 0.8)
        field = [cv2.resize(cv2.GaussianBlur(s * weight, (0, 0), 0.8) / mass, (W, H), interpolation=cv2.INTER_CUBIC) for s in shift]
        dx, dy = dx + field[0], dy + field[1]
    flat, shown = lay(1)
    look = [cv2.resize(m, (W // 2, H // 2), interpolation=cv2.INTER_AREA)[cv2.resize(shown.astype(np.uint8), (W // 2, H // 2)) > 0]
            for m in (flat, neutral)]
    if not len(look[0]) or not np.corrcoef(*look)[0, 1] > 0.6:
        return None
    return (flat if up == 1 else lay(up)[0]), shown


def read(photo, spec):
    """One guess per position (0 or 1, -1 when the photo does not show it), or None when the page cannot be matched."""
    neutral, zero, one, boxes, reads, _, paper = spec
    shading = paper is not None or (reads == boxes).all()
    if shading:                                         # smooth out screen stripes and print dots first
        photo = cv2.GaussianBlur(grey(photo), (0, 0), max(0.1, max(photo.shape) / 2200))
    laid = align(photo, neutral, 1 if shading else 2)
    if laid is None:
        return None
    flat, shown = laid
    corners = [(r[0], r[1], r[0] + r[2] - 1, r[1] + r[2] - 1) if len(r) == 3 else (r[0], r[1], r[2] - 1, r[3] - 1) for r in reads]
    seen = np.array([shown[[y0, y0, y1, y1], [x0, x1, x0, x1]].all() for x0, y0, x1, y1 in corners])
    return np.where(seen, symbols(flat, spec, shading), -1)


def symbols(flat, spec, shading):
    _, zero, one, _, reads, _, paper = spec
    if paper is not None:
        small = flat.astype(np.float32)
        out = []
        for x, y, s in reads:
            half = s // 2
            a, b = np.s_[y:y + s, x:x + half], np.s_[y:y + s, x + half:x + s]
            out.append(small[a][paper[a]].mean() - small[b][paper[b]].mean())
        return (np.array(out) > 0).astype(int)
    if shading:                                        # stroke weight: ink of a letter against its neighbours
        small = 255 - flat.astype(np.float64)
        ink = lambda img: np.array([img[y0:y1, x0:x1].sum() for x0, y0, x1, y1 in reads])
        paper_level = cv2.blur(cv2.erode(small, np.ones((25, 25), np.uint8)), (75, 75))      # darkness of bare paper nearby
        small = small - paper_level
        got = ink(small)
        lo, hi = ink(255.0 - zero), ink(255.0 - one)
        mid = (lo + hi) / 2
        near = np.ones(41)
        return (got * np.convolve(mid, near, "same") > mid * np.convolve(got, near, "same")).astype(int)
    both = [cv2.resize(v, (2 * W, 2 * H), interpolation=cv2.INTER_CUBIC) for v in (zero, one)]
    out, pad = [], 7
    for x0, y0, x1, y1 in 2 * reads:
        window = flat[y0 - pad:y1 + pad, x0 - pad:x1 + pad]
        score = [cv2.matchTemplate(window, v[y0:y1, x0:x1], cv2.TM_CCOEFF_NORMED).max() for v in both]
        out.append(int(score[1] > score[0]))
    return np.array(out)


def capture(job):
    """Wrong symbols per strength for one simulated capture: (kind, name, marked?, [(wrong, positions)])."""
    kind, name, seed, marked = job
    cv2.setNumThreads(1)
    spec, bits = page(kind), secret(kind)
    rng = np.random.default_rng([seed, KINDS.index(kind), list(CAPTURES).index(name)])
    got = read(CAPTURES[name](assemble(kind, bits) if marked else spec[0], rng), spec)
    wrong = np.ones(len(bits), bool) if got is None else got != bits
    return kind, name, marked, got is not None, [(int(wrong[spec[5] == s].sum()), int((spec[5] == s).sum())) for s in range(len(STRENGTHS[kind]))]


# ---------------------------------------------------------------- how long a codeword must be

GRID = (256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 8192, 12288, 16384)
ERRORS = (0.0, 0.01, 0.02, 0.05, 0.1, 0.15, 0.2, 0.25, 0.3)


def needed(job):
    """Shortest length on GRID that names a leaker in at least 95 % of runs, for the worst mixing strategy."""
    c, vectors, runs = job
    rng, py = np.random.default_rng(c), random.Random(c)
    hits = np.zeros((len(ERRORS), 5, len(GRID)))
    for _ in range(vectors):
        bias = draw_bias(GRID[-1], c, py)
        z = np.array([threshold_for(bias[:m], 1e-6, 2 * 1000 * 10) for m in GRID], float)
        p = np.array(bias) / P_ONE
        gain, loss = (np.array([[_weights(P_ONE - b)[i], _weights(b)[i]] for b in bias], float).T for i in (0, 1))
        for _ in range(runs):
            x = (rng.random((c, len(p))) < p).astype(int)
            ones = x.sum(0)
            coin = rng.integers(0, 2, len(p))
            mixes = [np.where(2 * ones == c, coin, 2 * ones > c), np.where(2 * ones == c, coin, 2 * ones < c),
                     x[rng.integers(0, c, len(p)), np.arange(len(p))], coin, np.ones(len(p), int)]
            noise = rng.random(len(p))
            for a, y in enumerate(mixes):
                y = np.where(ones == 0, 0, np.where(ones == c, 1, y)).astype(int)
                for e, rate in enumerate(ERRORS):
                    f = y ^ (noise < rate)
                    s = np.where(x == f, np.choose(f, gain), -np.choose(f, loss)).cumsum(1)
                    hits[e, a] += s[:, np.array(GRID) - 1].max(0) > z
    worst = hits.min(1) / (vectors * runs)
    return c, [next((m for m, h in zip(GRID, row) if h >= 0.95), None) for row in worst]


def lookup(table, error):
    """Length for the next higher tabulated error rate."""
    return next((m for e, m in zip(ERRORS, table) if e >= error - 1e-9), None)


# ---------------------------------------------------------------- commands

def pages_needed(length, positions):
    return "over the table" if length is None else f"{length / positions:.1f}"


def simulate():
    # seeds 100 and up: the decoder was debugged on seed 0
    jobs = [(k, n, 100 + s, True) for k in KINDS for n in CAPTURES for s in range(1 if n.startswith("screenshot") else SHOTS)]
    jobs += [(k, "photo of a sharp screen (page 1900 px tall)", 100, False) for k in KINDS]
    jobs.sort(key=lambda j: "screen " not in j[1])
    results = {}
    with ProcessPoolExecutor(4) as pool:
        lengths = [pool.submit(needed, (c, 5, 20)) for c in (1, 2, 3, 5)]
        for kind, name, marked, matched, cells in pool.map(capture, jobs):
            results.setdefault((kind, name if marked else "control"), []).append((matched, cells))
        lengths = dict(f.result() for f in lengths)
    lines = ["# [SYNTHETIC] How many two-version positions a text page carries", "",
             "Generated by `scripts/page_capacity.py`. One A4 page, 11 pt serif text, "
             f"{len(layout()[0])} letters. Captures are **simulated**, {SHOTS} random ones per cell (screenshots are exact, one). "
             "Reading is informed (both versions of the page are known). An error rate of 50 % means nothing was read. "
             "Range: best and worst capture. Each strength is on about a quarter of the positions, so 0.0% for words means none wrong in about 100 per capture. "
             "Nobody has judged how visible these marks are, and deliberate removal is not measured.", ""]
    best = {}
    for kind in KINDS:
        spec = page(kind)
        unit, what = UNIT[kind]
        lines += [f"## {kind}: {len(spec[3])} positions per page", "",
                  "| Capture | " + " | ".join(f"{s * unit:.2g} {what}" for s in STRENGTHS[kind]) + " |",
                  "|---|" + "---|" * len(STRENGTHS[kind])]
        for name in [*CAPTURES, "control"]:
            runs = results[kind, name]
            row = []
            for s in range(len(STRENGTHS[kind])):
                rates = [cells[s][0] / cells[s][1] for _, cells in runs]
                mean = sum(cells[s][0] for _, cells in runs) / sum(cells[s][1] for _, cells in runs)
                best[kind, name, s] = max(rates)
                row.append(f"{mean:.1%}" + (f" ({min(rates):.1%} to {max(rates):.1%})" if f"{min(rates):.1%}" != f"{max(rates):.1%}" else ""))
            lost = sum(not m for m, _ in runs)
            label = "control: photo of a page with no mark" if name == "control" else name
            lines.append(f"| {label}" + (f" ({lost} of {len(runs)} not matched)" if lost else "") + " | " + " | ".join(row) + " |")
        lines.append("")
    lines += ["## Codeword length needed", "",
              "Shortest tested length that names at least one leaker in 95 % of 100 runs under the worst of five mixing strategies, with "
              "the chance of naming an innocent person capped at 1e-6 over 1,000 receipts and 10 judged copies.", "",
              "| Leakers | " + " | ".join(f"{e:.0%} errors" for e in ERRORS) + " |", "|---|" + "---|" * len(ERRORS)]
    lines += [f"| {c} | " + " | ".join(str(m or f"over {GRID[-1]}") for m in lengths[c]) + " |" for c in lengths]
    lines += ["", "## Pages needed", "",
              "Length above, at the **worst** capture's error rate rounded up to the next tabulated rate, divided by the positions on a page. "
              "Errors are taken as independent. A bad dealer costs four segments (EMBEDDING_PROTOCOL.md).", "",
              "| Method | Strength | Screen: worst error | 2 leakers | 2 leakers, 1 bad dealer | 5 leakers | Print: worst error | 2 leakers | 2 leakers, 1 bad dealer | 5 leakers |",
              "|---|---|---|---|---|---|---|---|---|---|"]
    for kind in KINDS:
        n, (unit, what) = len(page(kind)[3]), UNIT[kind]
        for s, strength in enumerate(STRENGTHS[kind]):
            row = f"| {kind} | {strength * unit:.2g} {what} |"
            for printed in (False, True):
                e = max(best[kind, name, s] for name in CAPTURES if name.startswith("print") == printed)
                two, five = lookup(lengths[2], e), lookup(lengths[5], e)
                row += f" {e:.1%} | {pages_needed(two, n)} | {pages_needed(two and 4 * two, n)} | {pages_needed(five, n)} |"
            lines.append(row)
    OUT.write_text("\n".join([*lines, ""]), encoding="utf-8")
    print(OUT.read_text(encoding="utf-8"))


def make(folder):
    folder.mkdir(parents=True, exist_ok=True)
    sheets = []
    for n, kind in enumerate(KINDS):
        img = Image.fromarray(assemble(kind, secret(kind)))
        img.save(folder / f"page{n}-{kind}.png", dpi=(DPI, DPI))
        sheets.append(img)
    sheets[0].save(folder / "all-pages.pdf", save_all=True, append_images=sheets[1:], resolution=DPI, quality=100)
    parts = {f"{k}-{i}": a for k in KINDS for i, a in enumerate((*page(k), secret(k))) if a is not None}
    np.savez_compressed(folder / "key.npz", **parts)
    print(f"{len(sheets)} pages in {folder}")


def read_real(folder, photos):
    key = np.load(folder / "key.npz", allow_pickle=False)
    finder = cv2.aruco.ArucoDetector(cv2.aruco.getPredefinedDictionary(cv2.aruco.DICT_4X4_50))
    failed = 0
    for path in photos:
        photo = cv2.imread(str(path))
        if photo is None:
            print(f"{path}: not an image this can open (export HEIC as JPEG)")
            failed += 1
            continue
        ids = finder.detectMarkers(photo)[1]
        ids = [] if ids is None else [int(i) for i in np.ravel(ids) if i < len(KINDS)]
        if not ids:
            print(f"{path}: page marker not found; counts as unread")
            failed += 1
            continue
        kind = KINDS[ids[0]]
        *spec, bits = (key[f"{kind}-{i}"] if f"{kind}-{i}" in key else None for i in range(8))
        got = read(photo, spec)
        if got is None:
            print(f"{path}: {kind}: page could not be matched; counts as unread")
            failed += 1
            continue
        unit, what = UNIT[kind]
        cells = []
        for i, s in enumerate(STRENGTHS[kind]):
            here = (spec[5] == i) & (got >= 0)
            cells.append(f"{s * unit:.2g}: " + (f"{(got != bits)[here].mean():.1%} of {here.sum()}" if here.any() else "none"))
        print(f"{path}: {kind}, {(got >= 0).mean():.0%} of the positions are in the photo; errors by strength ({what}): " + ", ".join(cells))
    return int(failed > 0)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("command", nargs="?", choices=("simulate", "make", "read"), default="simulate")
    ap.add_argument("folder", nargs="?", type=Path)
    ap.add_argument("photos", nargs="*", type=Path)
    args = ap.parse_args()
    if args.command == "simulate":
        simulate()
        return 0
    if args.folder is None or (args.command == "read" and not args.photos):
        ap.error(f"{args.command} needs a folder" + (" and photos" if args.command == "read" else ""))
    return read_real(args.folder, args.photos) if args.command == "read" else make(args.folder) or 0


if __name__ == "__main__":
    sys.exit(main())
