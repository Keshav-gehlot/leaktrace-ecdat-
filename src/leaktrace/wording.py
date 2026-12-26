"""RESEARCH PROTOTYPE: a recipient's mark made of words, for places where two wordings say the same.

"for example" in one copy is "for instance" in another, "3 May 2026" is "May 3, 2026" and "40%" is "40 percent". Unlike shifted letters (``lettermark.py``) such a mark is still
there after copying the text, clearing the formatting, retyping, or a photo with text recognition. It is gone when
somebody rewrites the sentences. Two people who compare their copies see where they differ (docs/PERSONAL_COPIES.md).

The owner of the document decides: ``places`` lists what could be swapped, with the words around it, and only places the
owner keeps are used (``prepare``). A wording that changes the meaning is a mistake no program notices.

Files: Word (.docx) and plain text. ``read`` takes the plain text of a leaked copy in any format. Where the words around a
place are missing or neither wording stands there, the symbol is None, never guessed.

Not reviewed. Delivery and scoring are the candidate in docs/paper/EMBEDDING_PROTOCOL.md, direction 5.
"""

from __future__ import annotations

import difflib
import re
from collections import defaultdict
from dataclasses import dataclass
from html import escape, unescape
from typing import Collection, Iterable, Sequence

from .lettermark import _TOKEN, MarkError, Skeleton, _with, _xml

# (wording, other wording, whether the second may be swapped for the first as well)
PAIRS = tuple((a.strip(), b.strip(), both == "=") for a, both, b in (re.split(r"\s([=>])\s", p) for p in """
for example = for instance|in addition = additionally|because of = due to|prior to > before|subsequently = afterwards|therefore = consequently
in the event of > in case of|at the moment > at present|currently = at present|with regard to = with respect to|in accordance with = in line with
a number of > several|a large number of > many|as soon as possible = without delay|make sure that = ensure that|makes sure that = ensures that
each month = every month|each year = every year|each day = every day|each week = every week|almost = nearly|often = frequently|rarely = seldom
usually = normally|mainly = mostly|entirely = completely|quickly = rapidly|immediately = at once|at least one = one or more|no later than = not later than
in total = altogether|especially > particularly|sufficient > enough|regarding = concerning|carry out = perform|carried out = performed
carries out = performs|carrying out = performing|in spite of = despite|as a result = as a consequence|in most cases > mostly|is able to > can
are able to > can|was able to > could|were able to > could|during the course of > during|in the course of > during|per cent = percent|toward = towards
among = amongst|although > though|even though > although|upon > on|in the near future > soon|on a regular basis = regularly|on a daily basis > daily
at the same time = simultaneously|more than > over|less than > under|close to > near|whereas > while|per year > a year|per month > a month
per day > a day|per week > a week|e-mail = email|approximately = roughly|begin > start|begins > starts|obtain > get|assist > help|additional > further
entire > whole|in order to > to|whether or not > whether|on the other hand = by contrast|with the exception of = except for|the majority of = most of
as well as > and|require > need|requires > needs|shortly after = soon after|shortly before = just before|previously > earlier|purchased > bought
over the past > in the past|over the last > in the last|to date = so far
each other = one another|anyone = anybody|everyone = everybody|someone = somebody|has to > must|such as > like|whilst > while
together with = along with|largely > mostly|primarily > mainly|chiefly > mainly|particularly > especially|generally = in general|perhaps = maybe
wholly > completely|demonstrates > shows|demonstrate > show|indicates > shows|indicate > show
select = choose|selects = chooses|selected = chosen|various > different|numerous > many|commence > begin|commences > begins|utilize > use
utilizes > uses|utilized > used|attempt to > try to|attempts to > tries to|attempted to > tried to|in the absence of > without
with the help of = with the aid of|by means of > through|as though = as if|initially = at first|at the beginning of = at the start of
in light of = in view of|for the purpose of > for|first of all > first|sometimes = at times|occasionally > sometimes|once again = once more
in advance = beforehand|all of the > all the|both of the > both|outside of > outside|United Kingdom > UK|European Union > EU
United Nations > UN|kilometres > km|kilometers > km|kilograms > kg|possibly > perhaps
""".replace("\n", "|").strip("|").split("|")))
# The same number, date or word in another form, where the words next to it allow that.
_SMALL = "two three four five six seven eight nine ten eleven twelve".split()
_MONTH = "(January|February|March|April|May|June|July|August|September|October|November|December)"
_LEAD = r"(?<![\w.,:/$\u20ac\u00a3#%-])(?<!\b[Aa] )(?<!\b[Aa]n )"
_FORMS = tuple((re.compile(p), other) for p, other in (
    (_LEAD + rf"(\d\d?) {_MONTH} (\d{{4}})(?![\w-])", lambda m: f"{m[2]} {m[1]}, {m[3]}"),
    (_LEAD + rf"{_MONTH} (\d\d?), (\d{{4}})(?![\w-])", lambda m: f"{m[2]} {m[1]} {m[3]}"),
    (_LEAD + r"(\d+(?:\.\d+)?) ?%(?!\w)", lambda m: f"{m[1]} percent"),
    (_LEAD + r"(\d+(?:\.\d+)?) per ?cent(?!\w)", lambda m: f"{m[1]}%"),
    (r"(?<![\w.,:/-])\d\d?,\d{3}(?![\w,-]|\.\d)", lambda m: m[0].replace(",", "")),
    (_LEAD + rf"({'|'.join(_SMALL)})(?= [a-z]{{4,}})(?! (?:hundred|thousand|million|billion|trillion|dozen|percent|times)\b)", lambda m: str(_SMALL.index(m[1]) + 2)),
    (r"(?<=[a-z] )(?<!\b[Aa] )(?<!\b[Aa]n )([2-9]|1[0-2])(?= [a-z]{4,})(?! (?:hundred|thousand|million|billion|trillion|dozen|percent|times)\b)", lambda m: _SMALL[int(m[1]) - 2]),
    (r"(?<![\w-])(about|around)(?= \d)", lambda m: "around" if m[1] == "about" else "about"),
    (r"(?<![\w-])([Hh]owever|[Nn]evertheless)(?=,)", lambda m: {"h": "nevertheless", "H": "Nevertheless", "n": "however", "N": "However"}[m[1][0]]),
    (r"(?<![\w-])(each|every)(?= [a-z]{4,})(?! (?:other|have|were|will|with|time|from|must|should|would|could|into)\b)", lambda m: "every" if m[1] == "each" else "each"),
))
# "Section 2 applies" and "two or three days" stay as they are
_NAMED = re.compile(r"\b(?:pages?|sections?|articles?|clauses?|tables?|figures?|chapters?|parts?|steps?|items?|no|numbers?|levels?|versions?|paragraphs?|annex|appendix|phases?|types?|"
                    r"category|grades?|class|groups?|questions?|points?|rooms?|rules?|schedules?|stages?|tiers?|units?|lots?|day|week|months?|year|minus|plus|times|over|by|"
                    rf"(?:{'|'.join(_SMALL)}|one|\d+) (?:or|to|and)) $", re.I)
AROUND = 6              # so many words on each side of a place are compared to find it again
APART = 4               # at least so many words between two places
_OWN = re.compile(r"[^\W_](?:[\w '\u2019,-]{0,58}[^\W_])?")
_WORD = re.compile(r"[^\W_]+(?:['-][^\W_]+)*")
_TAG = re.compile(r"<[^>]*>")
_SHOWN = re.compile(r"(<w:t(?: [^>]*)?>)([^<]*)(?=</w:t>)")


@dataclass(frozen=True)
class Place:
    n: int
    before: str
    here: str
    other: str
    after: str


def _load(data: bytes) -> tuple[bool, str]:
    """(whether it is a Word file, its text with or without tags)"""
    if data[:4] == b"PK\x03\x04":
        return True, _xml(data)
    try:
        start = data.lstrip()[:12].lower()      # a skeleton may begin with a gap
        if start.startswith((b"%pdf-", b"{\\rtf", b"<")) and start != b"<?leaktrace ":      # text to a computer, not to a reader
            raise MarkError("a mark made of words needs a Word file (.docx) or plain text")
        return False, data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise MarkError("a mark made of words needs a Word file (.docx) or plain text") from e


def _store(data: bytes, word: bool, text: str) -> bytes:
    return _with(data, text) if word else text.encode("utf-8")


def _options(own: Iterable[tuple[str, str]]) -> dict[str, str]:
    out = {}
    for a, b in own:
        a, b = a.strip(), b.strip()
        if not _OWN.fullmatch(a) or not _OWN.fullmatch(b) or a.casefold() == b.casefold():
            raise MarkError(f"not a pair of wordings: {a!r} and {b!r}. Use two different ones of letters, digits and spaces, up to 60 characters")
        out.setdefault(a.lower(), b)            # not casefold: "stra\u00dfe" would become "strasse", which is not in the text
        out.setdefault(b.lower(), a)
    for a, b, both in PAIRS:
        out.setdefault(a.lower(), b)
        if both:
            out.setdefault(b.lower(), a)
    return out


def _find(word: bool, text: str, own: Iterable[tuple[str, str]]) -> list[tuple[int, int, str, str]]:
    """[(start, end, wording, other wording)] in the order of the text."""
    options = _options(own)
    any_of = re.compile(r"(?<![\w-])(?:" + "|".join(sorted(map(re.escape, options), key=len, reverse=True)) + r")(?![\w-])", re.I)
    out, last = [], None
    for part in _SHOWN.finditer(text) if word else [None]:
        start, inside = (part.start(2), part.group(2)) if part else (0, text)
        found = [(m, None) for m in any_of.finditer(inside)] + [(m, form(m)) for p, form in _FORMS for m in p.finditer(inside)]
        for m, other in sorted(found, key=lambda x: (x[0].start(), -x[0].end())):
            here = m.group()
            if other is None:
                other = options.get(here.lower())
                if other is None:               # re.I also takes the Turkish i without a dot for an i
                    continue
                if here[0].isupper():
                    other = other[0].upper() + other[1:]
            elif (here in _SMALL or other in _SMALL) and _NAMED.search(inside[max(0, m.start() - 40):m.start()]):
                continue
            if re.search(r"\ban? $", inside[max(0, m.start() - 4):m.start()], re.I) and (here[0].lower() in "aeiou") != (other[0].lower() in "aeiou"):
                continue                        # "a sufficient" cannot become "a enough"
            at = start + m.start()
            if last is not None and len(_words(_TAG.sub(" ", text[last:at]))) < APART:
                continue
            out.append((at, last := at + len(here), here, other))
    return out


def _words(text: str) -> list[str]:
    return _WORD.findall(text.replace("\u2019", "'").replace("\u00ad", "").casefold())


def places(data: bytes, own: Iterable[tuple[str, str]] = ()) -> list[Place]:
    """What could be swapped, for the owner to look at. ``own`` are further pairs of wordings, tried first."""
    word, text = _load(data)
    plain = lambda s: " ".join(unescape(_TAG.sub(" ", s)).split())
    return [Place(n, plain(re.sub(r"^[^<]*>", "", text[max(0, a - 400):a]))[-60:], here, other, plain(re.sub(r"<[^>]*$", "", text[b:b + 400]))[:60])
            for n, (a, b, here, other) in enumerate(_find(word, text, own))]


def prepare(data: bytes, keep: Collection[int] | None = None, own: Iterable[tuple[str, str]] = ()) -> tuple[Skeleton, list[tuple[bytes, bytes]]]:
    """(the document with numbered gaps, both wordings of every gap): version 0 is what the document says. ``keep``: the numbers of ``places`` to use."""
    word, text = _load(data)
    if "<?leaktrace" in text:
        raise MarkError("the document already has numbered gaps")
    out, versions, end = [], [], 0
    for n, (a, b, here, other) in enumerate(_find(word, text, own)):
        if keep is None or n in keep:
            out += [text[end:a], f"<?leaktrace {len(versions)}?>"]
            versions.append((here.encode(), (escape(other, quote=False) if word else other).encode()))
            end = b
    return Skeleton(_store(data, word, "".join(out) + text[end:]), len(versions)), versions


def _parts(skeleton: Skeleton, blocks: int) -> tuple[bool, str]:
    word, text = _load(skeleton.data)
    if not [int(n) for n in _TOKEN.findall(text)] == list(range(blocks)) == list(range(skeleton.positions)):
        raise MarkError("the blocks do not fit the document")
    return word, text


def assemble(skeleton: Skeleton, blocks: Sequence[bytes]) -> bytes:
    """Run by the recipient: the document in its own wording."""
    word, text = _parts(skeleton, len(blocks))
    return _store(skeleton.data, word, _TOKEN.sub(lambda m: blocks[int(m.group(1))].decode("utf-8"), text))


def _like(a: str, b: str) -> float:
    """1 for the same word, a little less for one with a letter misread by text recognition, else 0."""
    if a == b:
        return 1.0
    close = difflib.SequenceMatcher(None, a, b, autojunk=False).ratio() if len(a) > 3 and len(b) > 3 and abs(len(a) - len(b)) < 3 else 0.0
    return close if close >= .75 else 0.0


def read(skeleton: Skeleton, versions: Sequence[tuple[bytes, bytes]], copy: str) -> list[int | None]:
    """The symbols in the text of a leaked copy: for every place which of the two wordings stands there between the same words, or None."""
    word, text = _parts(skeleton, len(versions))
    pieces = _TOKEN.split(text)[::2]
    around = [_words(unescape(_TAG.sub(" ", p)) if word else p) for p in pieces]
    theirs, where = _words(copy), defaultdict(list)
    for i, two in enumerate(zip(theirs, theirs[1:])):
        where[two].append(i)
    out: list[int | None] = []
    for before, after, pair in zip(around, around[1:], versions):
        before, after = before[-AROUND:], after[:AROUND]
        need = max(3, round(.6 * (len(before) + len(after))))
        best = [0.0, 0.0]
        for v, wording in enumerate(_words(unescape(w.decode("utf-8", "replace"))) for w in pair):
            line, gap = [*before, *wording, *after], range(len(before), len(before) + len(wording))
            starts = {i - k for k, two in enumerate(zip(line, line[1:])) if k not in gap or k + 1 not in gap for i in where[two]}
            for s in starts:
                if s + gap.start < 0 or s + gap.stop > len(theirs):
                    continue
                here = [_like(theirs[s + k], line[k]) for k in gap]
                if not all(here):
                    continue
                same = [0 <= s + k < len(theirs) and _like(theirs[s + k], w) > 0 for k, w in enumerate(line)]
                left, right = sum(same[:gap.start]), sum(same[gap.stop:])
                if left + right >= need and (left or not before) and (right or not after):
                    best[v] = max(best[v], left + right + min(here))
        # "among" is like "amongst": the better one counts, and only if it is clearly better
        out.append(None if abs(best[0] - best[1]) < .05 else int(best[1] > best[0]))
    return out
