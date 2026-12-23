"""A second, weaker look for copies that were rewritten in other words or translated. Only the server does it, and only to give a hint.

leakwatch.py compares letters, so somebody who rewrites every sentence gets past it. Names, numbers and
technical words mostly survive a rewrite, and those that stood near each other still do. This module keeps,
for every stretch of a document, which two uncommon words stand near each other, and asks how many of a
suspect's pairs one stretch has.

A translation keeps no words at all, but numbers and most names come through it. So a third look asks which two of them
stand near each other, and compares only passages in different languages. It needs a text with names and figures in it.

What comes out is a "possible rewrite", never a match: two people who write about the same subject share
such pairs too. scripts/reworded_experiment.py measures both, on texts nobody made for LeakTrace.
- English, German, French, Spanish, Portuguese and Dutch. Other languages have other common words and were not measured, so
  nothing is said about them. The look for translations works between any two languages that write names in the same letters.
- At least WINDOW / 2 uncommon words, about 80 words of text. Shorter texts say too little.
- Pairs of plain words could be guessed from a hash, so they are hashed with a key that stays on the server,
  and devices never get them.
- Only for files somebody hands in and for public pages. A hint this weak is no reason to log anything about a
  person's own device, mail or Drive.
"""

from __future__ import annotations

import hashlib
import itertools
import re
import sys
import unicodedata
from array import array
from collections.abc import Iterable

from .extract import text_of

NEAR = 4            # a word is paired with this many uncommon words after it
WINDOW = 80         # uncommon words that are judged together, about 160 words of text
STEP = 40           # stretches of a document and of a suspect start this many words apart
THRESHOLD = 0.25    # share of a stretch's pairs that one stretch of the document must have
SHARE = 0.25        # share of a language's common words from which a stretch counts as written in it
MAX_WORDS = 400_000

PASSAGE = 300       # words that are judged together when names and numbers are compared across languages
REACH = 30          # two of them are a pair when they stand at most this many words apart
SHARED = 5          # pairs a translation must have in common with a passage; that takes at least four names or numbers
PART = 0.2          # and the share of the pairs of the passage that has fewer
FORMAT = 2 ** 64 - 2        # marks what `prints` makes today; anything else is made again

# The 150 most frequent words of each language: they stand near each other in every text. English from the Brown corpus; the
# others are the most frequent words of speeches in the European Parliament that an old Bible translation often has too, so that
# neither "commission" nor "lord" is among them (scripts/reworded_experiment.py makes these lists).
COMMON = {lang: frozenset(words.split()) for lang, words in {
    "en": """the of and to a in that is was he for it with as his on be s i at by this had not are but from or have
they an you which one were all her she we there would their him been has when who will t more no if out so up what said can its
about than into them only other time new some could these two may first then do man any like my now over such our me even most
made after also did many before must well af back through years where much your way down state should because long each just
people how world those mr too year little good make very men still see work own day here get old life both between being under
three never know another same last while off us might""",
    "de": """die der und in zu den dass das ich wir von für ist nicht es des auf eine im werden mit auch sie dem ein sich wird wie sind hat herr über
haben an um zur als diese einer wenn dieser aber bei uns einen muss so nach vor diesem nur noch kann zum aus was können sehr man sein
durch dies einem dieses oder frau hier ihre wurde alle mehr damit eines ihnen zwischen diesen er gibt denn am meine heute sondern dann
unsere mich unter da habe herrn doch dazu weil keine ganz geht darauf mir sagen gegen ihrer vom denen also war wurden jetzt allem frauen
wollen nun würde sollte zeit meiner ob recht schon seine wäre selbst machen darüber ohne bis soll namen wieder allen tun zwar bin ihr
lassen zwei ja worden ihren will etwas viel viele andere geben wissen daran liegt steht deren während""",
    "fr": """de la le l et à les des d que en nous est du une un dans il qui pour ce je au sur pas a qu ne par plus cette n s mais aux avec c sont vous
être ont se ces j on été si comme tout m elle fait y aussi pays bien même ou cela faire notre entre très peut son doit tous avons autres
leur ai dont soit dire donc point sans me non nos déjà aujourd hui encore sa cet contre manière ses ainsi deux mon ils où femmes car autre
elles sera part leurs afin suis temps sein avoir vue sujet droit sommes toutes effet savoir fois lieu jour toute ordre nom pourquoi dit
moi parce avant grande ici après était justice seulement sous beaucoup nouveau mois lui homme mettre depuis ceux prendre monde toujours
nombre votre paix quelques année place soient alors""",
    "es": """de la que en el y a los las del se por no una un es con para al lo ha este sobre como su más también señor esta pero si han sus consejo me
ya muy entre sin todo nos hay está todos mi son ser esto así puede parte lugar ahora tanto desde decir porque tiene hacer contra hemos
sino cuando hecho bien qué años tiempo estas nuestra he estos vez nuestro yo hoy otros sido hace dos sea mismo año dicho le mujeres mayor
medio gran eso aquí mucho algunos derecho nosotros todas además están día cada principio nombre fin uno e otro hasta antes pues tal toda
otra ni paz dar justicia haya mejor nuestras cuanto aunque mundo manera segundo siempre nuestros aún tienen muchos será cómo muchas estoy
sí después dentro les unos grandes hacia cual nada misma sean donde poco ver tengo tres puesto""",
    "pt": """de a que e o da do em se os para uma é não um no as com dos por na à das senhor ao como mais sobre nos também mas ser este muito esta ou
conselho sua já aos pelo são foi às pela tem entre há todos me isso está seu ter ainda fazer parte seja nas temos mesmo bem lugar sem só
pode aqui isto nossa vez quando será assim dizer anos deste primeiro hoje contra agora porque nosso outros suas tal grande nós foram
alguns meu ano seus lhe qual mulheres tempo pois quanto eu até maior qualquer minha desta além segundo todas dar justiça têm fim estão
nome pelos ordem dia atenção outro melhor disso sejam cada estas paz pessoas antes sempre quais poder portanto dois desde nem lado nossos
estes vezes tudo nossas favor vai toda porém mundo sido lo estou todo tanto onde""",
    "nl": """de van het en een in dat is te voor op ik die met zijn niet wij aan dit om worden ook er deze over heeft als hebben maar tot door kunnen
wordt u zal wil bij kan dan nog ons of uit zich onze al zou naar wat raad meer nu geen zij mijn zullen heer hun hier zo alle andere ten
alleen tussen maken daarom haar doen jaar mij heb veel onder ben eerste wel ze men tegen gaat gaan daar komen was waar goed omdat zeer
zeggen eens hoe plaats stellen hij grote laten nemen twee toe vrouwen ter uw na houden land zouden werd goede geven zonder tijd verder
werk deel komt hoop brengen want zien namelijk gezegd weten zelf midden genomen toch welke zodat iets mensen wereld groot weet gemaakt weg
af staan wanneer recht had gesteld jaren vergadering alles zaak waarom leven gedaan daarvan""",
}.items()}


# Capitalised words that stand in very many news and speeches, whatever they are about. They say nothing about where a text comes from.
WIDESPREAD = frozenset("""acquisition agreement agriculture america american amsterdam april arbeit association august australia australian bank bereich bericht
board brazil brazilian britain british burger buys canada canadian capital central chairman china coffee commerce commissaire commission
commissioner committee community company completes congress conseil corp council credit current december department development dividend
dlrs dutch earlier economic energy england entwicklung erika etat etats europa europaische europaischen europe european exchange export
fall february federal finance financial foreign frage fragen france french friday fund general german germany grain group gulf holdings
house however industries industry institute international jahren james january japan japanese july june kollegen kommissar kommission
london loss lower madame march market massnahmen member merger minister ministry mitgliedstaaten monday money monsieur national nine north
note november october offer oper pacific paris parlament parlaments parlement parliament payout petroleum portugal prasident president
prices prime probleme qtly quarterly rahmen raises rate reagan record reserve resources reuters revs rise sale sales savings says
secretary securities seen sees sell sells september sets share sicherheit south soviet split stake states statistics stock sugar systems
talks tampere texas thema tokyo trade treasury trust union unit united usda vorschlag washington west wheat york ziel zusammenarbeit
zusammenhang""".split())


def _stretches(text: str) -> Iterable[list[str]]:
    """The uncommon words of a text, stretch by stretch, each by the language it is in. A stretch in a language not listed is left out."""
    all_words = re.findall(r"\w+", unicodedata.normalize("NFKC", text).casefold())[:MAX_WORDS]
    upto = {lang: [0, *itertools.accumulate(w in common for w in all_words)] for lang, common in COMMON.items()}
    for lang, common in COMMON.items():
        at = [i for i, w in enumerate(all_words) if w not in common]
        for i in range(0, max(1, len(at) - WINDOW + STEP), STEP):
            part = at[i:i + WINDOW]
            if len(part) >= WINDOW // 2:
                a, b = part[0], part[-1] + 1
                here = b - a - len(part)
                if here >= SHARE * (b - a) and here == max(n[b] - n[a] for n in upto.values()):
                    yield [all_words[k] for k in part]


def _pairs(words: list[str], key: bytes) -> set[int]:
    return _hashed({(a, b) if a < b else (b, a) for i, a in enumerate(words) for b in words[i + 1:i + 1 + NEAR] if a != b}, key)


_TOKEN = re.compile(r"\d+(?:[.,'\u2019\u00a0\u202f ]\d+)*|[^\W\d_]+|[.!?:\n]")


def _plain(word: str) -> str:
    """Without accents and capitals: names lose them in some languages."""
    return "".join(c for c in unicodedata.normalize("NFKD", word) if not unicodedata.combining(c)).casefold()


def _anchors(tokens: list[str]) -> list[str]:
    """For every token the name or number that a translator would leave as it is, or nothing."""
    small, out, first = {_plain(t) for t in tokens if t[0].islower()}, [], True
    for t in tokens:
        found = ""
        if t[0].isdigit():                      # 7,300 and 7.300 and 7 300; not 2027 or 500, which stand in every text
            digits = "".join(str(unicodedata.digit(c)) for c in t if c.isdigit())
            if len(digits) > 1 and len(digits.strip("0")) > 1 and not re.fullmatch("(19|20)..", digits):
                found = digits
        elif t[0].isupper() and len(t) > 3:
            name = _plain(t)
            if not (first and name in small) and name not in WIDESPREAD and not any(name in common for common in COMMON.values()):
                found = name
        out.append(found)
        first = t in ".!?:\n"
    return out


def _names(text: str, key: bytes) -> Iterable[tuple[int, set[int]]]:
    """Passage by passage: the language (0: none of ours) and which names and numbers stand near each other."""
    tokens = _TOKEN.findall(unicodedata.normalize("NFKC", text))[:MAX_WORDS]
    anchors, tokens = [a for a, t in zip(_anchors(tokens), tokens, strict=True) if t not in ".!?:\n"], [t for t in tokens if t not in ".!?:\n"]
    for i in range(0, max(1, len(tokens) - PASSAGE // 2), PASSAGE // 2):
        here = [(n, a) for n, a in enumerate(anchors[i:i + PASSAGE]) if a]
        near = {(a, b) if a < b else (b, a) for (n, a), (m, b) in itertools.combinations(here, 2) if a != b and m - n <= REACH}
        words = [t.casefold() for t in tokens[i:i + PASSAGE] if t[0].isalpha()]
        # too short, as a list of people is, or a table of numbers, which fits every other one
        if len(near) < SHARED or len(words) < max(WINDOW, len(tokens[i:i + PASSAGE]) // 2):
            continue
        counts = [sum(w in common for w in words) for common in COMMON.values()]
        yield (1 + counts.index(max(counts)) if max(counts) >= SHARE * len(words) else 0), _hashed(near, key)


def _hashed(pairs: Iterable[tuple[str, str]], key: bytes) -> set[int]:
    return {int.from_bytes(hashlib.blake2b(f"{a}\0{b}".encode(), digest_size=8, key=key).digest(), "big") for a, b in pairs}


def prints(text: str, key: bytes) -> bytes:
    """What the server keeps of a document: how many stretches and passages, how many pairs each has and the language of
    each passage, then all pairs."""
    parts = [sorted(p) for part in _stretches(text) if (p := _pairs(part, key))]
    names = [(lang, sorted(p)) for lang, p in _names(text, _other(key))]
    return _bytes(array("Q", [FORMAT, len(parts), len(names), *map(len, parts), *(x for lang, p in names for x in (lang, len(p))),
                              *itertools.chain.from_iterable(parts), *itertools.chain.from_iterable(p for _, p in names)]))


def _other(key: bytes) -> bytes:
    return hashlib.blake2b(b"names", key=key, digest_size=32).digest()


def _bytes(numbers: array) -> bytes:
    if sys.byteorder == "big":
        numbers = numbers[:]
        numbers.byteswap()
    return numbers.tobytes()


def _numbers(kept: bytes) -> array:
    numbers = array("Q")
    numbers.frombytes(kept)
    if sys.byteorder == "big":
        numbers.byteswap()
    return numbers


class Index:
    """The kept pairs of all documents, about 30 bytes for each word."""

    def __init__(self, kept: dict[str, bytes], key: bytes) -> None:
        self.key = key
        self.docs: dict[str, array] = {}
        self.names: dict[str, list[tuple[int, set[int]]]] = {}
        for doc_id, blob in kept.items():
            if fits(blob):
                numbers = _numbers(blob)
                n, m = numbers[1], numbers[2]
                at = 3 + n + 2 * m + sum(numbers[3:3 + n])
                if n:
                    self.docs[doc_id] = array("Q", [n, *numbers[3:3 + n], *numbers[3 + n + 2 * m:at]])
                for lang, size in zip(numbers[3 + n:3 + n + 2 * m:2], numbers[4 + n:3 + n + 2 * m:2], strict=True):
                    self.names.setdefault(doc_id, []).append((lang, set(numbers[at:at + size])))
                    at += size

    def closest(self, suspect: str) -> dict[str, float]:
        """For each document, the largest share of one stretch of the suspect that one of its stretches has."""
        parts = [p for part in _stretches(suspect) if (p := _pairs(part, self.key))]
        every: set[int] = set().union(*parts)
        out: dict[str, float] = {}
        for doc_id, numbers in self.docs.items():
            at, best = 1 + numbers[0], 0.0
            shared = every.intersection(numbers[at:])
            if parts and len(shared) >= THRESHOLD * min(map(len, parts)):          # otherwise no stretch can reach it
                mine = [p & shared for p in parts]
                for n in numbers[1:at]:
                    if stretch := shared.intersection(numbers[at:at + n]):
                        best = max(best, *(len(m & stretch) / len(p) for m, p in zip(mine, parts, strict=True)))
                    at += n
            if best:
                out[doc_id] = best
        return out

    def translated(self, suspect: str) -> dict[str, float]:
        """For each document, the largest share of names and numbers near each other that a passage in another language has too."""
        mine, out = list(_names(suspect, _other(self.key))), {}
        every: set[int] = set().union(*(p for _, p in mine))
        for doc_id, passages in self.names.items() if mine else ():
            for lang, theirs in passages:
                if len(every & theirs) >= SHARED:
                    for other, p in mine:
                        same = len(p & theirs) if other != lang else 0
                        if same >= SHARED and (share := same / min(len(p), len(theirs))) >= PART:
                            out[doc_id] = max(out.get(doc_id, 0.0), share)
        return out

    def possible(self, suspect: str) -> list[tuple[str, float, bool]]:
        """Documents this text may be a rewrite of, closest first, then those it may be a translation of (True)."""
        rewrites = {d: s for d, s in self.closest(suspect).items() if s >= THRESHOLD}
        return [(d, s, False) for d, s in sorted(rewrites.items(), key=lambda x: -x[1])] + [
            (d, s, True) for d, s in sorted(self.translated(suspect).items(), key=lambda x: -x[1]) if d not in rewrites]


def fits(blob: bytes) -> bool:
    return len(blob) >= 24 and _numbers(blob[:8])[0] == FORMAT


def key(c) -> bytes:
    return hashlib.blake2b(b"leaktrace/reworded/v1", key=c.master_key, digest_size=32).digest()


def index(c) -> Index | None:
    """The index of a server's documents; those from before this module existed are read once from their kept file.
    None without a master key: nothing secret to hash with, and no kept files."""
    if not c.master_key:
        return None
    docs = {d for (d,) in c.db.q("SELECT doc_id FROM documents")}
    if c.rewrites is None or c.rewrites[0] != docs:
        kept = {d: bytes(p) for d, p in c.db.q("SELECT doc_id, prints FROM rewrites")}
        kept = {d: p for d, p in kept.items() if fits(p)}       # until 23 Dec 2026 only English was read, and no names
        for doc_id in docs - kept.keys():
            try:
                kept[doc_id] = prints(text_of(c.kept_file(doc_id)[1]), key(c))
            except (ValueError, KeyError):          # no text in it
                kept[doc_id] = prints("", key(c))
            c.db.q("INSERT INTO rewrites(doc_id, prints) VALUES (?,?) ON CONFLICT(doc_id) DO UPDATE SET prints=excluded.prints", (doc_id, kept[doc_id]))
        c.rewrites = docs, Index(kept, key(c))
    return c.rewrites[1]
