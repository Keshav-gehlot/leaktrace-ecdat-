"""How well does LeakTrace notice text that was rewritten in other words or translated? (reworded.py)

    python scripts/reworded_experiment.py FOLDER [--fetch] [--words]

Rewrites that nobody made for LeakTrace, all public:
- old and new translations of the Bible: the same passage in other words, among many passages in the same style
  (scrollmapper/bible_databases on GitHub);
- short answers that students copied, changed lightly, rewrote, or wrote by themselves from other material
  (Clough and Stevenson, "Developing a corpus of plagiarised short answers", 2011);
- speeches in the European Parliament with their official translations (europarl_raw of NLTK);
and ordinary texts that have nothing to do with each other (Brown, Reuters and Gutenberg corpora of NLTK), to
count false alarms.

The settings in reworded.py (WINDOW, NEAR, COMMON, THRESHOLD) were chosen on the parts marked "chosen on". The parts
marked "untouched" were first read by this script after that choice; only they say how well it works. For the languages besides English nothing was
chosen at all, except the frequent words, which --words makes from the speeches and the older translation of each pair.
FOLDER keeps the downloads (about 130 MB); nothing of them is in this repository.
"""
from __future__ import annotations

import csv
import io
import math
import random
import re
import sys
import tarfile
import unicodedata
import urllib.request
import zipfile
from collections import Counter, OrderedDict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from leaktrace import leakwatch, reworded  # noqa: E402

BIBLES = {v: f"https://raw.githubusercontent.com/scrollmapper/bible_databases/master/formats/csv/{v}.csv" for v in ("KJV", "YLT", "BBE", "DRC", "Rotherham", "GerSch", "GerMenge", "GerGruenewald", "FreCrampon", "FreBBB",
                                                                                                                                          "FrePGR", "SpaRV", "SpaPlatense", "PorBLivre", "PorNVA", "DutSVV", "NlCanisius1939")}
CORPORA = {c: f"https://raw.githubusercontent.com/nltk/nltk_data/gh-pages/packages/corpora/{c}.zip" for c in ("brown", "reuters", "gutenberg", "europarl_raw")}
ANSWERS = "https://codeload.github.com/deepanshu-yadav/plagiarism-detection/tar.gz/refs/heads/master"
KEY = b"experiment" * 3


def fetch(folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    for name, url in {f"{v}.csv": u for v, u in BIBLES.items()}.items() | {f"{c}.zip": u for c, u in CORPORA.items()}.items() | {("answers.tgz", ANSWERS)}:
        if not (folder / name).exists():
            print("fetching", url, flush=True)
            with urllib.request.urlopen(url, timeout=120) as r:
                (folder / name).write_bytes(r.read())


def bible(folder: Path, version: str) -> dict:
    with (folder / f"{version}.csv").open(encoding="utf-8") as f:
        return OrderedDict(((r["Book"], int(r["Chapter"]), int(r["Verse"])), r["Text"]) for r in csv.DictReader(f))


def passages(text: dict, keys: list, words: int = 300) -> list[list]:
    out, now, n = [], [], 0
    for k in keys:
        if now and (k[0] != now[-1][0] or n >= words):
            if n >= words * 5 // 6:
                out.append(now)
            now, n = [], 0
        now.append(k)
        n += len(text[k].split())
    return out


def zipped(folder: Path, name: str, which: str) -> list[str]:
    with zipfile.ZipFile(folder / f"{name}.zip") as z:
        return [z.read(n).decode("latin1") for n in sorted(z.namelist()) if re.search(which, n)]


def ask(name: str, texts: dict[str, str], suspects: list[tuple[str, str]]) -> str:
    """suspects: (the document it is a rewrite of, or its own name; its text)."""
    index = reworded.Index({d: reworded.prints(t, KEY) for d, t in texts.items()}, KEY)
    letters = leakwatch.Index()
    for d, t in texts.items():
        letters.register(d, t)
    found = already = wrong = 0
    for own, text in suspects:
        said = {m.doc_id for m in letters.match_inside(text)}
        possible = {d for d, *_ in index.possible(text)} - said          # what is recognised as a copy is no hint any more
        already += own in said
        found += own in possible or own in said
        wrong += bool(possible - {own})
    n = len(suspects)
    return f"| {name} | {already} of {n} | {found} of {n} | {wrong} of {n} |"


def translations(folder: Path, version: str, name: str, seed: int, count: int) -> str:
    old, new = bible(folder, "KJV"), bible(folder, version)
    parts = passages(old, [k for k in old if k in new])
    chosen = random.Random(1).sample(range(len(parts)), 400)                # the passages the settings were chosen on
    pool = chosen if seed == 1 else [i for i in range(len(parts)) if i not in set(chosen)]
    some = random.Random(seed).sample(pool, count)
    return ask(name, {str(i): " ".join(old[k] for k in parts[i]) for i in some}, [(str(i), " ".join(new[k] for k in parts[i])) for i in some])


def in_a_page(folder: Path, name: str) -> str:
    old, new = bible(folder, "KJV"), bible(folder, "Rotherham")
    parts, around = passages(old, [k for k in old if k in new]), zipped(folder, "gutenberg", r"/(austen|carroll|chesterton|melville).*txt$")
    r = random.Random(3)
    some = r.sample(range(len(parts)), 60)

    def page(i: int) -> str:
        t = r.choice(around)
        a, b = r.randrange(len(t) - 6000), r.randrange(len(t) - 6000)
        return t[a:a + 6000] + "\n" + " ".join(new[k] for k in parts[i]) + "\n" + t[b:b + 6000]
    return ask(name, {str(i): " ".join(old[k] for k in parts[i]) for i in some}, [(str(i), page(i)) for i in some])


def unrelated(folder: Path, name: str) -> str:
    brown = [re.sub(r"/\S+", "", t) for t in zipped(folder, "brown", r"/c[a-r]\d\d$")]
    books = [t[at:at + 12000] for t in zipped(folder, "gutenberg", r"/(?!bible).*\.txt$") for at in range(20000, len(t) - 12000, 60000)]
    line = ask(name, {str(i): t for i, t in enumerate(brown[:250])}, [("", t) for t in books[:120]])
    return line


def news(folder: Path, name: str) -> str:
    texts = [t for t in zipped(folder, "reuters", r"/test/\d+$") if len(t.split()) >= 200][:400]
    return ask(name, {str(i): t for i, t in enumerate(texts)}, [(str(i), t) for i, t in enumerate(texts[:150])])


def answers(folder: Path, kind: str, name: str) -> str:
    with tarfile.open(folder / "answers.tgz") as t:
        files = {Path(m.name).name: t.extractfile(m).read().decode("utf-8", "replace") for m in t.getmembers() if re.search(r"/data/[\w.]+$", m.name) and m.isfile()}
    rows = list(csv.DictReader(io.StringIO(files["file_information.csv"])))
    return ask(name, {r["Task"]: files[r["File"]] for r in rows if r["Category"] == "orig"},
               [(r["Task"], files[r["File"]]) for r in rows if r["Category"] == kind])


def in_another(folder: Path, old_name: str, new_name: str, name: str) -> str:
    old, new = bible(folder, old_name), bible(folder, new_name)
    parts = passages(old, [k for k in old if k in new and old[k].strip() and new[k].strip()])
    some = random.Random(2).sample(range(len(parts)), 150)
    return ask(name, {str(i): " ".join(old[k] for k in parts[i]) for i in some}, [(str(i), " ".join(new[k] for k in parts[i])) for i in some])


# --- speeches and their translations ---
MOVES = (((1, 1), 0.0), ((1, 0), 4.5), ((0, 1), 4.5), ((2, 1), 2.4), ((1, 2), 2.4), ((2, 2), 4.4))


def speeches(folder: Path, lang: str, days: str) -> list[list[str]]:
    with zipfile.ZipFile(folder / "europarl_raw.zip") as z:
        return [[re.sub(r"\s+([.,;:!?)])", r"\1", x).replace(" ' ", "'") for x in z.read(n).decode("utf-8").splitlines() if x.strip()]
                for n in sorted(z.namelist()) if re.search(rf"/{lang}/ep-00-({days})\.", n)]


def lined_up(a: list[str], b: list[str], words: int) -> list[tuple[str, str]]:
    """Passages of about so many words with their translation. Sentences are lined up by their lengths only, after Gale and
    Church (1993), so what LeakTrace looks for plays no part in it."""
    la, lb, n, m = [len(x) for x in a], [len(x) for x in b], len(a), len(b)
    r, best = sum(lb) / sum(la), {(0, 0): (0.0, (0, 0))}
    for i in range(n + 1):
        for j in range(max(0, round(i * m / n) - 160), min(m, round(i * m / n) + 160) + 1):
            for (x, y), cost in MOVES:
                if (i, j) != (0, 0) and (i - x, j - y) in best:
                    s, t = sum(la[i - x:i]) * r, sum(lb[j - y:j])
                    v = best[i - x, j - y][0] + cost + min(20, (t - s) ** 2 / (6.8 * max(1, s + t)))
                    if (i, j) not in best or v < best[i, j][0]:
                        best[i, j] = v, (x, y)
    steps, i, j = [], n, m
    while (i, j) != (0, 0):
        x, y = best[i, j][1]
        steps.append((a[i - x:i], b[j - y:j]))
        i, j = i - x, j - y
    out: list[tuple[str, str]] = []
    left: list[str] = []
    right: list[str] = []
    for x, y in reversed(steps):
        left += x
        right += y
        if sum(len(s.split()) for s in left) >= words:
            out.append(("\n".join(left), "\n".join(right)))
            left, right = [], []
    return out


def translated(folder: Path, lang: str, days: str, words: int, name: str) -> str:
    pairs = [p for a, b in zip(speeches(folder, "english", days), speeches(folder, lang, days), strict=True) for p in lined_up(a, b, words)]
    pairs = random.Random(1).sample(pairs, min(120, len(pairs)))
    return ask(name.format(lang.capitalize()), {str(i): a for i, (a, _) in enumerate(pairs)}, [(str(i), b) for i, (_, b) in enumerate(pairs)])


def other_days(folder: Path, first: str, second: str, name: str) -> str:
    """Speeches of one month against speeches of another: the same speakers and the same style, but not the same speech."""
    def parts(lang: str, days: str) -> list[str]:
        texts = ["\n".join(x) for x in speeches(folder, lang, days)]
        return [t[i:i + 12000] for t in texts for i in range(0, len(t) - 12000, 12000)]
    r = random.Random(4)
    docs, asked = parts(first, "01-.."), parts(second, "02-..")
    return ask(name.format(second.capitalize()), {str(i): t for i, t in enumerate(r.sample(docs, min(100, len(docs))))}, [("", t) for t in r.sample(asked, 100)])


def news_as_foreign(folder: Path, name: str) -> str:
    """The worst case for the look across languages: stories of one agency from the same weeks, compared as if each were in a
    language of its own. Many are about the same events, and nothing is lost in translation."""
    texts = [t for t in zipped(folder, "reuters", r"/test/\d+$") if len(t.split()) >= 200][:300]
    index = reworded.Index({str(i): reworded.prints(t, KEY) for i, t in enumerate(texts)}, KEY)
    index.names = {d: [(99, p) for _, p in passages_] for d, passages_ in index.names.items()}
    found = [set(index.translated(t)) for t in texts]
    return f"| {name} | - | {sum(str(i) in f for i, f in enumerate(found))} of {len(texts)} | {sum(bool(f - {str(i)}) for i, f in enumerate(found))} of {len(texts)} |"


def frequent(folder: Path) -> None:
    """The lists in reworded.py: the frequent words of each language, except the English ones, and the widespread names."""
    for lang, name, version in (("de", "german", "GerSch"), ("fr", "french", "FreCrampon"), ("es", "spanish", "SpaRV"), ("pt", "portuguese", "PorBLivre"),
                                ("nl", "dutch", "DutSVV")):
        def words(t: str) -> list[str]:
            return [w for w in re.findall(r"\w+", unicodedata.normalize("NFKC", t).casefold()) if not w.isdigit()]
        with zipfile.ZipFile(folder / "europarl_raw.zip") as z:
            said = Counter(w for n in z.namelist() if f"/{name}/ep-00-01" in n for w in words(z.read(n).decode("utf-8")))
        old = {w for w, _ in Counter(w for t in bible(folder, version).values() for w in words(t)).most_common(600)}
        print(lang, " ".join([w for w, _ in said.most_common() if w in old][:150]), "\n")

    def spread(texts: list[str], most: int) -> set[str]:
        """The capitalised words that stand in the most of these texts."""
        seen = Counter(w for t in texts for w in {a for a in reworded._anchors(reworded._TOKEN.findall(t)) if a and not a[0].isdigit()})
        return {w for w, _ in seen.most_common(most)}
    reworded.WIDESPREAD = frozenset()
    talks = ["\n".join(s) for x in ("english", "german", "french") for s in speeches(folder, x, JAN)]
    print("widespread", " ".join(sorted(spread(zipped(folder, "reuters", r"/training/\d+$"), 150) | spread([t[i:i + 3000] for t in talks for i in range(0, len(t), 3000)], 50))))


JAN, FEB = "01-17|01-18|01-19", "02-02|02-14|02-16"
TODO = (
    (translations, "YLT", "chosen on: free translation (YLT)", 1, 150),
    (translations, "BBE", "chosen on: rewritten with 1,000 simple words (BBE)", 1, 150),
    (translations, "DRC", "untouched: translation from another source text (DRC)", 2, 150),
    (translations, "Rotherham", "untouched: free translation (Rotherham)", 2, 150),
    (in_a_page, "untouched: rewritten passage inside a page of 2,500 words"),
    (answers, "cut", "chosen on: answers copied from the text"),
    (answers, "light", "chosen on: answers changed lightly"),
    (answers, "heavy", "chosen on: answers rewritten"),
    (answers, "non", "chosen on: answers of their own on the same question (a hint would be wrong)"),
    (unrelated, "untouched: novels against 250 other texts (a hint would be wrong)"),
    (news, "untouched: news, each against 400 stories and itself"),
    (in_another, "GerSch", "GerMenge", "untouched, German: Schlachter against Menge"),
    (in_another, "GerSch", "GerGruenewald", "untouched, German: Schlachter against Grünewald"),
    (in_another, "FreCrampon", "FreBBB", "untouched, French: Crampon against Bovet Bonnet"),
    (in_another, "FreCrampon", "FrePGR", "untouched, French: Crampon against Perret-Gentil"),
    (in_another, "SpaRV", "SpaPlatense", "untouched, Spanish: Reina-Valera against Straubinger"),
    (in_another, "PorBLivre", "PorNVA", "untouched, Portuguese: Bíblia Livre against Nova Versão"),
    (in_another, "DutSVV", "NlCanisius1939", "untouched, Dutch: Statenvertaling against Canisius"),
    *((other_days, x, x, "untouched, {}: speeches of another month (a hint would be wrong)") for x in ("german", "french", "spanish", "portuguese", "dutch")),
    *((translated, x, JAN, n, f"chosen on: {{}} translation of an English speech, {n} words") for x in ("german", "french") for n in (300, 1000)),
    *((translated, x, FEB, n, f"untouched: {{}} translation, {n} words") for x in ("spanish", "italian", "portuguese", "dutch", "swedish", "finnish") for n in (300, 1000)),
    (news_as_foreign, "chosen on: news of the same weeks, compared as if in different languages"),
    *((other_days, "english", x, "untouched: {} speeches of another month against English ones (a hint would be wrong)") for x in ("german", "spanish", "finnish")),
)


def main(folder: str, *options: str) -> None:
    if "--fetch" in options:
        fetch(Path(folder))
    if "--words" in options:
        return frequent(Path(folder))
    print("| Text | recognised as a copy | copy or possible rewrite | hint at a wrong document |\n|---|---|---|---|")
    with ProcessPoolExecutor(4) as pool:
        for line in [pool.submit(f, Path(folder), *rest) for f, *rest in TODO]:
            print(line.result(), flush=True)


if __name__ == "__main__":
    main(*sys.argv[1:])
