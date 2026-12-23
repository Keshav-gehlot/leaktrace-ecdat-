"""How well does LeakTrace notice text that was rewritten in other words? (reworded.py)

    python scripts/reworded_experiment.py FOLDER [--fetch]

Rewrites that nobody made for LeakTrace, all public:
- old and new translations of the Bible: the same passage in other words, among many passages in the same style
  (scrollmapper/bible_databases on GitHub);
- short answers that students copied, changed lightly, rewrote, or wrote by themselves from other material
  (Clough and Stevenson, "Developing a corpus of plagiarised short answers", 2011);
and ordinary texts that have nothing to do with each other (Brown, Reuters and Gutenberg corpora of NLTK), to
count false alarms.

The settings in reworded.py (WINDOW, NEAR, COMMON, THRESHOLD) were chosen on the parts marked "chosen on". The parts
marked "untouched" were first read by this script after that choice; only they say how well it works.
FOLDER keeps the downloads (about 60 MB); nothing of them is in this repository.
"""
from __future__ import annotations

import csv
import io
import random
import re
import sys
import tarfile
import urllib.request
import zipfile
from collections import OrderedDict, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from leaktrace import leakwatch, reworded  # noqa: E402

BIBLES = {v: f"https://raw.githubusercontent.com/scrollmapper/bible_databases/master/formats/csv/{v}.csv" for v in ("KJV", "YLT", "BBE", "DRC", "Rotherham")}
CORPORA = {c: f"https://raw.githubusercontent.com/nltk/nltk_data/gh-pages/packages/corpora/{c}.zip" for c in ("brown", "reuters", "gutenberg")}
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
        possible = {d for d, _ in index.possible(text)} - said          # what is recognised as a copy is no hint any more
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
)


def main(folder: str, *options: str) -> None:
    if "--fetch" in options:
        fetch(Path(folder))
    print("| Text | recognised as a copy | copy or possible rewrite | hint at a wrong document |\n|---|---|---|---|")
    with ProcessPoolExecutor(4) as pool:
        for line in [pool.submit(f, Path(folder), *rest) for f, *rest in TODO]:
            print(line.result(), flush=True)


if __name__ == "__main__":
    main(*sys.argv[1:])
