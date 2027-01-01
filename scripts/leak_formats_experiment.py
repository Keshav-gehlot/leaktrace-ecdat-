"""Are leakers still found under the counted rule after their copy went through real files, a photo or a scanner?

    python scripts/leak_formats_experiment.py FOLDER [documents] [--write]     (brown.zip in FOLDER: scripts/personal_experiment.py FOLDER --fetch)

Real: the texts (Brown corpus: government, scholarly, press), the Word files, the PDFs that LibreOffice makes of them, the text recognition
(Tesseract) and the program's own reading and comparing. [SYNTHETIC]: the recipients and what they did, and the photos and scans, which
scripts/page_capacity.py simulates from the pages. No phone, printer or person is in this.

Every document has PLACES places. One marked file is made for each and read back after each of five ways. A uniformly drawn wording is what
one recipient holds, and also what comes out when two recipients mix theirs place by place by chance, so each reading is judged for both,
AGAIN times with new recipients, and once more for one who swapped a fifth of the places before leaking (simulated in the reading).
A second table says how the swaps of one leaker count as they become more, up to half of the places: then the file says nothing about anybody,
as if it came from somebody who never got a copy.
30 documents take about 20 minutes on four cores, nearly all of it text recognition. What was read from each document is kept in FOLDER/leak_formats, so a run
that was stopped goes on where it was, and another rule can be tried on the same readings; delete that folder to measure anew.
"""
from __future__ import annotations

import csv
import json
import random
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import cv2
import numpy as np
import pypdfium2

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]
from leaktrace import ocr, personal, wording  # noqa: E402
from leaktrace.accusation import passes, together  # noqa: E402
from leaktrace.extract import text_of  # noqa: E402
from lettermark_experiment import word_file  # noqa: E402
from page_capacity import CAPTURES, DPI  # noqa: E402
from paper_stats import clustered  # noqa: E402
from personal_experiment import KINDS, retyped, texts  # noqa: E402

OUT = ROOT / "docs" / "paper" / "generated"
PLACES, PEOPLE, AGAIN, LOOKS = 120, personal.RECEIPTS, 10, (1, 11, 111, 1111)
SWAPS = (0, .1, .2, .3, .4, .5)
WHO = {"one": "one recipient", "swaps": "one who swapped a fifth", "two": "two who mix theirs"}
PHOTOS = {"photo": "photo of a sharp screen (page 1900 px tall)", "scan": "print and scan, lone dots kept"}
WAYS = {"text": "text copied, formatting gone", "pdf": "Word file saved as PDF", "retyped": "retyped, 1 letter in 100 wrong",
        "photo": "photo of a screen, text recognition", "scan": "print and scan, text recognition"}


def document(folder: Path, kind: str, rng: random.Random) -> bytes:
    """A Word file with at least PLACES places, joined from texts of one kind."""
    all_, words = list(texts(folder, kind)), []
    rng.shuffle(all_)
    while True:
        words += all_.pop().replace("<", "").replace("&", "and").split()
        data = word_file(words)
        if len(wording.places(data)) >= PLACES:
            return data


def recognised(pdf: bytes, name: str, rng) -> str:
    out = []
    for page in pypdfium2.PdfDocument(pdf):
        shown = np.ascontiguousarray(page.render(scale=DPI / 72, grayscale=True).to_numpy()).squeeze()
        out.append(ocr.read(cv2.imencode(".jpg", CAPTURES[name](shown, rng), [cv2.IMWRITE_JPEG_QUALITY, 90])[1].tobytes()))
    return "\n".join(out)


def judge(rule, drawn: list[list[int]], found: list, look: int, leakers: int) -> tuple[bool, bool, bool]:
    """(somebody who leaked is reported, a report without any of them, a report of one of them beside somebody innocent), as the witness judges it"""
    named = [i for i, d in enumerate(drawn) if passes(rule, 0, d, found, look)]
    if not named and (group := together(rule, dict(enumerate(drawn)), found, look)):
        named = group[0]
    guilty, innocent = any(i < leakers for i in named), any(i >= leakers for i in named)
    return guilty, innocent and not guilty, innocent and guilty


def readings(folder: Path, kind: str, seed: int) -> tuple[list, dict[str, list]]:
    """(the wording in the marked file at each place, for each way what was read back)"""
    kept = folder / "leak_formats" / f"read-{PLACES}-{kind}-{seed}.json"
    if kept.exists():
        return tuple(json.loads(kept.read_text()))
    cv2.setNumThreads(1)
    rng, noise = random.Random(f"{kind} {seed}"), np.random.default_rng([seed, ord(KINDS[kind])])
    skeleton, versions = wording.prepare(document(folder, kind, rng), range(PLACES))
    said = [rng.randrange(2) for _ in versions]
    copy = wording.assemble(skeleton, [v[b] for v, b in zip(versions, said)])
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "leak.docx").write_bytes(copy)
        subprocess.run(["soffice", f"-env:UserInstallation=file://{tmp}/profile", "--headless", "--convert-to", "pdf", "--outdir", tmp, f"{tmp}/leak.docx"],
                       check=True, capture_output=True, timeout=200)
        pdf = Path(tmp, "leak.pdf").read_bytes()
    text = text_of(copy)
    copies = {"text": text, "pdf": text_of(pdf), "retyped": retyped(text, rng), **{w: recognised(pdf, name, noise) for w, name in PHOTOS.items()}}
    out = said, {way: wording.read(skeleton, versions, copies[way]) for way in WAYS}
    kept.parent.mkdir(exist_ok=True)
    kept.write_text(json.dumps(out))
    return out


def one(job) -> list[tuple]:
    """[(way, who, look, places not read, read wrongly, how often reported, how often only others, how often a leaker beside others)] for one document"""
    (said, read), rng, rule, out = readings(*job), random.Random(f"judge {job[1:]}"), personal.rule(b"d", PLACES), []
    for way in WAYS:
        found = read[way]
        lost, wrong = found.count(None), sum(a is not None and a != b for a, b in zip(found, said))
        hits = {(k, look): [0, 0, 0] for k in WHO for look in LOOKS}
        for _ in range(AGAIN):
            others = [[rng.randrange(2) for _ in said] for _ in range(PEOPLE - 2)]
            whose = [rng.randrange(2) for _ in said]            # from which of the two the wording at each place was taken
            pair = [[s if w == i else rng.randrange(2) for s, w in zip(said, whose)] for i in (0, 1)]
            alone, swapped = [said, [rng.randrange(2) for _ in said]], [x if x is None or rng.random() >= .2 else 1 - x for x in found]
            for k, first, copy in (("one", alone, found), ("swaps", alone, swapped), ("two", pair, found)):
                for look in LOOKS:
                    got = judge(rule, first + others, copy, look, 2 if k == "two" else 1)
                    hits[k, look] = [a + b for a, b in zip(hits[k, look], got)]
        out += [(way, k, look, lost, wrong, *hits[k, look]) for k, look in hits]
    return out


def stronger(job) -> list[tuple]:
    """[(way, share of places swapped, look, how often reported, how often only others, how often the leaker beside others)] for one document"""
    (said, read), rng, rule, out = readings(*job), random.Random(f"stronger {job[1:]}"), personal.rule(b"d", PLACES), []
    for way in WAYS:
        for share in SWAPS:
            hits = {look: [0, 0, 0] for look in LOOKS}
            for _ in range(AGAIN):
                drawn = [said] + [[rng.randrange(2) for _ in said] for _ in range(PEOPLE - 1)]
                copy = [x if x is None or rng.random() >= share else 1 - x for x in read[way]]
                for look in LOOKS:
                    hits[look] = [a + b for a, b in zip(hits[look], judge(rule, drawn, copy, look, 1))]
            out += [(way, share, look, *hits[look]) for look in LOOKS]
    return out


def strength_table(parts: list[list[tuple]]) -> str:
    def cell(way: str, share: float, look: int) -> str:
        x = [r[3] for part in parts for r in part if r[:3] == (way, share, look)]
        return f"{100 * sum(x) / (len(x) * AGAIN):.1f}% ({clustered(x, AGAIN)})".replace("--", "–").replace("\\", "")
    innocent = [sum(r[4] + r[5] for part in parts for r in part if r[1] == share) for share in SWAPS]
    return f"""# [SYNTHETIC recipients, real texts and files] How much does a leaker have to change to escape?

Generated by `scripts/leak_formats_experiment.py --write` from the same readings as `leak_formats.md`. One leaker swaps each wording with the given chance before leaking. {len(parts)} documents of
{PLACES} places, each judged {AGAIN} times with {PEOPLE} simulated recipients. Share of judgements in which the leaker is reported, and in brackets the 95% interval over the documents.
With half of the places swapped the file says nothing about anybody, as if it came from somebody who never got a copy: then every report is wrong.

| The leaked copy | File number | {" | ".join(f"{100 * s:.0f}% swapped" for s in SWAPS)} |
|---|---|{"---|" * len(SWAPS)}
""" + "\n".join(f"| {WAYS[way]} | {look:,} | {' | '.join(cell(way, s, look) for s in SWAPS)} |" for way in WAYS for look in (1, 1111)) + f"""

Judgements that named somebody innocent, over all ways and the file numbers {", ".join(f"{n:,}" for n in LOOKS)} ({len(parts) * AGAIN * len(WAYS) * len(LOOKS):,} for each share): {", ".join(f"{n} at {100 * s:.0f}%" for n, s in zip(innocent, SWAPS))}.
"""


def main() -> int:
    t, folder = time.time(), Path(sys.argv[1])
    count = int(next((a for a in sys.argv[2:] if a.isdigit()), 30))
    with ProcessPoolExecutor(4) as pool:
        jobs = [(folder, list(KINDS)[i % 3], i) for i in range(count)]
        parts, more = list(pool.map(one, jobs)), list(pool.map(stronger, jobs))
    got = [r for part in parts for r in part]
    rows = []
    for way in WAYS:
        for k in WHO:
            for look in LOOKS:
                x = [r[3:] for r in got if r[:3] == (way, k, look)]
                assert len(x) == count
                rows.append([way, k, look, count, count * PLACES, sum(r[0] for r in x), sum(r[1] for r in x), count * AGAIN, *(sum(r[i] for r in x) for i in (2, 3, 4))])
    head = ["way", "who", "number", "documents", "places", "not_read", "read_wrongly", "judged", "reported", "only_others", "beside_a_leaker"]

    def share(r: list) -> str:
        over = clustered([x[5] for x in got if x[:3] == tuple(r[:3])], AGAIN).replace("--", "–").replace("\\", "")
        return f"{100 * r[8] / r[7]:.1f}% ({over})"
    text = f"""# [SYNTHETIC recipients, real texts and files] Leakers found under the counted rule

Generated by `scripts/leak_formats_experiment.py --write`. {count} documents of {PLACES} places each, joined from texts of the Brown corpus (government, scholarly, press),
{PEOPLE} simulated recipients. The Word files, the PDFs (LibreOffice) and the text recognition (Tesseract) are real; the photos and scans are simulated. Each file is read
once and judged {AGAIN} times with new recipients: for one leaker, for one who swapped a fifth of the places first, and for two who mix their copies place by place by chance.
A percentage is the share of the {count * AGAIN} judgements in which somebody who leaked was reported, alone or in a group, if the file is comparison number 1, 11, 111 or 1,111.
In brackets the 95% interval over the {count} documents, because the {AGAIN} judgements of one file are not independent. The rest of each share is "nobody". Every document: `leak_formats_documents.csv`.

| The leaked copy | Places not read | Read wrongly | Who leaked | {" | ".join(f"number {n:,}" for n in LOOKS)} | Only innocent people named | A leaker and somebody innocent named |
|---|---|---|---|---|---|---|---|---|---|
""" + "\n".join(f"| {WAYS[way]} | {x[0][5]} of {x[0][4]:,} | {x[0][6]} | {WHO[k]} | {' | '.join(map(share, x))} | {sum(r[9] for r in x)} | {sum(r[10] for r in x)} |"
                for way in WAYS for k in WHO for x in [[r for r in rows if r[0] == way and r[1] == k]]) + "\n"
    if "--write" in sys.argv:
        with open(OUT / "leak_formats.csv", "w", newline="", encoding="utf-8") as f:
            csv.writer(f, lineterminator="\n").writerows([head, *rows])
        with open(OUT / "leak_formats_documents.csv", "w", newline="", encoding="utf-8") as f:       # the document is the independent unit
            csv.writer(f, lineterminator="\n").writerows([["document", "texts", *head[:3], *head[5:7], "judged", *head[8:]], *(
                [i, list(KINDS)[i % 3], *r[:5], AGAIN, *r[5:]] for i, part in enumerate(parts) for r in part)])
        (OUT / "leak_formats.md").write_text(text, encoding="utf-8", newline="\n")
        with open(OUT / "leak_strength.csv", "w", newline="", encoding="utf-8") as f:
            csv.writer(f, lineterminator="\n").writerows([["document", "texts", "way", "swapped", "number", "judged", *head[8:]], *(
                [i, list(KINDS)[i % 3], *r[:3], AGAIN, *r[3:]] for i, part in enumerate(more) for r in part)])
        (OUT / "leak_strength.md").write_text(strength_table(more), encoding="utf-8", newline="\n")
    print(text, strength_table(more), f"\n{time.time() - t:.0f} s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
