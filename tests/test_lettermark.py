"""RESEARCH PROTOTYPE (docs/paper/EMBEDDING_PROTOCOL.md): these check the code, not the mark's secrecy or its strength."""
import dataclasses
import io
import random
import zipfile

import pytest

from leaktrace import lettermark, opening
from leaktrace.accusation import AccusationError, Segment, draw_bias, parameters, threshold_for
from leaktrace.embedding import accept, deal, transfer
from leaktrace.extract import text_of
from leaktrace.lettermark import MarkError, assemble, prepare, read
from leaktrace.merkle import MerkleLog
from leaktrace.pqcore import MLDSASigner, Recipient
from leaktrace.receipts import acknowledge, issue, key_id

W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
WORDS = "the committee agreed that every copy of this report must carry its own number before anybody outside reads it".split()


def word_file(*paragraphs, look=""):
    body = "".join(f'<w:p><w:r>{look}<w:t xml:space="preserve">{p}</w:t></w:r></w:p>' for p in paragraphs)
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", f"<w:document {W}><w:body>{body}</w:body></w:document>")
        z.writestr("word/media/picture.png", b"\x89PNG untouched")
    return out.getvalue()


def text(seed, words):
    rng = random.Random(seed)
    return " ".join(rng.choice(WORDS) for _ in range(words))


def copy_of(skeleton, versions, bits):
    return assemble(skeleton, [v[b] for v, b in zip(versions, bits)])


def body(docx):
    return zipfile.ZipFile(io.BytesIO(docx)).read("word/document.xml").decode()


def test_the_symbols_come_back_and_the_text_stays():
    doc = word_file(text(1, 200), "Müller &amp; Söhne: Übergabe Дата 2026", text(2, 100))
    skeleton, versions = prepare(doc)
    bits = [random.Random(3).randrange(2) for _ in versions]
    copy = copy_of(skeleton, versions, bits)
    assert len(bits) > 300 and read(skeleton, versions, copy) == bits
    assert text_of(copy) == text_of(doc)
    assert zipfile.ZipFile(io.BytesIO(copy)).read("word/media/picture.png") == b"\x89PNG untouched"


def test_both_versions_are_equally_wide_and_only_inner_letters_move():
    skeleton, versions = prepare(word_file("reporter to me it"))
    assert skeleton.positions == 3                                       # r(ep)(or)(te)r; short words have none
    for pair in versions:
        a, b = (lettermark._letters(v.decode()) for v in pair)
        assert [c for c, _ in a] == [c for c, _ in b] and sum(s for _, s in a) == sum(s for _, s in b) == lettermark.STEP


def test_existing_spacing_and_look_are_kept():
    look = '<w:rPr><w:b/><w:spacing w:val="20"/><w:sz w:val="22"/></w:rPr>'
    skeleton, versions = prepare(word_file("reporter", look=look))
    copy = body(copy_of(skeleton, versions, [0, 1, 0]))
    assert copy.count("<w:b/>") == copy.count("<w:r>") and set(lettermark._SPACING.findall(copy)) == {"20", "28"}
    skeleton, versions = prepare(word_file("reporter", look='<w:rPr><w:b/><w:sz w:val="22"/></w:rPr>'))
    assert '<w:b/><w:spacing w:val="8"/><w:sz w:val="22"/>' in body(copy_of(skeleton, versions, [0, 1, 0]))      # the order Word demands


def test_joined_scripts_are_left_alone():
    assert prepare(word_file("यह एक गोपनीय दस्तावेज है", "هذه وثيقة سرية"))[0].positions == 0


def test_missing_changed_and_flattened_text_is_unreadable_never_guessed():
    parts = [text(i, 60) for i in range(5)]
    skeleton, versions = prepare(word_file(*parts))
    bits = [random.Random(4).randrange(2) for _ in versions]
    copy = copy_of(skeleton, versions, bits)
    xml = body(copy)
    cut = xml.split("</w:p>")
    some = read(skeleton, versions, lettermark._with(copy, "</w:p>".join(cut[2:])))            # the first two paragraphs are gone
    assert some.count(None) < len(bits) and some.count(None) > len(bits) / 4
    assert all(s in (None, b) for s, b in zip(some, bits))
    assert set(read(skeleton, versions, lettermark._with(copy, lettermark._SPACING.sub("", xml)))) == {None}
    assert set(read(skeleton, versions, word_file(*parts))) == {None}                          # retyped
    assert set(read(skeleton, versions, word_file("something else entirely"))) == {None}


def test_files_and_blocks_that_do_not_fit_are_refused():
    skeleton, versions = prepare(word_file(text(1, 20)))
    for junk in (b"", b"PK\x03\x04", b"plain text", b"%PDF-1.7 nothing"):
        with pytest.raises(MarkError):
            read(skeleton, versions, junk)
    with pytest.raises(MarkError):
        prepare(b"%PDF-1.7")
    with pytest.raises(MarkError, match="numbered gaps"):
        prepare(skeleton.data)
    with pytest.raises(MarkError, match="do not fit"):
        assemble(skeleton, [v[0] for v in versions][1:])
    turned = body(skeleton.data).replace("<?leaktrace 0?>", "<?leaktrace 1?>", 1)
    with pytest.raises(MarkError, match="do not fit"):
        assemble(dataclasses.replace(skeleton, data=lettermark._with(skeleton.data, turned)), [v[0] for v in versions])
    with pytest.raises(MarkError, match="two letters"):
        read(skeleton, [(b"\xff", b"")] + versions[1:], word_file(text(1, 20)))


def test_two_equal_versions_say_nothing():
    doc = word_file(text(1, 20))
    skeleton, versions = prepare(doc)
    same = [(versions[0][1], versions[0][1])] + versions[1:]
    assert read(skeleton, same, copy_of(skeleton, same, [1] * len(same)))[:2] == [None, 1]


# ---- from the document to the opening ----

N, DEALERS = 1200, 3


@pytest.fixture(scope="module")
def world():
    """Two recipients, three dealers of whom one may be dishonest, everything in one log."""
    log, distributor = MerkleLog(), MLDSASigner(seed=b"d" * 32)
    bias = draw_bias(N, 1, random.Random(8))
    params = parameters(b"doc", 1, bias, threshold_for(bias, 1e-6, 4, DEALERS), DEALERS, 1)
    release, keys = opening.publish(b"doc", word_file(*(text(i, 90) for i in range(16))), N)
    case = opening.Case(params, log.append(params.entry()), release, log.append(release.entry()), keys)
    people, enrolled = {}, {}
    for name in (b"first", b"second"):
        signer, delivery = MLDSASigner(seed=name.ljust(32)), Recipient()
        enrolled[key_id(signer.alg, signer.public_key())] = (signer.alg, signer.public_key())
        pads, shares, commitments = zip(*(deal(params, j) for j in range(DEALERS)))
        ack = acknowledge(signer, b"doc", name, 1, key_id(distributor.alg, distributor.public_key()), delivery.alg,
                          delivery.public_key(), accept(params, shares, commitments))
        receipt = issue(log, distributor, b"doc", name, 1, ack, signer.public_key())
        people[name] = receipt, [s.segment for s in shares], release.finish(shares, transfer(keys, pads))
    return log, distributor.public_key(), case, people, enrolled


def judged(world, name, copy, case=None, answers=None, receipt=None, **more):
    log, key, real, people, enrolled = world
    case = case or real
    own, segments, _ = people[name]
    receipt = receipt or own
    found = real.release.read(real.keys, copy)
    answers = answers or [opening.answer(real.params, j, s, found) for j, s in enumerate(segments)]
    proofs = {i: log.inclusion_proof(i) for i in range(log.size)}
    return opening.verdict(case, copy, receipt, answers, key, log.size, log.root(), proofs, enrolled,
                           **{"trials": 4, "false_rate": 1e-6, **more})[0], answers


def test_the_copy_names_its_recipient_and_the_other_stays_closed(world):
    people = world[3]
    for leaker, other in ((b"first", b"second"), (b"second", b"first")):
        copy = people[leaker][2]
        verdict, answers = judged(world, leaker, copy)
        assert verdict == "guilty" and all(isinstance(a, Segment) for a in answers)
        verdict, answers = judged(world, other, copy)
        assert verdict == "inconclusive" and all(isinstance(a, bytes) for a in answers)       # no dealer opened anything


def test_a_flattened_copy_names_nobody(world):
    copy = world[3][b"first"][2]
    copy = lettermark._with(copy, lettermark._SPACING.sub("", body(copy)))
    assert [judged(world, n, copy)[0] for n in (b"first", b"second")] == ["inconclusive"] * 2


def test_one_dealer_alone_names_nobody(world):
    """Two dealers keep their segments closed: one passing segment is not more than the one that may be dishonest."""
    copy, segments = world[3][b"first"][2], world[3][b"first"][1]
    params = world[2].params
    closed = [segments[0], segments[1].commitment(params, 1), segments[2].commitment(params, 2)]
    assert judged(world, b"first", copy, answers=closed)[0] == "inconclusive"
    assert judged(world, b"first", copy, answers=[*segments[:2], closed[2]])[0] == "guilty"


def test_what_does_not_match_the_log_is_refused(world):
    log, _, case, people, _ = world
    copy = people[b"first"][2]
    other, other_keys = opening.publish(b"doc", word_file(*(text(i, 90) for i in range(16))), N)
    moved = dataclasses.replace(case.release, skeleton=other.skeleton.__class__(word_file("x"), N))
    refusals = [
        ({"case": dataclasses.replace(case, release=other, keys=other_keys)}, "not the one in the log"),
        ({"case": dataclasses.replace(case, release=moved)}, "not the one in the log"),
        ({"case": dataclasses.replace(case, keys=other_keys)}, "does not open"),
        ({"case": dataclasses.replace(case, keys=case.keys[1:])}, "do not cover"),
        ({"case": dataclasses.replace(case, release_index=log.size)}, "not logged before"),
        ({"answers": people[b"second"][1]}, "not the one the recipient acknowledged"),
        ({"receipt": dataclasses.replace(people[b"first"][0], issued_at=2)}, "receipt is not in the log"),
        ({"trials": 10**6}, "agreed rate"),
    ]
    for change, why in refusals:
        with pytest.raises(AccusationError, match=why):
            judged(world, b"first", copy, **change)


def test_a_document_that_is_too_short_is_refused():
    with pytest.raises(AccusationError, match="has room for"):
        opening.publish(b"doc", word_file(text(1, 20)), 1000)
