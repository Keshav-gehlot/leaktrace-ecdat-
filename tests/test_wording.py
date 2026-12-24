"""The mark made of words (wording.py): which places there are, and reading them back from a changed copy."""
import random

import pytest
from test_lettermark import word_file

from leaktrace import wording
from leaktrace.extract import text_of
from leaktrace.lettermark import MarkError

FILL = "budget supplier warehouse contract engine invoice harbour training vehicle storage battery factory licence partner customer region railway station permit audit".split()


def report(n: int, seed: int = 1) -> str:
    """[SYNTHETIC] One place that can be swapped in each sentence, between words that differ from sentence to sentence."""
    rng, swaps = random.Random(seed), [a for a, _, _ in wording.PAIRS]
    some = lambda k: " ".join(rng.choice(FILL) + str(rng.randrange(900)) for _ in range(k))
    return "\n\n".join(f"The {some(5)} {rng.choice(swaps)} {some(5)}." for _ in range(n))


def personal(data: bytes, bits, **how):
    skeleton, versions = wording.prepare(data, **how)
    return skeleton, versions, wording.assemble(skeleton, [v[b] for v, b in zip(versions, bits)])


def test_a_copy_reads_as_a_document_and_gives_its_wording_back():
    text = "Send it as soon as possible, for example by courier. The old depot is empty because of the strike at the harbour. For instance, nobody answered the phone."
    found = wording.places(text.encode())
    assert [(p.here, p.other) for p in found] == [("as soon as possible", "without delay"), ("because of", "due to"), ("For instance", "For example")]
    skeleton, versions, copy = personal(text.encode(), [1, 0, 1])
    assert copy.decode() == ("Send it without delay, for example by courier. The old depot is empty because of the strike at the harbour. For example, nobody answered the phone.")
    assert wording.read(skeleton, versions, copy.decode()) == [1, 0, 1]
    assert wording.assemble(skeleton, [v[0] for v in versions]) == text.encode()        # version 0 is the document itself


@pytest.mark.parametrize("kind", ["txt", "docx"])
def test_every_place_is_read_from_whole_shortened_and_misread_copies(kind):
    text, rng = report(80), random.Random(3)
    data = text.encode() if kind == "txt" else word_file(*text.split("\n\n"))
    bits = [rng.randrange(2) for _ in wording.places(data)]
    assert len(bits) == 80
    skeleton, versions, copy = personal(data, bits)
    words = text_of(copy)
    assert wording.read(skeleton, versions, words) == bits
    half = words[:len(words) // 2]
    got = wording.read(skeleton, versions, half)
    assert got[:38] == bits[:38] and set(got[42:]) == {None}            # what is missing is not guessed
    letters = list(words)
    for i in rng.sample(range(len(letters)), len(letters) // 100):       # one letter in a hundred typed or read wrongly
        letters[i] = rng.choice("abcdefghij") if letters[i].isalpha() else letters[i]
    got = wording.read(skeleton, versions, "".join(letters))
    assert all(g in (b, None) for g, b in zip(got, bits)) and got.count(None) <= 8
    assert wording.read(skeleton, versions, report(80, seed=9)) == [None] * 80         # another document says nothing


def test_the_owner_chooses_the_places_and_adds_wordings():
    text = "The committee has met. It meets each week in the big hall near the river and usually ends before lunch is served there."
    own = [("the big hall", "the large hall")]
    found = wording.places(text.encode(), own)
    assert [(p.n, p.here) for p in found] == [(0, "each week"), (1, "usually")]        # too close to the first one to count
    assert [p.here for p in wording.places(text.replace("each week ", "").encode(), own)] == ["the big hall", "usually"]
    skeleton, versions, copy = personal(text.encode(), [1], keep=[1])
    assert "each week" in copy.decode() and "normally" in copy.decode()
    with pytest.raises(MarkError):
        wording.places(b"%PDF-1.4 not a text")
    with pytest.raises(MarkError):
        wording.assemble(skeleton, [b"one", b"two"])


def test_a_swap_never_breaks_a_or_an():
    assert wording.places(b"There is a sufficient reserve in the old depot.") == []
    [p] = wording.places(b"There is sufficient reserve in the old depot.")
    assert (p.here, p.other) == ("sufficient", "enough")


def test_numbers_and_dates_change_their_form_only_where_that_reads_well():
    swaps = lambda text: [(p.here, p.other) for p in wording.places(text.encode())]
    assert swaps("The board met on 3 May 2026 in the old town hall and spent 12,500 rupees on tea for all.") == [("3 May 2026", "May 3, 2026"), ("12,500", "12500")]
    assert swaps("On May 3, 2026 the council of the town spent 40% of it, then waited for seven days.") == [("May 3, 2026", "3 May 2026"), ("40%", "40 percent"), ("seven", "7")]
    assert swaps("It lasted 7 days in the hot summer, and about 50 people came to see the hall. However, some visitors paid.") == [("7", "seven"), ("about", "around"), ("However", "Nevertheless")]
    for as_it_is in ("Section 2 applies here.", "It takes two or three days.", "It takes 2 to 3 days.", "Two hundred people came.", "It cost 5 million rupees.", "Version 2.4 is out.",
                     "They would have to wait.", "They paid each other.", "A two year plan.", "Call 022-555 now.", "It weighs 5 kg."):
        assert not [x for x in swaps(as_it_is) if x[0] != "each other"], as_it_is


def test_a_text_may_begin_with_a_place():
    text = "However, nobody in the whole town had seen the letter before noon."
    skeleton, versions, copy = personal(text.encode(), [1])
    assert copy.decode().startswith("Nevertheless, nobody") and wording.read(skeleton, versions, copy.decode()) == [1]
