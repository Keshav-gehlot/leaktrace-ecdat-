"""CANDIDATE protocol (docs/paper/EMBEDDING_PROTOCOL.md, direction 5): these check the code, not its security."""
import dataclasses

import pytest

from leaktrace.accusation import P_ONE, draw_bias, judge, mark_commitment, parameters, threshold_for
from leaktrace.embedding import EmbeddingError, Share, accept, deal, open_copy, publish, read_symbols, transfer
from leaktrace.merkle import MerkleLog
from leaktrace.pqcore import MLDSASigner, Recipient
from leaktrace.receipts import acknowledge, issue, key_id, verify_logged

N = 1200                                      # blocks, 3 segments of 400
VERSIONS = [(b"block %d, mark 0" % i, b"block %d, mark 1" % i) for i in range(N)]


@pytest.fixture(scope="module")
def world():
    bias = draw_bias(N, 1)
    params = parameters(b"doc", 1, bias, threshold_for(bias, 1e-6, 4, 3), segments=3, faulty=1)
    package, keys = publish(b"doc", VERSIONS)
    return params, package, keys


def dealt(params):
    out = [deal(params, j) for j in range(params.segments)]
    return [o[0] for o in out], [o[1] for o in out], [o[2] for o in out]


def test_recipient_gets_exactly_the_version_its_bits_say(world):
    params, package, keys = world
    pads, shares, commitments = dealt(params)
    assert accept(params, shares, commitments) == mark_commitment(commitments)
    copy = open_copy(package, shares, transfer(keys, pads))
    word = [b for s in shares for b in s.segment.bits]
    assert copy == [VERSIONS[i][b] for i, b in enumerate(word)]
    assert read_symbols(package, keys, copy) == word
    assert set(word) == {0, 1}


def test_the_other_version_stays_closed(world):
    """The recipient's pad for bit b does not unmask the key of the other version."""
    params, package, keys = world
    pads, shares, _ = dealt(params)
    masked = transfer(keys, pads)
    first = shares[0].segment
    flipped = Share(dataclasses.replace(first, bits=tuple(1 - b for b in first.bits)), shares[0].pads)
    with pytest.raises(EmbeddingError):
        open_copy(package, [flipped, *shares[1:]], masked)
    with pytest.raises(EmbeddingError):      # nor do another recipient's pads
        open_copy(package, dealt(params)[1], masked)


def test_failure_says_nothing_about_where(world):
    """The distributor spoils version 1 of one block; whoever holds bit 1 there reports the same
    failure as for a spoiled version 1 of any other block."""
    params, package, keys = world
    pads, shares, _ = dealt(params)
    masked = transfer(keys, pads)
    word = [b for s in shares for b in s.segment.bits]
    messages = set()
    for i in (word.index(1), N - 1 - word[::-1].index(1)):
        bad = list(masked)
        bad[i] = (masked[i][0], bytes(32))
        with pytest.raises(EmbeddingError) as e:
            open_copy(package, shares, tuple(bad))
        messages.add(str(e.value))
        unseen = word.index(0)
        bad = list(masked)
        bad[unseen] = (masked[unseen][0], bytes(32))
        assert open_copy(package, shares, tuple(bad))        # bit 0 there: the spoiled version is never opened
    assert messages == {"copy does not open"}


def test_dealer_cannot_commit_to_other_bits_than_it_sent(world):
    params, _, _ = world
    _, shares, commitments = dealt(params)
    other = deal(params, 0)[2]
    for bad in ([other, *commitments[1:]], commitments[::-1], commitments[:2]):
        with pytest.raises(EmbeddingError, match="does not match"):
            accept(params, shares, bad)


def test_identical_versions_are_unreadable_and_a_swapped_key_does_not_open(world):
    """A distributor that offers one version twice knows what was received but not the bit, and
    the position then counts for nobody; the key hashes stop a second opening later."""
    params, _, _ = world
    package, keys = publish(b"doc", [(b"same", b"same"), (b"a", b"b")])
    assert read_symbols(package, keys, [b"same", b"b"]) == [None, 1]
    assert read_symbols(package, keys, [None, b"c"]) == [None, None]
    with pytest.raises(EmbeddingError):
        read_symbols(package, (keys[0], (keys[1][1], keys[1][0])), [b"same", b"b"])


def test_package_entry_binds_every_part(world):
    package, _ = publish(b"doc", [(b"a", b"b"), (b"c", b"d")])
    c, k = package.ciphertexts, package.key_hashes
    changed = [dataclasses.replace(package, document_id=b"other"), dataclasses.replace(package, ciphertexts=c[::-1]),
               dataclasses.replace(package, key_hashes=(k[1], k[0])), dataclasses.replace(package, ciphertexts=c[:1])]
    assert len({p.entry() for p in [package, *changed]}) == 5


def test_wrong_lengths_are_refused(world):
    params, package, keys = world
    pads, shares, _ = dealt(params)
    masked = transfer(keys, pads)
    with pytest.raises(EmbeddingError):
        transfer(keys, pads[:2])
    with pytest.raises(EmbeddingError):
        open_copy(package, shares[:2], masked)
    with pytest.raises(EmbeddingError):
        open_copy(package, shares, masked[:-1])
    with pytest.raises(EmbeddingError):
        read_symbols(package, keys, [None])


def test_from_package_to_verdict(world):
    """Whole path: package and parameters logged, dealt, acknowledged, logged, leaked, judged."""
    params, package, keys = world
    dist, log = MLDSASigner(seed=b"d" * 32), MerkleLog()
    log.append(package.entry())
    at = log.append(params.entry())
    people, copies, receipts, words = {}, {}, {}, {}
    for name in (b"alice", b"bob"):
        signer, delivery = MLDSASigner(seed=name.ljust(32)), Recipient()
        people[key_id(signer.alg, signer.public_key())] = (signer.alg, signer.public_key())
        pads, shares, commitments = dealt(params)
        ack = acknowledge(signer, b"doc", name, 1, key_id(dist.alg, dist.public_key()), delivery.alg,
                          delivery.public_key(), accept(params, shares, commitments))
        receipts[name] = issue(log, dist, b"doc", name, 1, ack, signer.public_key())
        copies[name] = open_copy(package, shares, transfer(keys, pads))
        words[name] = [s.segment for s in shares]
    found = read_symbols(package, keys, copies[b"alice"])
    for name, verdict in ((b"alice", "guilty"), (b"bob", "inconclusive")):
        r = receipts[name]
        assert verify_logged(r, dist.public_key(), log.size, log.inclusion_proof(r.log_index), log.root())
        assert judge(params, at, log.inclusion_proof(at), r, log.size, log.root(), words[name], found, people,
                     trials=4, false_rate=1e-6)[0] == verdict
