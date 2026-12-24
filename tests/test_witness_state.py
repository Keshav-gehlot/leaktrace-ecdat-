import json
import time

import pytest

from leaktrace import witness_state
from leaktrace.central import sth_from, sth_json
from leaktrace.merkle import MerkleLog
from leaktrace.pqcore import MLDSASigner
from leaktrace.witness import (
    EquivocationError,
    NoteError,
    WitnessError,
    sign_tree_head,
    verify_tree_head,
)
from leaktrace.witness_state import open_witness

LOGK, OTHER, W = (MLDSASigner(seed=c * 32) for c in (b"l", b"x", b"1"))


def key(s):
    return {"alg": s.alg, "public_key": s.public_key().hex()}


def head(*entries, signer=LOGK):
    log = MerkleLog()
    for e in entries:
        log.append(e)
    return log, sign_tree_head(log, signer, 1766400000)


def reopen(tmp_path, k=LOGK):
    return open_witness(tmp_path, "w1", W, key(k))


def test_last_head_survives_a_restart_and_rollback_is_refused(tmp_path):
    log, h2 = head(b"a", b"b")
    reopen(tmp_path).cosign(h2)
    w = reopen(tmp_path)
    assert w.latest == h2
    with pytest.raises(WitnessError, match="rollback"):
        w.cosign(head(b"a")[1])
    log.append(b"c")
    h3 = sign_tree_head(log, LOGK, 1766400001)
    w.cosign(h3, log.consistency_proof(2, 3))
    assert reopen(tmp_path).latest == h3


def test_fork_evidence_is_saved_once_and_verifies(tmp_path):
    h, fork = head(b"a", b"b")[1], head(b"a", b"X")[1]
    reopen(tmp_path).cosign(h)
    for _ in range(2):                                   # shown the same fork on two runs
        with pytest.raises(EquivocationError):
            reopen(tmp_path).cosign(fork)
    w = reopen(tmp_path)
    assert w.evidence == [(h, fork)] and w.latest == h
    assert all(verify_tree_head(s, LOGK.public_key()) for s in w.evidence[0])


def test_changed_log_key_is_refused(tmp_path):
    reopen(tmp_path).cosign(head(b"a")[1])
    with pytest.raises(WitnessError, match="pinned"):
        reopen(tmp_path, OTHER)


def test_no_cosignature_leaves_when_the_state_cannot_be_saved(tmp_path):
    w = reopen(tmp_path)

    def full(_):
        raise OSError("disk full")
    w.save = full
    with pytest.raises(OSError, match="disk full"):
        w.cosign(head(b"a")[1])


@pytest.mark.parametrize("text", ["", "{}", '{"log_alg": 1'])
def test_damaged_state_is_an_error_not_a_fresh_start(tmp_path, text):
    (tmp_path / "w1.state.json").write_text(text)
    with pytest.raises(WitnessError):
        reopen(tmp_path)


def test_head_file_from_the_earlier_version_is_taken_over(tmp_path):
    h = head(b"a", b"b")[1]
    old = tmp_path / "w1.head.json"
    old.write_text(json.dumps(sth_json(h)))
    assert reopen(tmp_path).latest == sth_from(json.loads(old.read_text()))
    with pytest.raises(WitnessError, match="did not sign"):
        reopen(tmp_path, OTHER)                          # a swapped log key does not pass as a first run


# --- comparing notes: a server that shows each witness another log ---
W2 = MLDSASigner(seed=b"2" * 32)


def pair(tmp_path, one, two):
    """Two witnesses, each with the newest head of the log it was shown, and the note of the second in a shared folder."""
    a, b = (open_witness(tmp_path / n, n, s, key(LOGK)) for n, s in (("w1", W), ("w2", W2)))
    a.cosign(one)
    b.cosign(two)
    (tmp_path / "shared").mkdir()
    return a, b, witness_state.share(b, "w2", str(tmp_path / "shared"))


@pytest.fixture(autouse=True)
def folders(tmp_path):
    for n in ("w1", "w2"):
        (tmp_path / n).mkdir(exist_ok=True)


def test_witnesses_of_one_log_agree_whoever_is_further(tmp_path):
    log, big = head(b"a", b"b", b"c")
    for one, two, said in ((head(b"a", b"b")[1], big, "1 entries further"), (big, head(b"a", b"b")[1], "1 entries back"), (big, big, "the same log")):
        sub = tmp_path / said.replace(" ", "")
        for n in ("w1", "w2"):
            (sub / n).mkdir(parents=True)
        a, _, path = pair(sub, one, two)
        line = witness_state.compare(a, str(path), log.consistency_proof, time.time())
        assert line.startswith("w2 (key ") and said in line and not a.evidence and not a.unproven
    assert "3 days old" in witness_state.compare(a, str(path), log.consistency_proof, time.time() + 3 * 86400 + 60)


def test_two_logs_are_found_without_asking_the_server(tmp_path):
    a, _, path = pair(tmp_path, head(b"a", b"b")[1], head(b"a", b"x")[1])
    with pytest.raises(EquivocationError):
        witness_state.compare(a, str(path), None, time.time())
    again = open_witness(tmp_path / "w1", "w1", W, key(LOGK))
    [(x, y)] = again.evidence
    assert x.tree_size == y.tree_size and x.root != y.root and all(verify_tree_head(h, LOGK.public_key()) for h in (x, y))
    # the proof travels on with the note of the one who found it, to a third witness that saw only one of the logs
    third = open_witness(tmp_path, "w3", OTHER, key(LOGK))
    third.cosign(head(b"a", b"b")[1])
    with pytest.raises(EquivocationError):
        witness_state.compare(third, str(witness_state.share(again, "w1", str(tmp_path / "shared"))), None, time.time())
    assert len(third.evidence) == 1


def test_logs_of_different_length_need_a_proof_from_the_server(tmp_path):
    other, big = head(b"a", b"x", b"c")
    a, _, path = pair(tmp_path, head(b"a", b"b")[1], big)
    for prove in (lambda m, n: None, lambda m, n: [], other.consistency_proof):     # none, an empty one, one of the other log
        with pytest.raises(WitnessError, match="grew out of"):
            witness_state.compare(a, str(path), prove, time.time())
    assert len(open_witness(tmp_path / "w1", "w1", W, key(LOGK)).unproven) == 1 and not a.evidence


def test_a_useless_note_says_nothing_about_the_log(tmp_path):
    log, h = head(b"a", b"b")
    a, b, path = pair(tmp_path, h, h)
    good = json.loads(path.read_text())
    compare = lambda d: (path.write_text(d if isinstance(d, str) else json.dumps(d)), witness_state.compare(a, str(path), log.consistency_proof, time.time()))[1]  # noqa: E731
    for bad in ("", "[]", "null", "[" * 90_000, good | {"at": 1}, good | {"head": good["head"] | {"root": "00" * 48}}, good | {"signature": "00"}, good | {"alg": "none"}, "x" * (witness_state.MOST + 5)):
        with pytest.raises(NoteError):
            compare(bad)
    assert compare(good)
    # another witness's key under the same name, one's own note, and a head of another log
    path.write_bytes(witness_state.note(_with(OTHER, h, tmp_path), "w2", time.time()))
    with pytest.raises(NoteError, match="another key"):
        witness_state.compare(a, str(path), log.consistency_proof, time.time())
    own = witness_state.share(a, "w1", str(tmp_path / "shared"))
    with pytest.raises(NoteError, match="own note"):
        witness_state.compare(a, str(own), log.consistency_proof, time.time())
    b.latest = head(b"a", b"b", signer=OTHER)[1]
    with pytest.raises(NoteError, match="not signed by this log"):
        witness_state.compare(a, str(witness_state.share(b, "w2", str(tmp_path / "other.note.json"))), log.consistency_proof, time.time())
    with pytest.raises(NoteError, match="https"):
        witness_state.compare(a, "http://example.org/n.json", None, 0)
    assert not a.evidence and not a.unproven
    assert witness_state.places([str(tmp_path / "shared"), "https://example.org/n.json"], own) == [str(path), "https://example.org/n.json"]


def _with(signer, h, tmp_path):
    w = open_witness(tmp_path, "w9", signer, key(LOGK))
    w.cosign(h)
    return w
