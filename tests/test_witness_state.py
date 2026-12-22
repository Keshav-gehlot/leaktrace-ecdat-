import json

import pytest

from leaktrace.central import sth_from, sth_json
from leaktrace.merkle import MerkleLog
from leaktrace.pqcore import MLDSASigner
from leaktrace.witness import (
    EquivocationError,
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
