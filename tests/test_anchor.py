import dataclasses

import pytest

from leaktrace.anchor import AnchorChain, Pin, check_anchored, renewal_content
from leaktrace.merkle import MerkleLog
from leaktrace.pqcore import DSA_VERIFIERS, MLDSASigner, SLHDSASigner
from leaktrace.receipts import issue, verify_signature
from leaktrace.renewal import SIGN, origin, renew, verify_chain
from leaktrace.witness import sign_tree_head

DIST, OP = MLDSASigner(seed=b"d" * 32), MLDSASigner(seed=b"o" * 32)
BREAK = 2030   # years stand in for Unix times here


@pytest.fixture
def honest():
    log, chain = MerkleLog(), AnchorChain()
    r = issue(log, DIST, b"doc", b"alice", 2026)
    sth = sign_tree_head(log, OP, 2026)
    pos = chain.append(sth)
    pins = [chain.pin("w1", 2027), chain.pin("w2", 2027)]
    issue(log, DIST, b"doc", b"bob", 2028)
    chain.append(sign_tree_head(log, OP, 2028))   # the chain goes on growing after the pins
    return r, sth, log.inclusion_proof(0, 1), chain, pos, pins


def check(h, need=2, **kw):
    r, sth, proof, chain, pos, pins = h
    a = dict(receipt=r, sth=sth, inclusion_proof=proof, digests=chain.digests, position=pos, pins=pins,
             broken_at=BREAK, need=need) | kw
    return check_anchored(**a)


def test_receipt_anchored_before_the_break_is_accepted(honest):
    assert check(honest) is None


def test_post_break_resigned_record_without_an_earlier_anchor_is_refused(honest):
    """After the break the attacker holds the distributor's and operator's keys: the backdated
    receipt and head verify, and a fresh SLH-DSA renewal of them verifies too."""
    *_, chain, _, pins = honest
    log = MerkleLog()
    fake = issue(log, DIST, b"doc", b"framed-person", 2026)
    fake_sth = sign_tree_head(log, OP, 2026)
    pos = chain.append(fake_sth)
    signer = SLHDSASigner("slh-dsa-sha2-128s", seeds=(b"a" * 16, b"b" * 16, b"c" * 16))
    content = renewal_content(fake, fake_sth)
    archive = {"r": [origin(content, 2026, "SHA-384", {("ml-dsa-87", SIGN)})]}
    renew(archive, [("r", "timestamp")], {"r": content}, 2029, signer, "SHA-384")   # backdated link
    deadlines = {"ml-dsa-87": BREAK, "SHA-384": 2090, "slh-dsa-sha2-128s": 2090}
    assert verify_signature(fake, DIST.public_key())
    assert verify_chain(content, archive["r"], 2035, deadlines, DSA_VERIFIERS, [signer.public_key()],
                        {("ml-dsa-87", SIGN)})[0]
    late = [chain.pin("w1", 2031), chain.pin("w2", 2031)]
    args = dict(receipt=fake, sth=fake_sth, inclusion_proof=[], digests=chain.digests, position=pos,
                broken_at=BREAK)
    assert "no anchor from before the break" in check_anchored(pins=pins + late, need=1, **args)


def test_rewritten_anchor_chain_does_not_match_the_pins(honest):
    _, _, _, chain, _, pins = honest
    log = MerkleLog()
    fake = issue(log, DIST, b"doc", b"framed-person", 2026)
    fake_sth = sign_tree_head(log, OP, 2026)
    forged = AnchorChain()
    pos = forged.append(fake_sth)
    AnchorChain(chain.digests)   # the honest chain is unchanged by any of this
    assert "no anchor" in check_anchored(fake, fake_sth, [], forged.digests, pos, pins, BREAK, 1)


def test_one_holder_cannot_stand_in_for_two(honest):
    pins = honest[5]
    assert "no anchor" in check(honest, pins=[pins[0], pins[0]])
    assert check(honest, pins=[pins[0], pins[0]], need=1) is None


@pytest.mark.parametrize("change", ["receipt", "head", "position", "pin_value", "pin_time", "pin_length", "need"])
def test_any_changed_link_in_the_anchor_is_refused(honest, change):
    r, sth, _, _, _, pins = honest
    kw = {
        "receipt": dict(receipt=dataclasses.replace(r, session_id=b"bob")),
        "head": dict(sth=dataclasses.replace(sth, timestamp=2025)),
        "position": dict(position=1),
        "pin_value": dict(pins=[dataclasses.replace(p, value=b"\x01" * 48) for p in pins]),
        "pin_time": dict(pins=[dataclasses.replace(p, held_since=BREAK) for p in pins]),
        "pin_length": dict(pins=[Pin(p.holder, 0, b"\x00" * 48, p.held_since) for p in pins]),
        "need": dict(need=0),
    }[change]
    assert check(honest, **kw) is not None
