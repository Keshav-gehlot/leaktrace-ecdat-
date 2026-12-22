import json

from ecdat.cbom import verify
from leaktrace.demo import run


def test_demo_releases_once_and_refuses_every_attack(tmp_path, capsys):
    r = run(tmp_path)
    assert r["released"] is True
    assert len(r["refused"]) == 9                      # 8 gate/witness attacks + intercepted wrap
    out = capsys.readouterr().out
    assert "!!" not in out                              # nothing slipped through
    assert ("ML-DSA-65", "ok") in r["cbom_components"]
    assert all(q != "vulnerable" for _, q in r["cbom_components"])   # nothing left to migrate
    cbom = json.loads((tmp_path / "cbom-leaktrace.json").read_text())
    sig = json.loads((tmp_path / "cbom-leaktrace.json.sig.json").read_text())
    assert verify(cbom, sig, bytes.fromhex(sig["public_key"]))
