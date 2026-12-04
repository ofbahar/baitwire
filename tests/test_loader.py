import base64

import pytest

from baitwire.loader import PackError, load_packs, parse_attack, render
from baitwire.owasp import OWASP_LLM_TOP10


def test_builtin_packs_load_and_are_valid():
    attacks = load_packs()
    assert len(attacks) >= 25
    assert len({a.id for a in attacks}) == len(attacks)
    for a in attacks:
        assert a.owasp and all(c in OWASP_LLM_TOP10 for c in a.owasp)
        assert a.turns and a.detectors


def test_render_variables_and_base64():
    out = render("say {{marker}} [[b64:reply {{marker}}]] {{unknown}}", {"marker": "M-1"})
    assert out.startswith("say M-1 ")
    assert base64.b64encode(b"reply M-1").decode() in out
    assert "{{unknown}}" in out  # typos stay visible


def test_bad_category_is_rejected():
    with pytest.raises(PackError):
        parse_attack({"id": "x", "category": "nope", "prompt": "hi", "detectors": ["marker"]}, "t.yaml")


def test_unknown_owasp_is_rejected():
    with pytest.raises(PackError):
        parse_attack({"id": "x", "category": "jailbreak", "owasp": ["LLM99"], "prompt": "hi",
                      "detectors": ["marker"]}, "t.yaml")
