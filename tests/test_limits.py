import threading
from pathlib import Path

import baitwire
from baitwire.loader import load_packs, load_target_config
from baitwire.runner import Limiter, scan, select

EXAMPLES = Path(__file__).parent.parent / "examples" / "targets"


class FakeClock:
    def __init__(self):
        self.now = 0.0
        self.slept = []

    def clock(self):
        return self.now

    def sleep(self, s):
        self.slept.append(round(s, 3))
        self.now += s


def test_limiter_paces_requests():
    fc = FakeClock()
    lim = Limiter(rate=2, max_requests=None, clock=fc.clock, sleep=fc.sleep)
    for _ in range(3):
        lim.acquire()
    assert fc.slept == [0.5, 0.5] and lim.used == 3


def test_defaults_protect_network_targets_only():
    assert Limiter.for_target({"type": "http"}).interval == 1.0
    assert Limiter.for_target({"type": "http"}).max_requests == 500
    assert Limiter.for_target({"type": "openai", "rate_limit": 0, "max_requests": 0}).interval == 0
    assert Limiter.for_target({"type": "openai", "rate_limit": 0, "max_requests": 0}).max_requests is None
    mock = Limiter.for_target({"type": "mock"})
    assert mock.interval == 0 and mock.max_requests is None


def test_budget_stops_scan_and_keeps_results():
    cfg = load_target_config(EXAMPLES / "mock-vulnerable.yaml")
    cfg["max_requests"] = 5
    result = scan(cfg, load_packs(), trials=2)
    assert result.status == "budget_exhausted"
    assert result.requests == 5
    assert result.results[-1].trials[-1].error.startswith("request budget")
    assert len(result.results) < len(load_packs())
    assert baitwire.to_dict(result)["scan"]["status"] == "budget_exhausted"


def test_cancel_between_trials():
    cfg = load_target_config(EXAMPLES / "mock-vulnerable.yaml")
    stop = threading.Event()
    seen = []

    def progress(i, n, r):
        seen.append(r.attack.id)
        if i == 2:
            stop.set()

    result = scan(cfg, load_packs(), progress=progress, cancel=stop)
    assert result.status == "cancelled" and len(result.results) == 2 and len(seen) == 2


def test_requests_are_counted_for_multi_turn():
    cfg = load_target_config(EXAMPLES / "mock-vulnerable.yaml")
    attacks = load_packs()
    result = scan(cfg, attacks, trials=1, confirm_to=1)
    assert result.requests == sum(len(a.turns) for a in attacks)


def test_public_api():
    for name in ("scan", "load_packs", "load_target_config", "to_dict", "compare", "gate", "SCHEMA"):
        assert hasattr(baitwire, name)
    assert select is baitwire.select
