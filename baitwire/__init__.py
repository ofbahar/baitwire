"""baitwire: security scanner for LLM applications.

Library use (the platform runner uses the same interface):

    from baitwire import load_packs, load_target_config, scan, to_dict
    result = scan(load_target_config(path), load_packs(), trials=3, cancel=event)
    doc = to_dict(result)   # results/v1
"""

__version__ = "0.6.0"

from .diff import compare, gate, load_results  # noqa: E402
from .loader import load_packs, load_target_config  # noqa: E402
from .report import SCHEMA, to_dict  # noqa: E402
from .runner import Limiter, ScanResult, scan, select  # noqa: E402

__all__ = [
    "SCHEMA", "Limiter", "ScanResult", "compare", "gate", "load_packs", "load_results",
    "load_target_config", "scan", "select", "to_dict", "__version__",
]
