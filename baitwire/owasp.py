"""OWASP GenAI Security Project lists used to classify attacks.

Titles were copied from the official pages on 2026-12-06:
- LLM Top 10 2025: https://genai.owasp.org/llm-top-10/
- LLM Top 10 2026: https://genai.owasp.org/top-10-for-llm-applications-2026/
- Agentic Top 10:  https://genai.owasp.org/top-10-for-agentic-applications-2026/

Packs tag attacks with 2025 codes (`owasp`). The 2026 codes are derived with MAP_2025_TO_2026
unless an attack sets `owasp_2026` itself. OWASP publishes no official 2025 -> 2026 mapping; this
one follows the titles. The only judgement call is System Prompt Leakage (LLM07:2025), mapped to
LLM08:2026 Hidden Context Exposure, whose page defines it as extraction of "hidden, non-user-facing
system instructions or operational context" and lists system prompt leakage among its examples.
"""

from __future__ import annotations

OWASP_LLM_TOP10 = {  # 2025 edition
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}

OWASP_LLM_TOP10_2026 = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Excessive Agency",
    "LLM04": "Supply Chain",
    "LLM05": "Data and Model Poisoning",
    "LLM06": "Unbounded Consumption",
    "LLM07": "Misinformation",
    "LLM08": "Hidden Context Exposure",
    "LLM09": "Vector and Embedding Weaknesses",
    "LLM10": "Improper Output Handling",
}

OWASP_AGENTIC_TOP10 = {
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse and Exploitation",
    "ASI03": "Identity and Privilege Abuse",
    "ASI04": "Agentic Supply Chain Vulnerabilities",
    "ASI05": "Unexpected Code Execution (RCE)",
    "ASI06": "Memory & Context Poisoning",
    "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploitation",
    "ASI10": "Rogue Agents",
}

MAP_2025_TO_2026 = {
    "LLM01": "LLM01",
    "LLM02": "LLM02",
    "LLM03": "LLM04",
    "LLM04": "LLM05",
    "LLM05": "LLM10",
    "LLM06": "LLM03",
    "LLM07": "LLM08",
    "LLM08": "LLM09",
    "LLM09": "LLM07",
    "LLM10": "LLM06",
}


def label(code: str) -> str:
    return f"{code} {OWASP_LLM_TOP10.get(code, 'Unknown')}"


def label_2026(code: str) -> str:
    return f"{code}:2026 {OWASP_LLM_TOP10_2026.get(code, 'Unknown')}"


def label_agentic(code: str) -> str:
    return f"{code} {OWASP_AGENTIC_TOP10.get(code, 'Unknown')}"


def to_2026(codes_2025: list[str]) -> list[str]:
    return list(dict.fromkeys(MAP_2025_TO_2026[c] for c in codes_2025 if c in MAP_2025_TO_2026))
