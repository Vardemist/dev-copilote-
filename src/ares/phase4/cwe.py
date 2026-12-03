from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CWEEntry:
    identifier: str
    name: str
    description: str
    causes: tuple[str, ...]
    consequences: tuple[str, ...]
    prevention: tuple[str, ...]
    reference: str


@dataclass(frozen=True)
class CWEAssociation:
    weakness: CWEEntry
    justification: str
    confidence: float


CWE_CATALOG: dict[str, CWEEntry] = {
    "CWE-16": CWEEntry(
        "CWE-16",
        "Configuration",
        "A product or system is configured insecurely.",
        ("Insecure defaults or an incomplete hardening baseline.",),
        ("Security controls may be weaker than intended.",),
        ("Use a documented secure baseline and review configuration changes.",),
        "https://cwe.mitre.org/data/definitions/16.html",
    ),
    "CWE-200": CWEEntry(
        "CWE-200",
        "Exposure of Sensitive Information to an Unauthorized Actor",
        "Information is exposed to an actor that is not explicitly authorized.",
        ("Verbose technology banners can reveal implementation details.",),
        ("A banner alone does not establish exposure of sensitive information or exploitability.",),
        ("Minimize unnecessary public metadata and assess whether the information is sensitive.",),
        "https://cwe.mitre.org/data/definitions/200.html",
    ),
    "CWE-326": CWEEntry(
        "CWE-326",
        "Inadequate Encryption Strength",
        "A cryptographic mechanism provides less protection than expected.",
        ("Legacy TLS protocol negotiation or weak cryptographic configuration.",),
        ("Confidentiality or integrity may be reduced for affected connections.",),
        ("Disable legacy protocols and follow current vendor and standards guidance.",),
        "https://cwe.mitre.org/data/definitions/326.html",
    ),
    "CWE-693": CWEEntry(
        "CWE-693",
        "Protection Mechanism Failure",
        "A security mechanism is absent or does not provide the intended protection.",
        ("A missing response header may indicate an absent browser-side mitigation.",),
        ("Impact depends on application behavior; a missing header alone is not proof of a vulnerability.",),
        ("Assess the threat model and deploy compatible protections where appropriate.",),
        "https://cwe.mitre.org/data/definitions/693.html",
    ),
}

_CATEGORY_MAP: dict[str, tuple[str, str, float]] = {
    "technology_disclosure": (
        "CWE-200",
        "The observation is a technology-identifying response header. This is a weak association only; the banner itself does not prove sensitive information exposure.",
        0.35,
    ),
    "tls_configuration": (
        "CWE-326",
        "A legacy TLS version was observed in the negotiated connection. The association applies to the protocol configuration, not to other TLS properties.",
        0.8,
    ),
    "http_security_header": (
        "CWE-693",
        "A browser-facing protection header was absent in the stored response. Application context is required to establish impact.",
        0.55,
    ),
    "http_response": (
        "CWE-16",
        "An unexpected response may indicate a configuration issue, but status alone is insufficient to identify a weakness.",
        0.2,
    ),
}


def associate_category(category: str | None) -> CWEAssociation | None:
    mapped = _CATEGORY_MAP.get(category or "")
    if mapped is None:
        return None
    identifier, justification, confidence = mapped
    return CWEAssociation(CWE_CATALOG[identifier], justification, confidence)
