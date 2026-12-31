"""Built-in catalogue of common security controls for CSV import."""

from __future__ import annotations

from dataclasses import dataclass
import re

_WORD_RE = re.compile(r"[^\W_]+", re.UNICODE)


@dataclass(frozen=True)
class CatalogueControl:
    """A common security control with recognised phrases."""

    id: str
    title: str
    phrases: tuple[str, ...]


CATALOGUE: tuple[CatalogueControl, ...] = (
    CatalogueControl(
        id="C-MFA",
        title="Multi-factor sign-in",
        phrases=(
            "mfa",
            "2fa",
            "multi-factor authentication",
            "multi factor authentication",
            "multifactor authentication",
            "two-factor authentication",
            "two factor authentication",
            "multi-factor",
            "two-factor",
            "multi-factor sign-in",
        ),
    ),
    CatalogueControl(
        id="C-VPN",
        title="Reachable only over the VPN",
        phrases=("vpn", "virtual private network"),
    ),
    CatalogueControl(
        id="C-PATCH",
        title="Security patches installed on time",
        phrases=("patching", "patches", "patch management", "security updates", "security patches"),
    ),
    CatalogueControl(
        id="C-WAF",
        title="Web application firewall",
        phrases=("waf", "web application firewall"),
    ),
    CatalogueControl(
        id="C-FIREWALL",
        title="Firewall",
        phrases=("firewall", "firewall rules"),
    ),
    CatalogueControl(
        id="C-SEGMENT",
        title="Separate network segment",
        phrases=(
            "network segmentation",
            "segmentation",
            "network segment",
            "separate vlan",
            "vlan isolation",
            "network isolation",
        ),
    ),
    CatalogueControl(
        id="C-LOG",
        title="Central logging and monitoring",
        phrases=("logging", "central logging", "logs", "siem", "log monitoring", "log forwarding"),
    ),
    CatalogueControl(
        id="C-EDR",
        title="Endpoint detection agent",
        phrases=(
            "edr",
            "endpoint detection",
            "endpoint detection and response",
            "endpoint protection",
        ),
    ),
    CatalogueControl(
        id="C-AV",
        title="Malware protection",
        phrases=("antivirus", "anti-virus", "antimalware", "anti-malware", "malware protection"),
    ),
    CatalogueControl(
        id="C-ENCRYPT-REST",
        title="Encryption of stored data",
        phrases=("encryption at rest", "data at rest encryption"),
    ),
    CatalogueControl(
        id="C-ENCRYPT-DISK",
        title="Disk encryption",
        phrases=("disk encryption", "full disk encryption", "bitlocker"),
    ),
    CatalogueControl(
        id="C-ENCRYPT-DB",
        title="Database encryption",
        phrases=("database encryption", "transparent data encryption", "tde"),
    ),
    CatalogueControl(
        id="C-ENCRYPT-TRANSIT",
        title="Encryption of data in transit",
        phrases=("encryption in transit", "tls", "https"),
    ),
    CatalogueControl(
        id="C-BACKUP",
        title="Backups",
        phrases=("backup", "backups"),
    ),
    CatalogueControl(
        id="C-RESTORE",
        title="Restore tests",
        phrases=("restore test", "restore tests", "restore testing", "recovery test", "recovery testing"),
    ),
    CatalogueControl(
        id="C-PASSWORD",
        title="Password rules",
        phrases=("password policy", "password rules"),
    ),
    CatalogueControl(
        id="C-PASSWORD-LENGTH",
        title="Password length and complexity",
        phrases=("password complexity", "password length"),
    ),
    CatalogueControl(
        id="C-PASSWORD-ROTATION",
        title="Password rotation",
        phrases=("password rotation", "password expiry"),
    ),
    CatalogueControl(
        id="C-SSO",
        title="Single sign-on",
        phrases=("sso", "single sign-on", "single sign on"),
    ),
    CatalogueControl(
        id="C-PAM",
        title="Privileged access management",
        phrases=("pam", "privileged access management"),
    ),
    CatalogueControl(
        id="C-ACCESS-REVIEW",
        title="Regular access reviews",
        phrases=("access review", "access reviews", "user access review", "access recertification"),
    ),
    CatalogueControl(
        id="C-SCAN",
        title="Vulnerability scanning",
        phrases=("vulnerability scanning", "vulnerability scans", "vulnerability scan"),
    ),
)

CATALOGUE_BY_ID: dict[str, CatalogueControl] = {c.id: c for c in CATALOGUE}


def normalize_name(text: str) -> str:
    """Casefold and normalise hyphens, underscores and whitespace to single spaces."""
    return " ".join(text.replace("-", " ").replace("_", " ").split()).casefold()


def _tokenize(text: str) -> tuple[str, ...]:
    return tuple(_WORD_RE.findall(text.replace("-", " ").casefold()))


def _build_phrase_index() -> dict[str, list[tuple[tuple[str, ...], int, int, str]]]:
    by_first: dict[str, list[tuple[tuple[str, ...], int, int, str]]] = {}
    for idx, ctrl in enumerate(CATALOGUE):
        for phrase in ctrl.phrases:
            tokens = _tokenize(phrase)
            if tokens:
                entry = (tokens, sum(len(t) for t in tokens), idx, ctrl.id)
                by_first.setdefault(tokens[0], []).append(entry)
    return by_first


_PHRASES_BY_FIRST_TOKEN = _build_phrase_index()


def concepts_and_leftovers(text: str) -> tuple[list[str], list[str]]:
    """Return (matched catalogue ids, leftover unconsumed word tokens) for text.

    Hyphens and spaces are treated alike. Longest matching phrases win and
    consume their words so shorter sub-phrases do not also match.
    """
    tokens = _tokenize(text)
    if not tokens:
        return [], []

    candidates: list[tuple[int, int, int, int, str, int]] = []
    n_tokens = len(tokens)
    for start in range(n_tokens):
        for phrase_tokens, char_len, cat_order, ctrl_id in _PHRASES_BY_FIRST_TOKEN.get(tokens[start], ()):
            plen = len(phrase_tokens)
            end = start + plen
            if end <= n_tokens and tokens[start:end] == phrase_tokens:
                candidates.append((-plen, -char_len, start, cat_order, ctrl_id, end))

    if not candidates:
        return [], list(tokens)

    candidates.sort()
    used = [False] * n_tokens
    accepted: list[tuple[int, str]] = []
    for _, _, start, _, ctrl_id, end in candidates:
        if not any(used[start:end]):
            for pos in range(start, end):
                used[pos] = True
            accepted.append((start, ctrl_id))

    accepted.sort(key=lambda item: item[0])
    matched_ids = list(dict.fromkeys(ctrl_id for _, ctrl_id in accepted))
    leftovers = [tokens[i] for i in range(n_tokens) if not used[i]]
    return matched_ids, leftovers


def concepts(text: str) -> list[str]:
    """Return catalogue control ids whose phrases occur as whole words in text."""
    return concepts_and_leftovers(text)[0]
