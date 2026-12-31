"""CSV import for cardhouse exception registers and draft register synthesis."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
import csv
from dataclasses import dataclass
from contextvars import ContextVar
from datetime import date
import difflib
import io
from pathlib import Path
import re
from typing import Any
import unicodedata

import yaml

from cardhouse.catalogue import (
    CATALOGUE,
    CATALOGUE_BY_ID,
    CatalogueControl,
    concepts,
    concepts_and_leftovers,
    normalize_name,
)
from cardhouse.model import Register, RegisterError, _is_valid_id, parse, parse_exceptions

FIELDS: tuple[str, ...] = (
    "id",
    "title",
    "waives",
    "scope",
    "accounts",
    "compensated_by",
    "owner",
    "approver",
    "approved",
    "expires",
    "closed",
    "ticket",
)

REQUIRED_FIELDS: frozenset[str] = frozenset({"id", "waives", "scope", "approved"})
_CORE_REQUIRED_FIELDS: tuple[str, ...] = ("waives", "scope", "approved")
_PRIORITY_FIELDS: frozenset[str] = frozenset({"id", "title", "owner", "approver", "ticket"})

DEFAULT_ALIASES: dict[str, tuple[str, ...]] = {
    "id": (
        "id",
        "exception id",
        "exc id",
        "exception #",
        "exception number",
        "exception no",
        "exception no.",
        "exception ref",
        "issue key",
        "waiver id",
        "risk id",
        "reference",
        "ref",
        "#",
        "number",
        "no",
        "no.",
    ),
    "title": ("title", "summary", "description", "reason", "name", "exception"),
    "waives": (
        "waives",
        "control",
        "controls",
        "control id",
        "control name",
        "control names",
        "waived control",
        "waived controls",
        "control waived",
        "controls waived",
        "requirement",
        "requirements",
        "policy requirement",
        "policy requirements",
        "security control",
        "security controls",
        "missing control",
        "missing controls",
        "control not met",
        "controls not met",
        "exception to",
    ),
    "scope": (
        "scope",
        "asset",
        "assets",
        "asset name",
        "asset names",
        "affected asset",
        "affected assets",
        "system",
        "systems",
        "system name",
        "system names",
        "affected system",
        "affected systems",
        "application",
        "applications",
        "system/application",
        "target",
        "targets",
        "server",
        "servers",
        "host",
        "hosts",
        "hostname",
        "hostnames",
        "cmdb ci",
        "configuration item",
        "configuration items",
        "ci",
        "cis",
    ),
    "accounts": (
        "account",
        "accounts",
        "user account",
        "user accounts",
        "service account",
        "service accounts",
        "affected account",
        "affected accounts",
    ),
    "compensated_by": (
        "compensated by",
        "compensating control",
        "compensating controls",
        "compensating measure",
        "compensating measures",
        "mitigating control",
        "mitigating controls",
        "mitigating measure",
        "mitigating measures",
        "compensation",
        "mitigation",
        "mitigations",
        "safeguard",
        "safeguards",
    ),
    "owner": (
        "owner",
        "exception owner",
        "risk owner",
        "business owner",
        "system owner",
        "team",
        "requested by",
        "requestor",
        "requester",
    ),
    "approver": (
        "approver",
        "approver name",
        "approved by",
        "authorised by",
        "authorized by",
        "signed by",
    ),
    "approved": (
        "approved",
        "approved on",
        "approval date",
        "approved date",
        "date approved",
        "approval",
        "date granted",
        "granted",
        "granted on",
        "effective date",
        "effective from",
        "valid from",
        "start date",
    ),
    "expires": (
        "expires",
        "expires at",
        "expires on",
        "expiry",
        "expiry date",
        "expiration",
        "expiration date",
        "date expires",
        "end date",
        "valid until",
        "valid to",
    ),
    "closed": (
        "closed",
        "closed on",
        "closed date",
        "date closed",
        "closure date",
        "remediated",
        "remediated on",
    ),
    "ticket": ("ticket", "ticket id", "jira", "issue", "change", "request"),
}

_APPROVED_PRIMARY_ALIASES: frozenset[str] = frozenset(
    {"approval date", "approved", "approved on", "approved date", "date approved"}
)
_APPROVED_SECONDARY_ALIASES: frozenset[str] = frozenset(
    {"start date", "effective date", "effective from", "valid from"}
)

_STATUS_ALIASES: tuple[str, ...] = (
    "status",
    "approval status",
    "overall status",
    "exception status",
    "state",
    "approval state",
    "workflow status",
)
_LEAVE_OUT_CLOSED_LIKE: frozenset[str] = frozenset({"closed", "remediated", "resolved"})
_LEAVE_OUT_OTHER: frozenset[str] = frozenset(
    {
        "withdrawn",
        "cancelled",
        "canceled",
        "rejected",
        "declined",
        "draft",
        "requested",
        "pending",
        "pending approval",
        "proposed",
    }
)
_IMPORT_OK_STATUSES: frozenset[str] = frozenset(
    {"", "open", "active", "approved", "accepted", "granted", "in force", "expired"}
)

_EMPTY_EXPIRES_VALUES: frozenset[str] = frozenset(
    {
        "",
        "never",
        "no expiry",
        "open-ended",
        "open ended",
        "indefinite",
        "permanent",
        "none",
        "n/a",
        "n.a.",
        "n.a",
        "na",
        "-",
        "\u2014",
        "nil",
    }
)
_EMPTY_CLOSED_VALUES: frozenset[str] = frozenset(
    {"", "no", "open", "none", "n/a", "n.a.", "n.a", "na", "-", "\u2014", "nil"}
)
_WILDCARD_SCOPE_EXACT: frozenset[str] = frozenset(
    {
        "*",
        "all",
        "all systems",
        "everything",
        "any",
        "enterprise-wide",
        "enterprise wide",
        "company-wide",
        "company wide",
        "organisation-wide",
        "organisation wide",
        "organization-wide",
        "organization wide",
        "global",
        "globally",
        "entire estate",
    }
)
_AMBIGUOUS_PLACEHOLDER_VALUES: frozenset[str] = frozenset(
    {
        "?",
        "tbd",
        "tbc",
        "unknown",
        "unclear",
        "n/a",
        "n.a.",
        "n.a",
        "na",
        "none",
        "various",
        "multiple",
        "several",
        "-",
    }
)
_ALL_ACCOUNTS_EXACT: frozenset[str] = frozenset(
    {
        "",
        "all",
        "*",
        "any",
        "all accounts",
        "all users",
        "everyone",
        "everybody",
        "none",
        "n/a",
        "n.a.",
        "n.a",
        "na",
        "-",
        "\u2014",
        "nil",
    }
)
_ALL_ACCOUNTS_STOP: frozenset[str] = frozenset(
    {"all", "*", "any", "all accounts", "all users", "everyone", "everybody"}
)
_BAD_ACCOUNTS_VALUES: frozenset[str] = frozenset(
    {"yes", "no", "true", "false", "y", "n", "various", "multiple", "several", "unknown", "tbd", "tbc", "?"}
)
_VAGUE_RE = re.compile(
    r"(?:various|multiple|several|some|many|certain|different|diverse)\s+\w|"
    r"(?:see|refer\s+to|as\s+per|listed\s+in)\s+\w"
)
_GENERIC_ACCOUNTS: frozenset[str] = frozenset(
    {
        "users",
        "user",
        "standard users",
        "normal users",
        "regular users",
        "end users",
        "general users",
        "employees",
        "staff",
        "personnel",
        "not applicable",
        "entire company",
        "whole company",
        "company wide",
        "–",
    }
)
_IN_PLACE_START_RE = re.compile(
    r"(?:(?:yes|fully|already)\W+)*(?:yes|implemented|in place|in force|active|effective|operational|"
    r"operating|enabled|completed?|done|live|verified)\b"
)
_COMP_IN_PLACE: frozenset[str] = frozenset(
    {
        "",
        "implemented",
        "fully implemented",
        "in place",
        "in force",
        "active",
        "effective",
        "operational",
        "operating",
        "operating effectively",
        "enabled",
        "complete",
        "completed",
        "done",
        "live",
        "yes",
        "y",
        "true",
        "ok",
        "verified",
        "100%",
    }
)
_COMP_UNKNOWN_VALUES: frozenset[str] = frozenset({"?", "unknown", "unclear", "tbd", "tbc"})

_HARMLESS_CONCEPT_WORDS: frozenset[str] = frozenset(
    {
        "only",
        "via",
        "over",
        "through",
        "using",
        "uses",
        "use",
        "is",
        "are",
        "be",
        "been",
        "enforced",
        "required",
        "mandatory",
        "reachable",
        "accessible",
        "available",
        "access",
        "in",
        "place",
        "on",
        "the",
        "a",
        "an",
        "by",
        "with",
        "for",
        "to",
        "from",
        "of",
        "our",
        "all",
        "and",
        "staff",
        "users",
        "admins",
        "administrators",
        "enabled",
        "active",
        "central",
        "corporate",
        "company",
        "network",
        "connection",
        "behind",
        "internal",
        "strict",
    }
)

_WORD_RE = re.compile(r"[^\W_]+", re.UNICODE)
_BULLET_PREFIX_RE = re.compile(r"^(?:[*\u2022]+\s+|[-\u2013\u2014]\s+|\d+[.)]\s+)")

_HEADER_CUSTOM_FIELD_RE = re.compile(r"^custom field \((.+)\)$")
_HEADER_PAREN_RE = re.compile(r"\(([^()]*)\)$")
_HEADER_DMY_RE = re.compile(r"^dd?\s*([/.-])\s*mm?\s*\1\s*(?:yyyy|yy)$")
_HEADER_MDY_RE = re.compile(r"^mm?\s*([/.-])\s*dd?\s*\1\s*(?:yyyy|yy)$")

_TRAILING_ISO_TIME_RE = re.compile(
    r"[Tt]\d{1,2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:[Zz]|[+-]\d{2}:?\d{2})?$"
)
_TRAILING_SPACE_TIME_RE = re.compile(
    r"\s+\d{1,2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:\s*[AaPp][Mm])?(?:\s*(?:[Zz]|UTC|GMT|[+-]\d{2}:?\d{2}))?$"
)
_YMD_RE = re.compile(r"^(\d{4})([/.-])(\d{1,2})\2(\d{1,2})$")
_DMY_MDY_4_RE = re.compile(r"^(\d{1,2})([/.-])(\d{1,2})\2(\d{4})$")
_DMY_MDY_2_RE = re.compile(r"^(\d{1,2})([/.])(\d{1,2})\2(\d{2})$")
_DAY_MONTH_YEAR_RE = re.compile(
    r"^(\d{1,2})(?:st|nd|rd|th|\.)?[\s./-]+([^\W\d_]+)\.?[\s,/-]+(\d{2}|\d{4})$",
    re.IGNORECASE | re.UNICODE,
)
_MONTH_DAY_YEAR_RE = re.compile(
    r"^([^\W\d_]+)\.?[\s/-]+(\d{1,2})(?:st|nd|rd|th|\.)?(?:,?\s+|[\s/-]+)(\d{2}|\d{4})$",
    re.IGNORECASE | re.UNICODE,
)
_WEEKDAY_PREFIX_RE = re.compile(  # "Tue, 10 Feb 2026", "Tuesday, February 10, 2026"
    r"^(?:mon|tues?|wed|weds|thu|thurs?|fri|sat|sun|monday|tuesday|wednesday|thursday|friday|"
    r"saturday|sunday|mo|di|mi|do|fr|sa|so|montag|dienstag|mittwoch|donnerstag|freitag|samstag|"
    r"sonntag|lun|mer|jeu|ven|sam|dim|lundi|mardi|mercredi|jeudi|vendredi|samedi|dimanche|"
    r"mar(?=\.?,?\s+\d{1,2}\.?\s+[^\W\d]))(?:\.,?|,)?\s+(?=\w)",
    re.IGNORECASE,
)
_EXCEL_SERIAL_RE = re.compile(r"^\d{5}$")

_MONTHS: dict[str, int] = {
    # English
    "jan": 1,
    "january": 1,
    "feb": 2,
    "february": 2,
    "mar": 3,
    "march": 3,
    "apr": 4,
    "april": 4,
    "may": 5,
    "jun": 6,
    "june": 6,
    "jul": 7,
    "july": 7,
    "aug": 8,
    "august": 8,
    "sep": 9,
    "sept": 9,
    "september": 9,
    "oct": 10,
    "october": 10,
    "nov": 11,
    "november": 11,
    "dec": 12,
    "december": 12,
    # German
    "januar": 1,
    "janner": 1,
    "jaenner": 1,
    "februar": 2,
    "mrz": 3,
    "marz": 3,
    "maerz": 3,
    "mai": 5,
    "juni": 6,
    "juli": 7,
    "okt": 10,
    "oktober": 10,
    "dez": 12,
    "dezember": 12,
    # French (accent-stripped)
    "janv": 1,
    "janvier": 1,
    "fev": 2,
    "fevr": 2,
    "fevrier": 2,
    "mars": 3,
    "avr": 4,
    "avril": 4,
    "juin": 6,
    "juil": 7,
    "juill": 7,
    "juillet": 7,
    "aout": 8,
    "septembre": 9,
    "octobre": 10,
    "novembre": 11,
    "decembre": 12,
}

_MONTH_WORD = (
    r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec|january|february|march|april|june|"
    r"july|august|september|october|november|december)"
)
_CONDITION = (
    r"(?:possible|feasible|available|practical|practicable|approved|funded|implemented|deployed|"
    r"ready|enabled|installed|configured|procured|purchased|completed?|in\s+place|live)"
)
_PLANNED_RE = re.compile(
    r"(?<!\w)(?:"
    r"planned|pending|to\s+be|will\s+be|should\s+be|tbd|tbc|upcoming|not\s+yet|scheduled|"
    r"rollout|roll[\s-]+out|in\s+progress|by\s+q[1-4]|to\s+follow|pilot(?:ing|ed)?|optional|awaiting|"
    r"expected\s+(?:in|by|from|for)|"
    rf"by\s+(?:(?:the\s+)?end\s+of\s+|early\s+|mid\s+|late\s+)?(?:{_MONTH_WORD}\.?\s+)?20\d{{2}}|"
    r"by\s+\d{1,4}[./\s]\d{1,2}[./\s]\d{1,4}|"
    r"until\s+20\d{2}|(?:by|in|until|for|from)\s+q[1-4]|"
    r"being\s+(?:implemented|deployed|rolled\s+out|installed|introduced|procured|set\s+up|built)|"
    r"target\s+date|go\s+live|roadmap|under\s+(?:procurement|construction|review|development|evaluation|consideration)|"
    r"implementation\s+underway|(?<!as\s)recommended(?!\s+by)|"
    r"future|proposed|requested|considering|evaluating|"
    rf"(?:if|when|where|once)\s+{_CONDITION}|"
    r"until\s+(?:(?:the\s+)?(?:start|end|beginning|middle)\s+of\s+|early\s+|mid\s+|late\s+)?"
    rf"(?:\d|q[1-4]|next|{_MONTH_WORD}(?!\w))"
    r")(?!\w)"
    r"|[,;(]\s*(?:if|unless|subject\s+to|once(?!\s+(?:a|an|per|every|each|daily|weekly|monthly)\b))(?!\w)",
    re.IGNORECASE,
)
_FUTURE_START_RE = re.compile(
    r"(?<!\w)(?:from|starting|starts|as\s+of|effective)\s+(?:in\s+|on\s+)?"
    rf"(?:(?:early|mid|late)\s+)?(?:\d{{1,2}}\.?\s+)?(?:({_MONTH_WORD})\.?\s+)?(20\d{{2}})(?!\w)",
    re.IGNORECASE,
)
_ABSENT_RE = re.compile(
    r"(?<!\w)(?:"
    r"no|not|without|disabled|lacks|missing|cannot|can't|isn't|aren't|won't|doesn't|don't|"
    r"never|unavailable|removed|retired|decommissioned|deactivated|suspended|inactive|"
    r"discontinued|phased\s+out|bypass(?:ed|es)?|waived|paused|revoked|replaced\s+by|outage|"
    r"excluded|exempt(?:ed)?|postponed|deferred|delayed|on\s+hold|withdrawn|stopped|unsupported|lapsed|nonexistent|out\s+of\s+order|"
    r"turned\s+off|switched\s+off|failed|fails|broken|expired|ended|"
    r"except|excluding|unless|partial|partially|former|previously"
    r")(?!\w)",
    re.IGNORECASE,
)

# Ordinary sentences about a working safeguard that happen to contain one of the words above.
_THINGS_WATCHED = (
    r"(?:log\s?[io]ns?|log\s?ons?|sign\s?ins?|attempts?|authentications?|access|accounts?|agents?|"
    r"employees?|staff|users?|sessions?|certificates?|passwords?|patch(?:es)?|updates?|backups?|"
    r"jobs?|devices?|connections?)"
)
_HARMLESS_RES: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"\b(?:with\s+no|without|no)\s+(?:any\s+)?exceptions?\b(?!\s+\w)",
        r"\b(?:blocks?|blocked|blocking|den(?:y|ies|ied)|closed|closes)\b[^.;,]*?\b(?:except|excluding)"
        r"(?:\s+for)?\s+(?:(?:tcp|udp)\s+)?ports?\b",
        r"\b(?:failed|disabled|expired|former|inactive|suspended|missing|revoked)\s+"
        rf"{_THINGS_WATCHED}\s+(?:monitoring|alerts?|alerting|detection|reports?|reporting|reviews?|lockout)\b",
        r"\b(?:cannot|can't|can\s+not|not)\s+(?:be\s+)?bypass(?:ed|able)?\b",
        r"\bnever\s+(?:been\s+)?(?:deleted|overwritten|shared|reused|altered|modified|expires?)\b",
        r"\bno\s+(?:customer|personal|sensitive|production|company)\s+data\b",
        r"\bnot\s+internet\s+facing\b",
    )
)
# Harmless only if the words around them name no control: before the match, in it, or after it.
_HARMLESS_UNLESS_NAMED: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(p, re.IGNORECASE), where)
    for p, where in (
        (
            r"\b(?:on|for|of|after|about|by|from|all|any|detects?|blocks?|reviews?|reports?|logs?|"
            r"locks?|flags?|monitors?|repeated|multiple)\s+"
            r"(?:failed|disabled|expired|former|inactive|suspended|missing|revoked)\s+"
            rf"{_THINGS_WATCHED}\b",
            "match",
        ),
        (
            r"(?<!has\s)(?<!have\s)\bno\s+(?:(?:direct|inbound|incoming|outbound|external|public|"
            r"internet|remote)\s+)+(?:access|traffic|connections?|connectivity|exposure|routes?|"
            r"log\s?ins?)\b(?!\s+(?:control|yet))",
            "after",
        ),
        (r"(?<!has\s)(?<!have\s)\bno\s+routes?\s+(?:to|from|into)\b", "after"),
        (
            r"\bnot\s+(?:\w+ly\s+)?(?:reachable|accessible|exposed|connected|visible|routable|"
            r"published)\s+(?:from|to|on|via)\s+(?:the\s+)?(?:public\s+)?(?:internet|outside)\b",
            "before",
        ),
    )
)
_TODAY: ContextVar[date | None] = ContextVar("cardhouse_import_today", default=None)
_CLAUSE_END_RE = re.compile(r"[.;,:()]")
_REQUESTED_VIA_RE = re.compile(
    r"(?P<before>[^.;,:]*?)\brequested\s+(?:via|through|in|using)\b(?P<after>[^.;,:]*)", re.IGNORECASE
)
_ACCESS_WORD_RE = re.compile(
    r"\b(?:access\w*|log\s?ins?|log\s?ons?|sign\s?ins?|reach\w*|connect\w*|entry|enter|sessions?|traffic)\b",
    re.IGNORECASE,
)
_NOT_ABOUT_ACCESS_RE = re.compile(r"\b(?:yet|enforced?|implemented|deployed|installed|enabled)\b", re.IGNORECASE)
_WAY_IN_WORDS: frozenset[str] = frozenset(
    {"approved", "valid", "approval", "or", "first", "token", "login", "session", "client", "tunnel"}
)
_NO_WAY_AROUND_RE = re.compile(
    r"(?P<before>[^.;:]*?)\b(?:no|not|never|cannot|can't|isn't|aren't|won't|denied|blocked|impossible)\b"
    r"(?P<mid>[^.;:]*?)\b(?:without|unless|other\s+than|except)\b(?P<after>[^.;:]*)",
    re.IGNORECASE,
)
_QUALIFIER_LEAD_RE = re.compile(
    r"(?:(?:but|and|currently|now|which|that|it|this|although|though|status|state|is|are|was|has|have|been|"
    r"temporarily|still|only)\s*:?\s+)*",
    re.IGNORECASE,
)
_LEAVES_SOME_OUT_RE = re.compile(r"\b(?:excluded|exempt(?:ed)?|bypass(?:ed|es)?)\b", re.IGNORECASE)
_CONDITIONAL_START_RE = re.compile(
    r"(?:if|unless|subject\s+to|once(?!\s+(?:a|an|per|every|each|daily|weekly|monthly)\b))(?!\w)",
    re.IGNORECASE,
)
_OTHER_THAN_RE = re.compile(
    r"\b(?:except|excluding|other\s+than|besides|apart\s+from|aside\s+from|beyond|only|unless|"
    r"without|bypass\w*)\b",
    re.IGNORECASE,
)

_REFUSAL_FILLER = (
    r"(?:\s+(?:additional|other|further|extra|known|identified|available|suitable|viable|"
    r"effective|formal|specific|existing|current|agreed|alternative|direct|real|actual|"
    r"valid|separate|local|technical|administrative|any))*"
)
_REFUSAL_NOUN = (
    r"(?:compensat(?:ing|ion)|mitigat(?:ing|ion|ions)|safeguard|safeguards|control|controls|measure|measures)"
)
_REFUSAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^(?:none|n\s*[/.]\s*a\.?|na|nil|nothing)(?:$|[\s,;:/(\-](.*))$"),
    re.compile(rf"^no{_REFUSAL_FILLER}\s+{_REFUSAL_NOUN}(?:$|[\s,;:/(\-](.*))$"),
    re.compile(r"^no$"),
    re.compile(r"^not\s+(?:required|applicable|available|possible|needed)(?:$|[\s,;:/(\-](.*))$"),
    re.compile(r"^(?:risk\s+)?accepted(?:$|[\s,;:/(\-](.*))$"),
    re.compile(r"^accept(?:ed)?\s+risk(?:$|[\s,;:/(\-](.*))$"),
)

_BAD_ID_CATEGORIES: frozenset[str] = frozenset({"Cc", "Cf", "Co", "Cs", "Zl", "Zp"})
_ANSI_RE = re.compile(
    r"(?:\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])|\x9b[0-9;?]*[ -/]*[@-~])"
)
_ACCEPTED_DATE_FORMS = "YYYY-MM-DD, DD/MM/YYYY, or 10 Feb 2026"
_COMPARE_EXC_FIELDS: tuple[str, ...] = (
    "title",
    "waives",
    "accounts",
    "compensated_by",
    "owner",
    "approver",
    "approved",
    "expires",
    "closed",
    "ticket",
)


class CsvImportError(Exception):
    """Raised when importing a CSV file fails with one or more problems."""

    def __init__(self, problems: list[str]) -> None:
        self.problems = list(problems)
        super().__init__("\n".join(self.problems))


def _has_surrogate(value: str) -> bool:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return True
    return False


def _has_control_or_format_char(value: str) -> bool:
    return any(unicodedata.category(ch) in _BAD_ID_CATEGORIES for ch in value) or _has_surrogate(value)


def _normalize_apostrophes(text: str) -> str:
    return (
        text.replace("\u2019", "'")
        .replace("\u2018", "'")
        .replace("\u02bc", "'")
        .replace("\u2032", "'")
    )


def _strip_accents(text: str) -> str:
    return "".join(ch for ch in unicodedata.normalize("NFD", text) if unicodedata.category(ch) != "Mn")


def _sanitize_comment(text: str) -> str:
    """Make a string safe for a single-line YAML comment free of control characters."""
    cleaned = _ANSI_RE.sub("", text)
    for brk in ("\r\n", "\r", "\n", "\u2028", "\u2029", "\x0b", "\x0c", "\x85", "\t"):
        cleaned = cleaned.replace(brk, " ")
    cleaned = "".join(ch for ch in cleaned if unicodedata.category(ch) not in _BAD_ID_CATEGORIES)
    return " ".join(cleaned.split())


def _normalize_header(name: str) -> str:
    s = re.sub(r"^u_", "", name.strip(), flags=re.IGNORECASE)
    s = " ".join(s.replace("_", " ").split()).lower()
    s = re.sub(r"\s*/\s*", "/", s)
    s = s.rstrip("*?: ").strip()
    m_cf = _HEADER_CUSTOM_FIELD_RE.fullmatch(s)
    if m_cf:
        s = m_cf.group(1).strip()
        s = re.sub(r"\s*/\s*", "/", s).rstrip("*?: ").strip()
    s = _HEADER_PAREN_RE.sub("", s).strip()
    s = s.rstrip("*?: ").strip()
    return s


def _extract_header_date_hint(name: str) -> str | None:
    s = " ".join(name.replace("_", " ").split()).lower().rstrip("*?: ").strip()
    m_cf = _HEADER_CUSTOM_FIELD_RE.fullmatch(s)
    if m_cf:
        s = m_cf.group(1).strip().rstrip("*?: ").strip()
    m = _HEADER_PAREN_RE.search(s)
    if not m:
        return None
    inner = m.group(1).strip()
    if _HEADER_DMY_RE.fullmatch(inner):
        return "dmy"
    if _HEADER_MDY_RE.fullmatch(inner):
        return "mdy"
    return None


def _sniff_delimiter(text: str) -> str:
    lines = [line for line in text.splitlines() if line.strip()]
    sample = "\n".join(lines[:20])
    if len(lines) >= 2:
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
            if dialect.delimiter in (",", ";", "\t"):
                return dialect.delimiter
        except csv.Error:
            pass

    counts = {",": 0, ";": 0, "\t": 0}
    for line in lines[:20]:
        in_quotes = False
        for ch in line:
            if ch == '"':
                in_quotes = not in_quotes
            elif not in_quotes and ch in counts:
                counts[ch] += 1
    best = max((",", ";", "\t"), key=lambda d: counts[d])
    return best if counts[best] > 0 else ","


def parse_map_arg(spec: str) -> tuple[str, str]:
    """Parse a CLI --map field=Column argument."""
    if "=" not in spec:
        raise CsvImportError([f"invalid --map {spec!r}: expected field=Column"])
    field, column = spec.split("=", 1)
    field = field.strip()
    column = column.strip()
    if field not in FIELDS:
        raise CsvImportError(
            [f"unknown field {field!r} in --map {spec!r} (expected one of {', '.join(FIELDS)})"]
        )
    if not column:
        raise CsvImportError([f"empty column name in --map {spec!r}"])
    return field, column


def _split_outside_brackets(
    text: str, seps: frozenset[str] | str, *, keep_empty: bool = False
) -> list[str]:
    """Split text at any character in seps only when outside (...) and [...]."""
    sep_set = set(seps)
    parts: list[str] = []
    buf: list[str] = []
    depth_round = 0
    depth_square = 0
    for ch in text:
        if ch == "(":
            depth_round += 1
            buf.append(ch)
        elif ch == ")":
            depth_round = max(0, depth_round - 1)
            buf.append(ch)
        elif ch == "[":
            depth_square += 1
            buf.append(ch)
        elif ch == "]":
            depth_square = max(0, depth_square - 1)
            buf.append(ch)
        elif depth_round == 0 and depth_square == 0 and ch in sep_set:
            part = "".join(buf).strip()
            if part or keep_empty:
                parts.append(part)
            buf.clear()
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail or keep_empty:
        parts.append(tail)
    return parts


def _split_list(raw: str) -> list[str]:
    """Split a cell at commas, semicolons and new lines, without list bullets."""
    pieces = (_BULLET_PREFIX_RE.sub("", p).strip() for p in _split_outside_brackets(raw, ";,\r\n"))
    return [p for p in pieces if p]


def _system_list_pieces(item: str) -> list[str]:
    """The names in 'A / B' or 'A and B', or just the item when it is no list."""
    pieces = [
        p for part in _split_outside_brackets(item, "/|") for p in _split_word_conjunction(part, "and")
    ]
    return pieces if len(pieces) >= 2 else [item]


def _split_word_conjunction(text: str, kind: str) -> list[str]:
    """Split text on 'and'/'&'/'+' or 'or' outside round and square brackets."""
    if kind == "and":
        pat = re.compile(r"\s+and\s+|\s*[&+]\s*", re.IGNORECASE)
    else:
        pat = re.compile(r"\s+or\s+", re.IGNORECASE)

    # Mask bracketed spans so regex splitting only sees top-level text.
    masked: list[str] = []
    depth_round = 0
    depth_square = 0
    for ch in text:
        if ch == "(":
            depth_round += 1
            masked.append(" ")
        elif ch == ")":
            depth_round = max(0, depth_round - 1)
            masked.append(" ")
        elif ch == "[":
            depth_square += 1
            masked.append(" ")
        elif ch == "]":
            depth_square = max(0, depth_square - 1)
            masked.append(" ")
        elif depth_round > 0 or depth_square > 0:
            masked.append("X")
        else:
            masked.append(ch)

    mask_str = "".join(masked)
    pieces: list[str] = []
    pos = 0
    for m in pat.finditer(mask_str):
        chunk = text[pos : m.start()].strip()
        if chunk:
            pieces.append(chunk)
        pos = m.end()
    tail = text[pos:].strip()
    if tail:
        pieces.append(tail)
    return pieces


def _resolve_columns_internal(
    headers: list[str],
    column_map: Mapping[str, str] | None,
    problems: list[str],
) -> tuple[dict[str, tuple[int, str]], list[str], set[str], tuple[int, str] | None, set[str]]:
    """Map fields to (idx, header), ignored columns, ambiguous fields, status column, and unmapped fields."""
    resolved: dict[str, tuple[int, str]] = {}
    used_indices: dict[int, str] = {}
    unmapped_fields: set[str] = set()
    overrides = dict(column_map or {})

    for field in overrides:
        if field not in FIELDS:
            problems.append(f"unknown field {field!r} in column mapping")

    for field, target_col in overrides.items():
        if field not in FIELDS:
            continue
        if target_col.strip() == "-":
            if field in _CORE_REQUIRED_FIELDS:
                problems.append(f"cannot unmap required field {field!r} with '--map {field}=-'")
            else:
                unmapped_fields.add(field)
            continue
        exact_matches = [i for i, h in enumerate(headers) if h.strip() == target_col.strip()]
        if not exact_matches:
            norm_target = _normalize_header(target_col)
            exact_matches = [
                i for i, h in enumerate(headers) if _normalize_header(h) == norm_target
            ]
        if not exact_matches:
            problems.append(f"mapped column {target_col!r} for field {field!r} not found in header")
            continue
        if len(exact_matches) > 1:
            cols = ", ".join(repr(headers[i]) for i in exact_matches)
            problems.append(f"multiple columns match {target_col!r} for field {field!r}: {cols}")
            continue
        exact_idx = exact_matches[0]
        if exact_idx in used_indices:
            problems.append(
                f"column {headers[exact_idx]!r} is mapped to both {used_indices[exact_idx]!r} and {field!r}"
            )
            continue
        resolved[field] = (exact_idx, headers[exact_idx])
        used_indices[exact_idx] = field

    status_col: tuple[int, str] | None = None
    status_matches = [
        (_STATUS_ALIASES.index(_normalize_header(header)), idx, header)
        for idx, header in enumerate(headers)
        if idx not in used_indices and _normalize_header(header) in _STATUS_ALIASES
    ]
    if status_matches:
        _, s_idx, s_hdr = min(status_matches)
        status_col = (s_idx, s_hdr)
    status_idx = status_col[0] if status_col is not None else -1

    ambiguous_fields: set[str] = set()
    for field in FIELDS:
        if field in resolved or field in overrides or field in unmapped_fields:
            continue
        aliases = DEFAULT_ALIASES[field]
        matches = [
            (idx, header)
            for idx, header in enumerate(headers)
            if idx not in used_indices and idx != status_idx and _normalize_header(header) in aliases
        ]
        if len(matches) > 1:
            chosen: tuple[int, str] | None = None
            if field in _PRIORITY_FIELDS:
                chosen = min(
                    matches, key=lambda pair: (aliases.index(_normalize_header(pair[1])), pair[0])
                )
            elif field == "waives":
                norms = [_normalize_header(h) for _, h in matches]
                if norms.count("control id") == 1 and all(
                    n in {"control id", "control name", "control names"} for n in norms
                ):
                    code = next(p for p in matches if _normalize_header(p[1]) == "control id")
                    names = [p for p in matches if p != code]
                    if len(names) == 1:
                        # Compensations are written with names, so names link the rows; codes help.
                        chosen = names[0]
                        resolved["control_code"] = code
                        used_indices[code[0]] = "control_code"
            elif field == "approved":
                norms = [_normalize_header(h) for _, h in matches]
                prim = [p for p in matches if _normalize_header(p[1]) in _APPROVED_PRIMARY_ALIASES]
                if len(prim) == 1 and all(
                    n in (_APPROVED_PRIMARY_ALIASES | _APPROVED_SECONDARY_ALIASES) for n in norms
                ):
                    chosen = prim[0]

            if chosen is not None:
                resolved[field] = chosen
                used_indices[chosen[0]] = field
            else:
                cols = ", ".join(repr(h) for _, h in matches)
                problems.append(
                    f"multiple columns match field {field!r}: {cols}; use --map {field}=Column"
                )
                ambiguous_fields.add(field)
        elif len(matches) == 1:
            idx, header = matches[0]
            resolved[field] = (idx, header)
            used_indices[idx] = field

    missing_core = [
        req
        for req in _CORE_REQUIRED_FIELDS
        if req not in resolved and req not in overrides and req not in ambiguous_fields
    ]
    if missing_core:
        missing_all = [
            req
            for req in sorted(REQUIRED_FIELDS)
            if req not in resolved
            and req not in overrides
            and req not in ambiguous_fields
            and req not in unmapped_fields
        ]
        for req in missing_all:
            problems.append(f"missing required column for field {req!r}")

    ignored = [
        header
        for idx, header in enumerate(headers)
        if idx not in used_indices and idx != status_idx
    ]
    return resolved, ignored, ambiguous_fields, status_col, unmapped_fields


def _find_header_row(rows: list[list[str]], column_map: Mapping[str, str] | None) -> int:
    limit = min(len(rows), 20)
    for idx in range(limit):
        row = rows[idx]
        if not any(cell.strip() for cell in row):
            continue
        headers = [h.strip() for h in row]
        cand_problems: list[str] = []
        resolved, _, ambiguous, _, _ = _resolve_columns_internal(headers, column_map, cand_problems)
        present = set(resolved.keys()) | ambiguous
        if all(req in present for req in _CORE_REQUIRED_FIELDS):
            return idx
    return 0


def _read_rows_and_header(
    text: str,
    source: str,
    column_map: Mapping[str, str] | None,
    problems: list[str],
    notes: list[str],
) -> tuple[
    list[str],
    dict[str, tuple[int, str]],
    list[str],
    tuple[int, str] | None,
    list[tuple[int, list[str]]],
]:
    """Pass 1a: sniff delimiter, locate header row, map columns, and collect data rows."""
    stripped = text.lstrip("\ufeff")
    if not stripped.strip():
        raise CsvImportError([f"{source}: CSV file is empty"])

    try:
        delimiter = _sniff_delimiter(stripped)
        reader = csv.reader(io.StringIO(stripped, newline=""), delimiter=delimiter)
        rows = list(reader)
    except csv.Error as exc:
        raise CsvImportError([f"{source}: {exc}"]) from exc

    if not rows:
        raise CsvImportError([f"{source}: missing CSV header row"])

    header_idx = _find_header_row(rows, column_map)
    if header_idx == 0 and not any(cell.strip() for cell in rows[0]):
        raise CsvImportError([f"{source}: missing CSV header row"])

    headers = [h.strip() for h in rows[header_idx]]
    if header_idx > 0:
        word = "row" if header_idx == 1 else "rows"
        notes.append(f"skipped {header_idx} {word} above header (header on row {header_idx + 1})")

    col_map, ignored_cols, ambiguous_fields, status_col, unmapped_fields = (
        _resolve_columns_internal(headers, column_map, problems)
    )

    has_core_required = all(req in col_map for req in _CORE_REQUIRED_FIELDS)
    overrides = column_map or {}

    if "compensated_by" not in col_map and "compensated_by" not in unmapped_fields and "compensated_by" not in ambiguous_fields and "compensated_by" not in overrides:
        comp_looks = [
            h
            for h in ignored_cols
            if any(tok in h.casefold() for tok in ("compensat", "mitigat", "safeguard", "workaround"))
        ]
        if comp_looks:
            for h in comp_looks:
                problems.append(
                    f"column {h!r} looks like compensating controls but was not mapped; "
                    f"use --map compensated_by={h!r} or --map compensated_by=-"
                )
        elif has_core_required:
            notes.append(
                "no compensating-control column; every exception is taken as an openly accepted risk without a safeguard"
            )

    if "compensated_by" in col_map:
        about_comp = [
            h
            for h in ignored_cols
            if any(tok in h.casefold() for tok in ("compensat", "mitigat", "safeguard", "workaround"))
        ]
        stated = [
            h
            for h in about_comp
            if re.search(r"\b(?:status|state|implemented|effective|in place)\b", _normalize_header(h))
            and not re.search(r"\bdate\b|\b(?:by|on|owner)$", _normalize_header(h))
        ]
        if len(stated) == 1 and headers.count(stated[0]) == 1:
            col_map["compensation_status"] = (headers.index(stated[0]), stated[0])
            ignored_cols.remove(stated[0])
            about_comp.remove(stated[0])
        for h in about_comp:
            notes.append(
                f"column {h!r} was not used; check that it does not say a compensating control is missing"
            )
    waives_header = _normalize_header(col_map["waives"][1]) if "waives" in col_map else ""
    if waives_header == "control id" and any(
        _normalize_header(h) in {"control name", "control names"} for h in ignored_cols
    ):
        notes.append(
            "controls are read from the code column only, so a compensating control written as a "
            "name is not linked to its code"
        )

    if "expires" not in col_map and "expires" not in unmapped_fields and "expires" not in ambiguous_fields and "expires" not in overrides:
        exp_looks = [
            h
            for h in ignored_cols
            if "expir" in h.casefold()
            or "valid until" in _normalize_header(h)
            or "valid to" in _normalize_header(h)
        ]
        if exp_looks:
            for h in exp_looks:
                problems.append(
                    f"column {h!r} looks like an expiry date but was not mapped; "
                    f"use --map expires={h!r} or --map expires=-"
                )
        elif has_core_required:
            notes.append("no expiry-date column; all exceptions are taken as open-ended")

    data_rows = list(enumerate(rows[header_idx + 1 :], start=header_idx + 2))
    return headers, col_map, ignored_cols, status_col, data_rows


@dataclass(frozen=True)
class _DateToken:
    kind: str  # "empty", "ok", "ambig", "error"
    row_num: int
    col_name: str
    raw: str
    value: date | None = None
    a: int = 0
    b: int = 0
    year: int = 0
    two_digit_year: bool = False
    proves: str | None = None  # "dmy" | "mdy" | None
    error: str | None = None


def _shift_years(d: date, years: int) -> date:
    try:
        return d.replace(year=d.year + years)
    except ValueError:
        return d.replace(year=d.year + years, day=28)


def _strip_trailing_time(val: str) -> str:
    stripped = _TRAILING_ISO_TIME_RE.sub("", val).strip()
    if stripped == val:
        stripped = _TRAILING_SPACE_TIME_RE.sub("", val).strip()
    return stripped


def _two_digit_year_error(
    row_num: int, col_name: str, raw: str, yr: int, min_date: date, max_date: date
) -> _DateToken:
    return _DateToken(
        kind="error",
        row_num=row_num,
        col_name=col_name,
        raw=raw,
        error=(
            f"row {row_num}, column {col_name!r}: two-digit-year date {raw!r} resolves to {yr}, "
            f"more than 10 years before or 30 years after {min_date.year + 10}; use a four-digit year"
        ),
    )


def _parse_date_token(
    raw: str,
    row_num: int,
    col_name: str,
    *,
    empty_values: frozenset[str] = frozenset({""}),
    today: date | None = None,
) -> _DateToken:
    trimmed = raw.strip()
    norm_empty = " ".join(trimmed.split()).lower()
    if norm_empty in empty_values:
        return _DateToken(kind="empty", row_num=row_num, col_name=col_name, raw=trimmed)

    ref_today = today or date.today()
    min_date = _shift_years(ref_today, -10)
    max_date = _shift_years(ref_today, 30)

    cleaned = _WEEKDAY_PREFIX_RE.sub("", _strip_trailing_time(trimmed))
    if _EXCEL_SERIAL_RE.fullmatch(cleaned):
        return _DateToken(
            kind="error",
            row_num=row_num,
            col_name=col_name,
            raw=trimmed,
            error=(
                f"row {row_num}, column {col_name!r}: {trimmed!r} is an Excel serial number; "
                f"format the column as a date ({_ACCEPTED_DATE_FORMS})"
            ),
        )

    m_ymd = _YMD_RE.fullmatch(cleaned)
    if m_ymd:
        yr, mon, day = int(m_ymd.group(1)), int(m_ymd.group(3)), int(m_ymd.group(4))
        try:
            return _DateToken(
                kind="ok", row_num=row_num, col_name=col_name, raw=trimmed, value=date(yr, mon, day)
            )
        except ValueError as exc:
            return _DateToken(
                kind="error",
                row_num=row_num,
                col_name=col_name,
                raw=trimmed,
                error=f"row {row_num}, column {col_name!r}: invalid date {trimmed!r}: {exc}",
            )

    for pat, day_first in ((_DAY_MONTH_YEAR_RE, True), (_MONTH_DAY_YEAR_RE, False)):
        m_named = pat.fullmatch(cleaned)
        if m_named:
            if day_first:
                day_s, mon_s, yr_s = m_named.group(1), m_named.group(2), m_named.group(3)
            else:
                mon_s, day_s, yr_s = m_named.group(1), m_named.group(2), m_named.group(3)
            mon = _MONTHS.get(_strip_accents(mon_s).lower())
            if mon is None:
                break
            yr = int(yr_s)
            is_two = len(yr_s) == 2
            if is_two:
                yr += 2000
            day = int(day_s)
            try:
                d_val = date(yr, mon, day)
            except ValueError as exc:
                return _DateToken(
                    kind="error",
                    row_num=row_num,
                    col_name=col_name,
                    raw=trimmed,
                    error=f"row {row_num}, column {col_name!r}: invalid date {trimmed!r}: {exc}",
                )
            if is_two and (d_val < min_date or d_val > max_date):
                return _two_digit_year_error(row_num, col_name, trimmed, yr, min_date, max_date)
            return _DateToken(
                kind="ok", row_num=row_num, col_name=col_name, raw=trimmed, value=d_val
            )

    m_num4 = _DMY_MDY_4_RE.fullmatch(cleaned)
    m_num2 = _DMY_MDY_2_RE.fullmatch(cleaned)
    m_num = m_num4 or m_num2
    if m_num:
        a_s, _, b_s, yr_s = m_num.group(1), m_num.group(2), m_num.group(3), m_num.group(4)
        a, b = int(a_s), int(b_s)
        yr = int(yr_s)
        is_two = len(yr_s) == 2
        if is_two:
            yr += 2000
        if a == 0 or b == 0 or a > 31 or b > 31 or (a > 12 and b > 12):
            return _DateToken(
                kind="error",
                row_num=row_num,
                col_name=col_name,
                raw=trimmed,
                error=(
                    f"row {row_num}, column {col_name!r}: invalid date {trimmed!r} "
                    f"(accepted: {_ACCEPTED_DATE_FORMS})"
                ),
            )
        if is_two and (yr < min_date.year or yr > max_date.year):
            return _two_digit_year_error(row_num, col_name, trimmed, yr, min_date, max_date)
        if a == b:
            try:
                d_val = date(yr, a, a)
            except ValueError as exc:
                return _DateToken(
                    kind="error",
                    row_num=row_num,
                    col_name=col_name,
                    raw=trimmed,
                    error=f"row {row_num}, column {col_name!r}: invalid date {trimmed!r}: {exc}",
                )
            if is_two and (d_val < min_date or d_val > max_date):
                return _two_digit_year_error(row_num, col_name, trimmed, yr, min_date, max_date)
            return _DateToken(
                kind="ok", row_num=row_num, col_name=col_name, raw=trimmed, value=d_val
            )
        proves: str | None = None
        if a > 12:
            proves = "dmy"
            if is_two:
                try:
                    d_chk = date(yr, b, a)
                except ValueError:
                    d_chk = None
                if d_chk is not None and (d_chk < min_date or d_chk > max_date):
                    return _two_digit_year_error(row_num, col_name, trimmed, yr, min_date, max_date)
        elif b > 12:
            proves = "mdy"
            if is_two:
                try:
                    d_chk = date(yr, a, b)
                except ValueError:
                    d_chk = None
                if d_chk is not None and (d_chk < min_date or d_chk > max_date):
                    return _two_digit_year_error(row_num, col_name, trimmed, yr, min_date, max_date)
        return _DateToken(
            kind="ambig",
            row_num=row_num,
            col_name=col_name,
            raw=trimmed,
            a=a,
            b=b,
            year=yr,
            two_digit_year=is_two,
            proves=proves,
        )

    return _DateToken(
        kind="error",
        row_num=row_num,
        col_name=col_name,
        raw=trimmed,
        error=(
            f"row {row_num}, column {col_name!r}: invalid date {trimmed!r} "
            f"(accepted: {_ACCEPTED_DATE_FORMS})"
        ),
    )


def _resolve_date_order(
    tokens: list[_DateToken],
    date_order: str | None,
    header_hints: list[tuple[str, str]],
    problems: list[str],
    notes: list[str],
) -> tuple[str | None, bool]:
    """Determine date order ('dmy' or 'mdy') from CLI flag, headers, or file evidence."""
    if date_order is not None:
        return date_order, False

    if header_hints:
        distinct = dict.fromkeys(order for _, order in header_hints)
        if len(distinct) > 1:
            cols = ", ".join(repr(hdr) for hdr, _ in header_hints)
            problems.append(
                f"column headers {cols} specify conflicting date orders; add --dates dmy or --dates mdy"
            )
            return None, True
        hdr, order = header_hints[0]
        label = "day/month/year" if order == "dmy" else "month/day/year"
        notes.append(f"read dates as {label} (from header {hdr!r})")
        return order, False

    first_dmy = next((t for t in tokens if t.kind == "ambig" and t.proves == "dmy"), None)
    first_mdy = next((t for t in tokens if t.kind == "ambig" and t.proves == "mdy"), None)
    if first_dmy is not None and first_mdy is not None:
        problems.append(
            f"row {first_dmy.row_num}, column {first_dmy.col_name!r}: date {first_dmy.raw!r} "
            f"indicates day/month/year order, but the file mixes date orders"
        )
        problems.append(
            f"row {first_mdy.row_num}, column {first_mdy.col_name!r}: date {first_mdy.raw!r} "
            f"indicates month/day/year order, but the file mixes date orders"
        )
        return None, True
    if first_dmy is not None:
        notes.append(f"read dates as day/month/year (row {first_dmy.row_num} has {first_dmy.raw})")
        return "dmy", False
    if first_mdy is not None:
        notes.append(f"read dates as month/day/year (row {first_mdy.row_num} has {first_mdy.raw})")
        return "mdy", False

    first_needs = next((t for t in tokens if t.kind == "ambig"), None)
    if first_needs is not None:
        dmy_iso = date(first_needs.year, first_needs.b, first_needs.a).isoformat()
        mdy_iso = date(first_needs.year, first_needs.a, first_needs.b).isoformat()
        problems.append(
            f"row {first_needs.row_num}, column {first_needs.col_name!r}: ambiguous date {first_needs.raw!r} "
            f"could be {dmy_iso} or {mdy_iso}; add --dates dmy or --dates mdy"
        )
        return None, True

    return None, False


def _materialize_date(
    token: _DateToken | None,
    resolved_order: str | None,
    order_errored: bool,
    problems: list[str],
    *,
    today: date | None = None,
) -> tuple[date | None, bool]:
    """Convert a parsed _DateToken into a date. Returns (date_or_None, ok)."""
    if token is None or token.kind == "empty":
        return None, True
    if token.kind == "ok":
        return token.value, True
    if token.kind == "error":
        assert token.error is not None
        problems.append(token.error)
        return None, False
    if resolved_order is None:
        return None, not order_errored
    day, month = (token.a, token.b) if resolved_order == "dmy" else (token.b, token.a)
    try:
        d_val = date(token.year, month, day)
    except ValueError:
        order_label = "day/month/year" if resolved_order == "dmy" else "month/day/year"
        problems.append(
            f"row {token.row_num}, column {token.col_name!r}: date {token.raw!r} does not fit "
            f"{order_label} order (accepted: {_ACCEPTED_DATE_FORMS})"
        )
        return None, False
    if token.two_digit_year:
        ref_today = today or date.today()
        min_d = _shift_years(ref_today, -10)
        max_d = _shift_years(ref_today, 30)
        if d_val < min_d or d_val > max_d:
            err = _two_digit_year_error(
                token.row_num, token.col_name, token.raw, token.year, min_d, max_d
            )
            assert err.error is not None
            problems.append(err.error)
            return None, False
    return d_val, True


def _clean_id_value(
    raw_id: str, row_num: int, id_col: str, problems: list[str], notes: list[str]
) -> str | None:
    if not raw_id:
        problems.append(f"row {row_num}, column {id_col!r}: missing required value")
        return None
    if _has_control_or_format_char(raw_id) or raw_id == "*":
        problems.append(f"row {row_num}, column {id_col!r}: invalid exception id {raw_id!r}")
        return None
    if any(ch.isspace() for ch in raw_id) or "@" in raw_id:
        slugged = re.sub(r"[\s@]+", "-", raw_id).strip("-")
        if not slugged or not _is_valid_id(slugged):
            problems.append(f"row {row_num}, column {id_col!r}: invalid exception id {raw_id!r}")
            return None
        notes.append(f"row {row_num}: turned id {raw_id!r} into {slugged!r}")
        return slugged
    if raw_id.isdecimal():
        numbered = f"EX-{raw_id}"
        note = "plain exception numbers are written with EX- in front, such as EX-1 for 1"
        if note not in notes:
            notes.append(note)
        return numbered
    if not _is_valid_id(raw_id):
        problems.append(f"row {row_num}, column {id_col!r}: invalid exception id {raw_id!r}")
        return None
    return raw_id


def _collect_ids_status_and_dates(
    data_rows: list[tuple[int, list[str]]],
    headers: list[str],
    col_map: dict[str, tuple[int, str]],
    status_col: tuple[int, str] | None,
    auto_id: bool,
    date_order: str | None,
    today: date,
    problems: list[str],
    notes: list[str],
) -> tuple[
    list[tuple[int, list[str], str]],
    dict[int, tuple[_DateToken | None, _DateToken | None, _DateToken | None]],
    str | None,
    bool,
]:
    """Pass 2: pad short rows, drop footers/status rows, validate ids, and parse/infer dates."""

    def _cell(row: list[str], field: str) -> tuple[str, str] | None:
        if field not in col_map:
            return None
        idx, col_name = col_map[field]
        return (row[idx].strip() if idx < len(row) else ""), col_name

    has_core_required = all(req in col_map for req in _CORE_REQUIRED_FIELDS)
    short_rows: list[int] = []
    kept_rows: list[tuple[int, list[str], str]] = []
    date_tokens: list[_DateToken] = []
    row_date_tokens: dict[int, tuple[_DateToken | None, _DateToken | None, _DateToken | None]] = {}

    for row_num, raw_row in data_rows:
        if not raw_row or not any(cell.strip() for cell in raw_row):
            continue
        if len(raw_row) > len(headers) and any(c.strip() for c in raw_row[len(headers) :]):
            problems.append(
                f"row {row_num}: expected {len(headers)} cells to match header, got {len(raw_row)}"
            )
            continue
        if len(raw_row) < len(headers):
            row = raw_row + [""] * (len(headers) - len(raw_row))
            short_rows.append(row_num)
        else:
            row = raw_row[: len(headers)]

        # Leave out summary/footer rows where control, system, and approval date are all blank.
        if has_core_required:
            w_val = _cell(row, "waives")
            s_val = _cell(row, "scope")
            a_val = _cell(row, "approved")
            if w_val is not None and s_val is not None and a_val is not None:
                if not w_val[0] and not s_val[0] and not a_val[0]:
                    summary = " / ".join(c.strip() for c in row if c.strip())
                    if len(summary) > 60:
                        summary = summary[:57] + "..."
                    suffix = f" ({summary})" if summary else ""
                    notes.append(
                        f"row {row_num} left out: blank control, system, and approval date{suffix}"
                    )
                    continue

        exc_id = ""
        id_valid = True
        id_cell = _cell(row, "id")
        if id_cell is not None:
            raw_id, id_col = id_cell
            cleaned_id = _clean_id_value(raw_id, row_num, id_col, problems, notes)
            if cleaned_id is None:
                id_valid = False
            else:
                exc_id = cleaned_id
        elif auto_id:
            exc_id = f"EX-{row_num:03d}"
        else:
            id_valid = False

        if status_col is not None:
            s_idx, _ = status_col
            raw_status = row[s_idx].strip() if s_idx < len(row) else ""
            norm_status = " ".join(raw_status.split()).lower()

            has_closed = False
            closed_cell = _cell(row, "closed")
            if closed_cell is not None:
                has_closed = " ".join(closed_cell[0].split()).lower() not in _EMPTY_CLOSED_VALUES

            id_label = f"row {row_num} ({exc_id})" if exc_id else f"row {row_num}"
            if norm_status in _LEAVE_OUT_OTHER:
                notes.append(f"{id_label} left out: status {raw_status!r}")
                continue
            if norm_status in _LEAVE_OUT_CLOSED_LIKE and not has_closed:
                notes.append(f"{id_label} left out: status {raw_status!r} and no closing date")
                continue
            if (
                norm_status not in _LEAVE_OUT_CLOSED_LIKE
                and norm_status not in _LEAVE_OUT_OTHER
                and norm_status not in _IMPORT_OK_STATUSES
            ):
                notes.append(f"{id_label}: imported with status {raw_status!r}")

        app_tok: _DateToken | None = None
        exp_tok: _DateToken | None = None
        cls_tok: _DateToken | None = None

        app_cell = _cell(row, "approved")
        if app_cell is not None and app_cell[0]:
            app_tok = _parse_date_token(app_cell[0], row_num, app_cell[1], today=today)
            date_tokens.append(app_tok)

        exp_cell = _cell(row, "expires")
        if exp_cell is not None:
            exp_tok = _parse_date_token(
                exp_cell[0], row_num, exp_cell[1], empty_values=_EMPTY_EXPIRES_VALUES, today=today
            )
            if exp_tok.kind != "empty":
                date_tokens.append(exp_tok)

        cls_cell = _cell(row, "closed")
        if cls_cell is not None:
            cls_tok = _parse_date_token(
                cls_cell[0], row_num, cls_cell[1], empty_values=_EMPTY_CLOSED_VALUES, today=today
            )
            if cls_tok.kind != "empty":
                date_tokens.append(cls_tok)

        row_date_tokens[row_num] = (app_tok, exp_tok, cls_tok)
        kept_rows.append((row_num, row, exc_id if id_valid else ""))

    if short_rows:
        notes.append(f"padded short rows with blanks: {', '.join(str(r) for r in short_rows)}")

    header_hints: list[tuple[str, str]] = []
    for df in ("approved", "expires", "closed"):
        if df in col_map:
            hdr = col_map[df][1]
            hint = _extract_header_date_hint(hdr)
            if hint is not None:
                header_hints.append((hdr, hint))
    resolved_order, order_errored = _resolve_date_order(
        date_tokens, date_order, header_hints, problems, notes
    )
    return kept_rows, row_date_tokens, resolved_order, order_errored


def _to_lower_slug(text: str, *, fallback: str) -> str:
    words = _WORD_RE.findall(text.casefold())
    slug = "-".join(words)
    return slug if slug else fallback


def _account_slug(name: str) -> str:
    """'Vendor account' and 'vendor' are the same account."""
    stripped = re.sub(r"[\s_-]+accounts?$", "", name.strip(), flags=re.IGNORECASE).strip()
    return _to_lower_slug(stripped or name, fallback="account")


def _to_upper_ctrl_slug(text: str) -> str:
    words = _WORD_RE.findall(text.upper())
    if not words:
        return "C-CONTROL"
    parts: list[str] = []
    length = 0
    for w in words:
        add_len = len(w) + (1 if parts else 0)
        if length + add_len > 40:
            break
        parts.append(w)
        length += add_len
    slug = "-".join(parts) if parts else words[0][:40]
    return f"C-{slug}"


def _without_harmless_wording(text: str) -> str:
    """Drop phrases like 'no access without VPN' whose negative words do not mean 'missing'."""

    def _keep_the_way(m: re.Match[str]) -> str:
        lead = f"{m['before']} {m['mid']}"
        named, leftovers = concepts_and_leftovers(m["after"])
        if (
            not named
            or concepts(m["before"])
            or concepts(m["mid"])
            or not _ACCESS_WORD_RE.search(lead)
            or _NOT_ABOUT_ACCESS_RE.search(lead)
            or any(w not in _HARMLESS_CONCEPT_WORDS and w not in _WAY_IN_WORDS for w in leftovers)
        ):
            return m[0]
        return m["after"]

    def _keep_the_desk(m: re.Match[str]) -> str:
        if concepts(m["before"]) or not concepts(m["after"]):
            return m[0]
        return f"{m['before']} {m['after']}"

    text = _NO_WAY_AROUND_RE.sub(_keep_the_way, text.replace("-", " "))
    text = _REQUESTED_VIA_RE.sub(_keep_the_desk, text)
    for pat in _HARMLESS_RES:
        text = pat.sub(" ", text)
    for pat, where in _HARMLESS_UNLESS_NAMED:

        def _drop(m: re.Match[str], where: str = where) -> str:
            around = {
                "match": m[0],
                "before": _CLAUSE_END_RE.split(m.string[: m.start()])[-1],
                "after": _CLAUSE_END_RE.split(m.string[m.end() :])[0],
            }[where]
            return m[0] if concepts(around) else " "

        text = pat.sub(_drop, text)
    return text


def _classify_absent_text(text: str) -> str | None:
    """Return 'planned', 'negated', or None if text has no absent/not-yet wording."""
    cleaned = _normalize_apostrophes(text)
    norm_spaces = " ".join(cleaned.split()).casefold()
    if norm_spaces in _COMP_UNKNOWN_VALUES or not norm_spaces.strip("? "):
        return "planned"
    rest = _without_harmless_wording(cleaned)
    if _PLANNED_RE.search(rest):
        return "planned"
    today = _TODAY.get() or date.today()
    for m in _FUTURE_START_RE.finditer(rest):
        month = _MONTHS.get(m.group(1).lower(), 1) if m.group(1) else 1
        if date(int(m.group(2)), month, 1) > today:
            return "planned"
    if _ABSENT_RE.search(rest):
        return "negated"
    return None


def _says_in_place(state: str, today: date) -> bool:
    """True if a status like 'Effective - tested' or a past date says the safeguard is there."""
    text = state.casefold().strip(" .")
    if text in _COMP_IN_PLACE:
        return True
    if _IN_PLACE_START_RE.match(text):
        return _classify_absent_text(state) is None
    token = _parse_date_token(state, 0, "", today=today)
    if token.kind == "ok" and token.value is not None:
        return token.value <= today
    return token.kind == "ambig" and token.year < today.year


def _joins_previous(piece: str) -> bool:
    """True if piece only qualifies what came before it, like 'disabled since March'."""
    if concepts(piece):
        return False
    rest = _without_harmless_wording(_normalize_apostrophes(piece)).strip()
    lead = _QUALIFIER_LEAD_RE.match(rest)
    pos = lead.end() if lead else 0
    if re.match(r"no\s+(?!(?:longer|enforcement|coverage|licen[cs]e)\b)\w", rest[pos:], re.IGNORECASE):
        return False  # "no shared accounts" is a statement of its own
    if _LEAVES_SOME_OUT_RE.search(rest):
        return True
    return any(
        pat.match(rest, pos) is not None for pat in (_CONDITIONAL_START_RE, _PLANNED_RE, _ABSENT_RE)
    )


def _join_qualifiers(pieces: list[str], sep: str, is_name: Callable[[str], bool]) -> list[str]:
    """Put 'MFA' and 'not enabled yet' back together, so that the text is judged as a whole."""
    out: list[str] = []
    for piece in pieces:
        if out and not is_name(piece) and _joins_previous(piece):
            out[-1] = f"{out[-1]}{sep} {piece}"
        else:
            out.append(piece)
    return out


def _refusal_only_explains(text: str, waived: set[str]) -> bool:
    """True if a refusal names controls only to say why there is none, not to offer one."""
    if _OTHER_THAN_RE.search(text):
        return False
    for clause in re.split(r"[,;.:()]|\s[-–—]\s|\b(?:but|because|since|as)\b", text):
        named = set(concepts(clause))
        if not named <= waived:
            return False
    return True


def _check_comp_refusal(text: str) -> tuple[bool, bool, list[str]]:
    """Return (is_refusal, has_extra_words, named_concepts) for a compensated_by item."""
    cleaned = _normalize_apostrophes(text)
    s = " ".join(cleaned.split()).casefold().rstrip(".,;:! ")
    if "?" in s and not s.strip("? "):
        return False, False, []  # a bare question mark is an unknown safeguard, not an accepted risk
    s = s.rstrip(".,;:!? ")
    if s in {"", "-", "\u2014"}:
        return True, False, []
    for pat in _REFUSAL_PATTERNS:
        m = pat.fullmatch(s)
        if m:
            rest = m.group(1).strip(" .,:;!?-/\t()") if m.lastindex else ""
            return True, bool(rest), concepts(s)
    return False, False, []


def _match_catalogue_exact(text: str) -> CatalogueControl | None:
    norm = normalize_name(text)
    if not norm:
        return None
    for ctrl in CATALOGUE:
        if norm == normalize_name(ctrl.id) or norm == normalize_name(ctrl.title):
            return ctrl
        for phrase in ctrl.phrases:
            if norm == normalize_name(phrase):
                return ctrl
    return None


def _is_wildcard_scope_phrase(item: str) -> bool:
    norm = normalize_name(item)
    return norm in _WILDCARD_SCOPE_EXACT or norm.startswith(("all ", "every ", "any "))


def _is_ambiguous_placeholder(item: str) -> bool:
    text = " ".join(item.split()).casefold()
    if text in _AMBIGUOUS_PLACEHOLDER_VALUES or not text.strip("-–—? "):
        return True
    return _VAGUE_RE.match(text) is not None and not concepts(text)


def _concept_leftover_note_suffix(text: str, leftovers: list[str]) -> str:
    non_harmless = [w for w in leftovers if w not in _HARMLESS_CONCEPT_WORDS]
    if not non_harmless:
        return ""
    words = " ".join(non_harmless)
    return f"; it also says {words!r}, so check that this control is really in place there"


def _closest_labels(query: str, candidates: list[tuple[str, str]], limit: int = 3) -> list[str]:
    q = normalize_name(query)
    key_to_labels: dict[str, list[str]] = {}
    for cand_text, label in candidates:
        key = normalize_name(cand_text)
        if key:
            key_to_labels.setdefault(key, [])
            if label not in key_to_labels[key]:
                key_to_labels[key].append(label)
    matches = difflib.get_close_matches(q, list(key_to_labels.keys()), n=limit * 2, cutoff=0.4)
    seen: list[str] = []
    for m in matches:
        for lbl in key_to_labels[m]:
            if lbl not in seen:
                seen.append(lbl)
                if len(seen) >= limit:
                    return seen
    return seen


class _RegisterResolver:
    """Resolve CSV control, asset, and account names against an existing Register."""

    def __init__(self, register: Register) -> None:
        self.reg = register.raw
        self.full_reg = register

        self.groups: dict[str, list[str]] = {}
        for asset in self.reg.assets.values():
            for g in asset.groups:
                self.groups.setdefault(g, []).append(asset.id)

        self.ctrl_by_norm_id: dict[str, str] = {}
        self.ctrl_by_norm_title: dict[str, list[str]] = {}
        self.ctrl_candidates: list[tuple[str, str]] = []
        for cid, ctrl in self.reg.controls.items():
            self.ctrl_by_norm_id[normalize_name(cid)] = cid
            lbl = f"{cid} ({ctrl.title})" if ctrl.title else cid
            self.ctrl_candidates.append((cid, lbl))
            if ctrl.title:
                self.ctrl_by_norm_title.setdefault(normalize_name(ctrl.title), []).append(cid)
                self.ctrl_candidates.append((ctrl.title, lbl))

        self.asset_by_norm_id: dict[str, str] = {}
        self.group_by_norm_name: dict[str, list[str]] = {}
        self.asset_by_norm_title: dict[str, list[str]] = {}
        self.asset_candidates: list[tuple[str, str]] = []
        self.asset_only_candidates: list[tuple[str, str]] = []

        for aid, asset in self.reg.assets.items():
            self.asset_by_norm_id[normalize_name(aid)] = aid
            lbl = f"{aid} ({asset.title})" if asset.title else aid
            self.asset_candidates.append((aid, lbl))
            self.asset_only_candidates.append((aid, lbl))
            if asset.title:
                self.asset_by_norm_title.setdefault(normalize_name(asset.title), []).append(aid)
                self.asset_candidates.append((asset.title, lbl))
                self.asset_only_candidates.append((asset.title, lbl))
        for g in self.groups:
            self.group_by_norm_name.setdefault(normalize_name(g), []).append(g)
            self.asset_candidates.append((g, g))

    def has_system_name(self, norm: str) -> bool:
        return (
            norm in self.asset_by_norm_id
            or norm in self.group_by_norm_name
            or norm in self.asset_by_norm_title
        )

    def resolve_single_control(
        self,
        item: str,
        row_num: int,
        col_name: str,
        problems: list[str],
        notes: list[str],
        *,
        in_comp: bool,
        allow_concept: bool = True,
    ) -> str | None:
        if item in self.reg.controls:
            return item
        norm = normalize_name(item)
        if norm in self.ctrl_by_norm_id:
            return self.ctrl_by_norm_id[norm]
        title_matches = self.ctrl_by_norm_title.get(norm, [])
        if len(title_matches) == 1:
            return title_matches[0]
        if len(title_matches) > 1:
            cols = ", ".join(title_matches[:3])
            problems.append(
                f"row {row_num}, column {col_name!r}: control title {item!r} matches multiple controls ({cols}); use the control id"
            )
            return None

        if allow_concept and not (in_comp and _classify_absent_text(item) is not None):
            cs, leftovers = concepts_and_leftovers(item)
            if len(cs) == 1:
                cid = cs[0]
                concept_matches = [
                    c
                    for c in self.reg.controls.values()
                    if c.id == cid or (c.title and concepts(c.title) == [cid])
                ]
                if len(concept_matches) == 1:
                    matched = concept_matches[0]
                    title_part = f" ({matched.title})" if matched.title else ""
                    suffix = _concept_leftover_note_suffix(item, leftovers)
                    notes.append(f"row {row_num}: read {item!r} as {matched.id}{title_part}{suffix}")
                    return matched.id

        closest = _closest_labels(item, self.ctrl_candidates)
        hint = f" (closest: {', '.join(closest)})" if closest else ""
        problems.append(
            f"row {row_num}, column {col_name!r}: unknown control {item!r}{hint}; "
            f"use the control id or exact title"
        )
        return None

    def can_resolve_piece(self, piece: str, *, in_comp: bool) -> bool:
        if in_comp and _classify_absent_text(piece) is not None:
            return False
        if piece in self.reg.controls:
            return True
        norm = normalize_name(piece)
        if norm in self.ctrl_by_norm_id:
            return True
        if len(self.ctrl_by_norm_title.get(norm, [])) == 1:
            return True
        cs = concepts(piece)
        if len(cs) == 1:
            cid = cs[0]
            matches = [
                c
                for c in self.reg.controls.values()
                if c.id == cid or (c.title and concepts(c.title) == [cid])
            ]
            return len(matches) == 1
        return False

    def resolve_asset_or_group(
        self,
        item: str,
        row_num: int,
        col_name: str,
        problems: list[str],
        notes: list[str],
        *,
        allow_groups: bool = True,
    ) -> str | None:
        if (
            allow_groups
            and _is_wildcard_scope_phrase(item)
            and not self.has_system_name(normalize_name(item))
        ):
            if item.strip() != "*":
                notes.append(f"row {row_num}: read scope {item!r} as '*' (all systems)")
            return "*"
        if item in self.reg.assets:
            return item
        if allow_groups and item in self.groups:
            return item

        norm = normalize_name(item)
        matched_groups = list(self.group_by_norm_name.get(norm, [])) if allow_groups else []
        matched_assets: list[str] = []
        if norm in self.asset_by_norm_id:
            matched_assets.append(self.asset_by_norm_id[norm])
        for aid in self.asset_by_norm_title.get(norm, []):
            if aid not in matched_assets:
                matched_assets.append(aid)

        if allow_groups and matched_groups and matched_assets:
            grp_str = ", ".join(f"group {g!r}" for g in matched_groups)
            ast_str = ", ".join(f"asset {a!r}" for a in matched_assets)
            problems.append(
                f"row {row_num}, column {col_name!r}: {item!r} matches both {grp_str} and {ast_str}; "
                f"use the exact id or group name"
            )
            return None
        if len(matched_groups) == 1 and not matched_assets:
            return matched_groups[0]
        if len(matched_groups) > 1:
            problems.append(
                f"row {row_num}, column {col_name!r}: {item!r} matches multiple groups ({', '.join(matched_groups)}); use the exact group name"
            )
            return None
        if len(matched_assets) == 1 and not matched_groups:
            return matched_assets[0]
        if len(matched_assets) > 1:
            cols = ", ".join(matched_assets[:3])
            problems.append(
                f"row {row_num}, column {col_name!r}: asset {item!r} matches multiple assets ({cols}); use the asset id"
            )
            return None

        cands = self.asset_candidates if allow_groups else self.asset_only_candidates
        closest = _closest_labels(item, cands)
        hint = f" (closest: {', '.join(closest)})" if closest else ""
        kind = "asset or group" if allow_groups else "asset"
        problems.append(f"row {row_num}, column {col_name!r}: unknown {kind} {item!r}{hint}")
        return None

    def resolve_accounts(
        self,
        raw_accounts: list[str],
        scope: list[str],
        waives: list[str],
        row_num: int,
        col_name: str,
        problems: list[str],
    ) -> tuple[list[str], bool]:
        """Match raw accounts against assets in scope: exact declared name first, then slug."""
        expanded_assets = [
            aid
            for aid in self.expand_scope_to_assets(scope)
            if not waives or any(aid in self.reg.controls[c].applies_to for c in waives)
        ]
        if not expanded_assets:
            expanded_assets = self.expand_scope_to_assets(scope)

        resolved_out: list[str] = []
        ok = True
        for raw_acc in raw_accounts:
            slug = _account_slug(raw_acc)
            chosen_name: str | None = None
            for aid in expanded_assets:
                declared = self.reg.assets[aid].accounts
                if raw_acc in declared:
                    chosen_name = raw_acc
                    break
            if chosen_name is None:
                for aid in expanded_assets:
                    for decl in self.reg.assets[aid].accounts:
                        if _account_slug(decl) == slug:
                            chosen_name = decl
                            break
                    if chosen_name is not None:
                        break
            target = chosen_name if chosen_name is not None else raw_acc
            for aid in expanded_assets:
                declared_set = set(self.reg.assets[aid].accounts)
                if target not in declared_set:
                    problems.append(
                        f"row {row_num}, column {col_name!r}: account {raw_acc!r} is not "
                        f"declared on asset {aid!r}; add {slug!r} to {aid}'s accounts"
                    )
                    ok = False
                    break
            if target not in resolved_out:
                resolved_out.append(target)
        return resolved_out, ok

    def expand_scope_to_assets(self, scope: list[str]) -> list[str]:
        if "*" in scope:
            return list(self.reg.assets.keys())
        out: list[str] = []
        for s in scope:
            if s in self.reg.assets:
                out.append(s)
            elif s in self.groups:
                out.extend(self.groups[s])
        return list(dict.fromkeys(out))


@dataclass
class _DraftControl:
    id: str
    title: str
    status: str  # "in_force" | "planned"
    from_catalogue: bool
    applies_to: list[str]
    has_wildcard: bool = False


@dataclass
class _DraftAsset:
    id: str
    title: str
    accounts: list[str]


class _DraftBuilder:
    """Resolve names into draft assets, controls, and objectives."""

    def __init__(self) -> None:
        self.assets: dict[str, _DraftAsset] = {}
        self.asset_by_norm: dict[str, str] = {}
        self.controls: dict[str, _DraftControl] = {}
        self.ctrl_by_norm: dict[str, str] = {}
        self.waived_assets: dict[str, list[str]] = {}
        self.waived_wildcard: dict[str, bool] = {}
        self.exc_accounts: list[tuple[list[str], list[str]]] = []
        self.all_account_slugs: list[str] = []
        self.used_wildcard: bool = False

    def _next_unique_id(self, base: str, existing: Mapping[str, Any]) -> str:
        if base not in existing:
            return base
        n = 2
        while f"{base}-{n}" in existing:
            n += 1
        return f"{base}-{n}"

    def resolve_asset(
        self,
        item: str,
        row_num: int,
        notes: list[str],
        *,
        allow_wildcard: bool = True,
    ) -> str:
        if allow_wildcard and _is_wildcard_scope_phrase(item):
            self.used_wildcard = True
            if item.strip() != "*":
                notes.append(f"row {row_num}: read scope {item!r} as '*' (all systems)")
            return "*"
        norm = normalize_name(item)
        if _is_valid_id(item):
            if item in self.assets:
                return item
            if norm in self.asset_by_norm:
                return self.asset_by_norm[norm]
            self.assets[item] = _DraftAsset(id=item, title="", accounts=[])
            self.asset_by_norm[norm] = item
            return item

        if norm in self.asset_by_norm:
            return self.asset_by_norm[norm]
        base_slug = _to_lower_slug(item, fallback="asset")
        aid = self._next_unique_id(base_slug, self.assets)
        self.assets[aid] = _DraftAsset(id=aid, title=item, accounts=[])
        self.asset_by_norm[norm] = aid
        return aid

    def _ensure_catalogue_control(self, cat: CatalogueControl) -> str:
        if cat.id not in self.controls:
            self.controls[cat.id] = _DraftControl(
                id=cat.id,
                title=cat.title,
                status="in_force",
                from_catalogue=True,
                applies_to=[],
            )
            self.ctrl_by_norm[normalize_name(cat.id)] = cat.id
            self.ctrl_by_norm[normalize_name(cat.title)] = cat.id
        return cat.id

    def _ensure_custom_control(self, item: str, *, status: str = "in_force") -> str:
        norm = normalize_name(item)
        has_words = bool(_WORD_RE.findall(item))
        if has_words and _is_valid_id(item):
            if item in self.controls and self.controls[item].status == status:
                return item
            if norm in self.ctrl_by_norm:
                existing_id = self.ctrl_by_norm[norm]
                if self.controls[existing_id].status == status:
                    return existing_id
            cid = self._next_unique_id(item, self.controls)
            self.controls[cid] = _DraftControl(
                id=cid,
                title="",
                status=status,
                from_catalogue=False,
                applies_to=[],
            )
            if status == "in_force" and norm not in self.ctrl_by_norm:
                self.ctrl_by_norm[norm] = cid
            return cid

        norm_key = f"{status}:{norm}" if norm else f"{status}:raw:{item}"
        if norm_key in self.ctrl_by_norm:
            return self.ctrl_by_norm[norm_key]
        if status == "in_force" and norm and norm in self.ctrl_by_norm:
            existing_id = self.ctrl_by_norm[norm]
            if self.controls[existing_id].status == "in_force":
                return existing_id

        base_slug = "C-UNKNOWN" if item.strip() == "?" else _to_upper_ctrl_slug(item)
        cid = self._next_unique_id(base_slug, self.controls)
        self.controls[cid] = _DraftControl(
            id=cid,
            title=item,
            status=status,
            from_catalogue=False,
            applies_to=[],
        )
        self.ctrl_by_norm[norm_key] = cid
        if status == "in_force" and norm not in self.ctrl_by_norm:
            self.ctrl_by_norm[norm] = cid
        return cid

    def can_resolve_piece(self, piece: str, *, in_comp: bool) -> bool:
        if in_comp and _classify_absent_text(piece) is not None:
            return False
        if _match_catalogue_exact(piece) is not None:
            return True
        if _is_valid_id(piece):
            return True
        return len(concepts(piece)) == 1

    def resolve_single_or_multi_control(
        self,
        item: str,
        row_num: int,
        notes: list[str],
        *,
        in_comp: bool,
        allow_multi: bool = True,
    ) -> list[str]:
        """Resolve an item in draft mode; returns one or more control ids."""
        absent_kind = _classify_absent_text(item) if in_comp else None
        if absent_kind is not None:
            cs = concepts(item)
            if absent_kind == "planned" or cs:
                cid = self._ensure_custom_control(item, status="planned")
                notes.append(
                    f"row {row_num}: {item!r} describes an absent or planned safeguard; "
                    f"created control {cid} with status: planned"
                )
                return [cid]
            cid = self._ensure_custom_control(item, status="in_force")
            notes.append(
                f"row {row_num}: {item!r} appears negative or missing; "
                f"created control {cid} — check whether it is in place"
            )
            return [cid]

        cat = _match_catalogue_exact(item)
        if cat is not None:
            return [self._ensure_catalogue_control(cat)]

        cs, leftovers = concepts_and_leftovers(item)
        if len(cs) == 1:
            cat_ctrl = CATALOGUE_BY_ID[cs[0]]
            cid = self._ensure_catalogue_control(cat_ctrl)
            suffix = _concept_leftover_note_suffix(item, leftovers)
            notes.append(f"row {row_num}: read {item!r} as {cid} ({cat_ctrl.title}){suffix}")
            return [cid]

        if len(cs) >= 2 and allow_multi:
            cids = [self._ensure_catalogue_control(CATALOGUE_BY_ID[c]) for c in cs]
            suffix = _concept_leftover_note_suffix(item, leftovers)
            notes.append(f"row {row_num}: read {item!r} as {', '.join(cids)}{suffix}")
            return cids

        return [self._ensure_custom_control(item, status="in_force")]

    def record_control_use(self, ctrl_id: str, scope: list[str], *, waived: bool) -> None:
        ctrl = self.controls[ctrl_id]
        if "*" in scope:
            ctrl.has_wildcard = True
        else:
            for aid in scope:
                if aid not in ctrl.applies_to:
                    ctrl.applies_to.append(aid)

        if waived:
            if ctrl_id not in self.waived_assets:
                self.waived_assets[ctrl_id] = []
                self.waived_wildcard[ctrl_id] = False
            if "*" in scope:
                self.waived_wildcard[ctrl_id] = True
            else:
                for aid in scope:
                    if aid not in self.waived_assets[ctrl_id]:
                        self.waived_assets[ctrl_id].append(aid)


def _resolve_control_expr_item(
    item: str,
    row_num: int,
    col_name: str,
    problems: list[str],
    notes: list[str],
    *,
    reg_resolver: _RegisterResolver | None,
    draft: _DraftBuilder | None,
    in_comp: bool,
) -> tuple[list[str | dict[str, list[str]]], bool]:
    """Shared and/or expression splitting for both draft and --register modes."""
    if in_comp and _classify_absent_text(item) is not None:
        if reg_resolver is not None:
            rc = reg_resolver.resolve_single_control(
                item, row_num, col_name, problems, notes, in_comp=True
            )
            return ([rc] if rc else []), rc is not None
        assert draft is not None
        return draft.resolve_single_or_multi_control(item, row_num, notes, in_comp=True), True

    if not in_comp and _match_catalogue_exact(item) is None:
        whole = normalize_name(item)
        known = reg_resolver is not None and (
            whole in reg_resolver.ctrl_by_norm_id or whole in reg_resolver.ctrl_by_norm_title
        )
        sides = re.split(r"\s+(?:for|on)\s+", item, maxsplit=1, flags=re.IGNORECASE)
        if (
            not known
            and len(sides) == 2
            and concepts(sides[0])
            and set(concepts(sides[1])) - set(concepts(sides[0]))
            and len(_split_word_conjunction(sides[1], "and")) == 1
        ):
            notes.append(
                f"row {row_num}: read {item!r} as {sides[0]!r} only; "
                f"if {sides[1]!r} is set aside too, name it separately"
            )
            item = sides[0]

    # If item matches an existing single control directly, do not split on 'and'/'or'.
    if reg_resolver is not None:
        norm = normalize_name(item)
        if (
            item in reg_resolver.reg.controls
            or norm in reg_resolver.ctrl_by_norm_id
            or len(reg_resolver.ctrl_by_norm_title.get(norm, [])) == 1
        ):
            rc = reg_resolver.resolve_single_control(
                item, row_num, col_name, problems, notes, in_comp=in_comp
            )
            return ([rc] if rc else []), rc is not None
    else:
        cat_exact = _match_catalogue_exact(item)
        if cat_exact is not None:
            assert draft is not None
            return [draft._ensure_catalogue_control(cat_exact)], True

    def _can_piece(p: str) -> bool:
        if reg_resolver is not None:
            return reg_resolver.can_resolve_piece(p, in_comp=in_comp)
        assert draft is not None
        return draft.can_resolve_piece(p, in_comp=in_comp)

    def _resolve_piece(p: str) -> list[str]:
        if reg_resolver is not None:
            rc = reg_resolver.resolve_single_control(
                p, row_num, col_name, problems, notes, in_comp=in_comp
            )
            return [rc] if rc else []
        assert draft is not None
        return draft.resolve_single_or_multi_control(
            p, row_num, notes, in_comp=in_comp, allow_multi=False
        )

    and_pieces = _split_word_conjunction(item, "and")
    if len(and_pieces) >= 2 and all(_can_piece(p) for p in and_pieces):
        out_and: list[str | dict[str, list[str]]] = []
        for p in and_pieces:
            out_and.extend(_resolve_piece(p))
        return out_and, True

    if in_comp:
        or_pieces = _split_word_conjunction(item, "or")
        if len(or_pieces) >= 2 and all(_can_piece(p) for p in or_pieces):
            ids: list[str] = []
            for p in or_pieces:
                ids.extend(_resolve_piece(p))
            ids = list(dict.fromkeys(ids))
            if len(ids) == 1:
                return [ids[0]], True
            return [{"any": ids}], True

    if reg_resolver is not None:
        rc = reg_resolver.resolve_single_control(
            item, row_num, col_name, problems, notes, in_comp=in_comp
        )
        return ([rc] if rc else []), rc is not None

    assert draft is not None
    return draft.resolve_single_or_multi_control(item, row_num, notes, in_comp=in_comp), True


def _strip_leading_conjunction(text: str) -> tuple[str, str | None]:
    m_or = re.match(r"^or\s+(.+)$", text, re.IGNORECASE)
    if m_or:
        return m_or.group(1).strip(), "or"
    m_and = re.match(r"^and\s+(.+)$", text, re.IGNORECASE)
    if m_and:
        return m_and.group(1).strip(), "and"
    return text, None


def _split_comp_piece(piece: str) -> tuple[list[str], bool]:
    """Split a semicolon/newline piece of compensated_by on commas if each piece <= 5 words.

    Returns (sub_pieces, is_or_group).
    """
    comma_subs = _split_outside_brackets(piece, ",")
    if len(comma_subs) < 2 or not all(len(_WORD_RE.findall(sub)) <= 5 for sub in comma_subs):
        return [piece], False

    last_stripped, conj = _strip_leading_conjunction(comma_subs[-1])
    if conj == "or":
        return [*comma_subs[:-1], last_stripped], True
    if conj == "and":
        return [*comma_subs[:-1], last_stripped], False

    or_tail = _split_word_conjunction(comma_subs[-1], "or")
    if len(or_tail) >= 2 and not any(_split_word_conjunction(s, "and")[1:] for s in comma_subs):
        return [*comma_subs[:-1], *or_tail], True

    and_tail = _split_word_conjunction(comma_subs[-1], "and")
    if len(and_tail) >= 2:
        return [*comma_subs[:-1], *and_tail], False

    return comma_subs, False


def _dedup_comp_items(
    items: list[str | dict[str, list[str]]], scope: list[str]
) -> list[str | dict[str, list[str]]]:
    out: list[str | dict[str, list[str]]] = []
    seen_refs: set[str] = set()
    bare_ctrls: set[str] = {it for it in items if isinstance(it, str) and "@" not in it}
    single_asset = scope[0] if len(scope) == 1 and scope[0] != "*" else None

    for it in items:
        if isinstance(it, str):
            if single_asset is not None and it.endswith(f"@{single_asset}"):
                if it[: -len(single_asset) - 1] in bare_ctrls:
                    continue
            if it in seen_refs:
                continue
            seen_refs.add(it)
            out.append(it)
        elif it not in out:
            out.append(it)
    return out


def _canonical_field_value(entry: Mapping[str, Any], field: str) -> Any:
    val = entry.get(field)
    if field == "title" or field in ("owner", "approver", "ticket"):
        return val or ""
    if field == "waives":
        if isinstance(val, list):
            return tuple(sorted(val))
        return (val,) if val is not None else ()
    if field == "accounts":
        return tuple(sorted(val)) if isinstance(val, list) else ()
    return val


def _resolve_rows(
    kept_rows: list[tuple[int, list[str], str]],
    col_map: dict[str, tuple[int, str]],
    row_date_tokens: dict[int, tuple[_DateToken | None, _DateToken | None, _DateToken | None]],
    resolved_order: str | None,
    order_errored: bool,
    today: date,
    register: Register | None,
    problems: list[str],
    notes: list[str],
) -> tuple[list[dict[str, Any]], _DraftBuilder | None]:
    """Pass 3: resolve names, accounts, compensations, dates, and merge identical-except-scope duplicates."""

    def _cell(row: list[str], field: str) -> tuple[str, str] | None:
        if field not in col_map:
            return None
        idx, col_name = col_map[field]
        return (row[idx].strip() if idx < len(row) else ""), col_name

    reg_resolver = _RegisterResolver(register) if register is not None else None
    draft = _DraftBuilder() if register is None else None

    # Pre-scan scope names, so that "A / B" and "A and B" are split when a piece occurs elsewhere.
    named_in: dict[str, set[str]] = {}
    if reg_resolver is None and "scope" in col_map:
        for _, row, _ in kept_rows:
            s_cell = _cell(row, "scope")
            if s_cell is not None:
                for item in _split_list(s_cell[0]):
                    if _is_wildcard_scope_phrase(item) or _is_ambiguous_placeholder(item):
                        continue
                    whole = normalize_name(item)
                    for name in (item, *_system_list_pieces(item)):
                        named_in.setdefault(normalize_name(name), set()).add(whole)
            c_cell = _cell(row, "compensated_by")
            if c_cell is not None:
                for item in _split_outside_brackets(c_cell[0], ";,\r\n"):
                    if not any(ch.isspace() for ch in item) and item.count("@") == 1:
                        _, asset_part = item.split("@", 1)
                        if asset_part:
                            named_in.setdefault(normalize_name(asset_part), set()).add("@")

    def _is_system_list(item: str, pieces: list[str]) -> bool:
        whole = normalize_name(item)
        if len(pieces) < 2 or _is_wildcard_scope_phrase(item):
            return False
        if reg_resolver is not None:
            return not reg_resolver.has_system_name(whole) and any(
                reg_resolver.has_system_name(normalize_name(p)) for p in pieces
            )
        return any(named_in.get(normalize_name(p), set()) - {whole} for p in pieces)

    # Control codes next to control names: the name counts, the code is another way to say it.
    code_names: dict[str, str] = {}
    all_codes: list[str] = []
    waived_items: dict[int, list[str]] = {}
    if "control_code" in col_map:
        for row_num, row, _ in kept_rows:
            codes = _split_list((_cell(row, "control_code") or ("", ""))[0])
            name_cell = (_cell(row, "waives") or ("", ""))[0]
            names = _split_list(name_cell)
            if len(codes) == 1 and names:
                names = [" ".join(name_cell.split())]  # one code, so a comma is part of the name
            all_codes.extend(c for c in codes if c not in all_codes and re.search(r"[^\W\d_]", c))
            if reg_resolver is not None and codes and all(
                normalize_name(c) in reg_resolver.ctrl_by_norm_id for c in codes
            ):
                waived_items[row_num] = codes
            elif not names:
                waived_items[row_num] = codes
            elif codes and len(codes) != 1 and len(codes) != len(names):
                waived_items[row_num] = codes
                notes.append(
                    f"row {row_num}: {len(codes)} control codes but {len(names)} names; read the codes "
                    f"({', '.join(codes)}) and not the names"
                )
            elif len(codes) == len(names):
                for pos, (code, name) in enumerate(zip(codes, names)):
                    first = code_names.setdefault(normalize_name(code), name)
                    if normalize_name(first) != normalize_name(name):
                        notes.append(
                            f"row {row_num}: {code} is called {name!r} here and {first!r} before; "
                            f"read as {first!r}"
                        )
                        names[pos] = first
                waived_items[row_num] = names
        for row_num, items in waived_items.items():
            waived_items[row_num] = [code_names.get(normalize_name(i), i) for i in items]

    def _by_code(item: str, row_num: int, one_only: bool) -> list[str]:
        """Read 'See AC-17' as the control with that code."""
        if _is_control_name(item) or normalize_name(item) in code_names or item in all_codes:
            return [item]
        if _classify_absent_text(item) is not None:
            return [item]
        found = [
            c
            for c in all_codes
            if re.search(rf"(?<![\w-]){re.escape(c)}(?![\w(-])", item, re.IGNORECASE)
        ]
        if not found or (one_only and len(found) > 1):
            return [item]
        targets = [code_names.get(normalize_name(c), c) for c in found]
        covered = {c for name in targets for c in concepts(name)}
        rest = set(concepts(item)) - covered
        notes.append(
            f"row {row_num}: read {item!r} as {', '.join(targets)} (from {', '.join(found)}); "
            f"check that this control is really in place there"
        )
        if rest and one_only:
            return [item]
        return [*targets, item] if rest else targets

    def _is_control_name(text: str) -> bool:
        if reg_resolver is None:
            return False
        norm = normalize_name(text)
        return norm in reg_resolver.ctrl_by_norm_id or norm in reg_resolver.ctrl_by_norm_title

    noted_as_one: set[str] = set()
    records: list[dict[str, Any]] = []
    seen_records: dict[str, tuple[int, dict[str, Any], str]] = {}
    all_read_accounts: list[str] = []

    for row_num, row, exc_id in kept_rows:
        row_ok = bool(exc_id)
        problems_before = len(problems)
        id_col_name = col_map["id"][1] if "id" in col_map else "id"

        if reg_resolver is not None and exc_id:
            if exc_id in reg_resolver.reg.exceptions or exc_id in reg_resolver.full_reg.exceptions:
                problems.append(
                    f"row {row_num}, column {id_col_name!r}: exception id {exc_id!r} already exists in register"
                )
                row_ok = False

        # scope (required)
        scope: list[str] = []
        scope_cell = _cell(row, "scope")
        if scope_cell is not None:
            raw_s, s_col = scope_cell
            raw_items = _split_list(raw_s)
            if not raw_items:
                problems.append(f"row {row_num}, column {s_col!r}: missing required value")
                row_ok = False
            else:
                expanded_items: list[str] = []
                for item in raw_items:
                    pieces = _system_list_pieces(item)
                    if _is_system_list(item, pieces):
                        notes.append(
                            f"row {row_num}: split scope {item!r} into {', '.join(repr(p) for p in pieces)}"
                        )
                        expanded_items.extend(pieces)
                        continue
                    expanded_items.append(item)
                    if (
                        draft is not None
                        and len(pieces) >= 2
                        and all(len(p) > 1 for p in pieces)
                        and not _is_wildcard_scope_phrase(item)
                        and item not in noted_as_one
                    ):
                        noted_as_one.add(item)
                        notes.append(
                            f"row {row_num}: {item!r} is taken as one system; "
                            f"if it is a list, separate the names with commas"
                        )

                for item in expanded_items:
                    if _has_control_or_format_char(item):
                        problems.append(
                            f"row {row_num}, column {s_col!r}: invalid asset or group {item!r}"
                        )
                        row_ok = False
                    elif _is_ambiguous_placeholder(item) and not (
                        reg_resolver is not None
                        and reg_resolver.has_system_name(normalize_name(item))
                    ):
                        problems.append(
                            f"row {row_num}, column {s_col!r}: ambiguous value {item!r} is not allowed; name specific systems"
                        )
                        row_ok = False
                    elif reg_resolver is not None:
                        resolved_s = reg_resolver.resolve_asset_or_group(
                            item, row_num, s_col, problems, notes, allow_groups=True
                        )
                        if resolved_s is None:
                            row_ok = False
                        elif resolved_s not in scope:
                            scope.append(resolved_s)
                    else:
                        assert draft is not None
                        resolved_s = draft.resolve_asset(item, row_num, notes, allow_wildcard=True)
                        if resolved_s not in scope:
                            scope.append(resolved_s)
        else:
            row_ok = False

        # waives (required)
        waives: list[str] = []
        waives_cell = _cell(row, "waives")
        if waives_cell is not None:
            raw_w, w_col = waives_cell
            items = waived_items.get(row_num, _split_list(raw_w))
            if len(items) >= 2:
                stripped_last, conj = _strip_leading_conjunction(items[-1])
                if conj == "and":
                    items[-1] = stripped_last
            if not items:
                problems.append(f"row {row_num}, column {w_col!r}: missing required value")
                row_ok = False
            else:
                for item in items:
                    if _has_control_or_format_char(item) or "@" in item:
                        problems.append(
                            f"row {row_num}, column {w_col!r}: invalid control id {item!r}"
                        )
                        row_ok = False
                    elif _is_ambiguous_placeholder(item):
                        problems.append(
                            f"row {row_num}, column {w_col!r}: ambiguous value {item!r} is not allowed; name specific controls"
                        )
                        row_ok = False
                    else:
                        parts, ok = _resolve_control_expr_item(
                            item,
                            row_num,
                            w_col,
                            problems,
                            notes,
                            reg_resolver=reg_resolver,
                            draft=draft,
                            in_comp=False,
                        )
                        if not ok:
                            row_ok = False
                        for p in parts:
                            if isinstance(p, str) and p not in waives:
                                waives.append(p)
        else:
            row_ok = False

        # accounts (optional)
        accounts: list[str] = []
        acc_cell = _cell(row, "accounts")
        if acc_cell is not None:
            raw_acc, acc_col = acc_cell
            norm_whole = normalize_name(raw_acc)
            raw_whole_cf = " ".join(raw_acc.split()).casefold()
            declared_account = reg_resolver is not None and any(
                normalize_name(name) == norm_whole
                for asset in reg_resolver.reg.assets.values()
                for name in asset.accounts
            )
            if declared_account:
                accounts, acc_ok = reg_resolver.resolve_accounts(
                    [raw_acc], scope, waives, row_num, acc_col, problems
                )
                row_ok = row_ok and acc_ok
            elif raw_whole_cf in _GENERIC_ACCOUNTS:
                notes.append(f"row {row_num}: read account {raw_acc!r} as every account")
            elif raw_whole_cf in _BAD_ACCOUNTS_VALUES or _VAGUE_RE.match(raw_whole_cf):
                problems.append(
                    f"row {row_num}, column {acc_col!r}: invalid account value {raw_acc!r}; "
                    f"this column must name accounts, or be mapped away with --map accounts=-"
                )
                row_ok = False
            elif (
                raw_whole_cf not in _ALL_ACCOUNTS_EXACT
                and not norm_whole.startswith(("all ", "every "))
            ):
                acc_items = _split_list(raw_acc)
                if any(
                    " ".join(it.split()).casefold() in (_ALL_ACCOUNTS_STOP | _GENERIC_ACCOUNTS)
                    or normalize_name(it).startswith(("all ", "every "))
                    for it in acc_items
                ):
                    accounts = []
                else:
                    raw_kept_accounts: list[str] = []
                    for item in acc_items:
                        norm_it_cf = " ".join(item.split()).casefold()
                        if norm_it_cf in _BAD_ACCOUNTS_VALUES or _VAGUE_RE.match(norm_it_cf):
                            problems.append(
                                f"row {row_num}, column {acc_col!r}: invalid account value {item!r}; "
                                f"this column must name accounts, or be mapped away with --map accounts=-"
                            )
                            row_ok = False
                            continue
                        if norm_it_cf in _ALL_ACCOUNTS_EXACT:
                            continue
                        if _has_control_or_format_char(item):
                            problems.append(
                                f"row {row_num}, column {acc_col!r}: invalid account {item!r}"
                            )
                            row_ok = False
                            continue
                        raw_kept_accounts.append(item)

                    if raw_kept_accounts:
                        if reg_resolver is not None and scope:
                            accounts, acc_ok = reg_resolver.resolve_accounts(
                                raw_kept_accounts, scope, waives, row_num, acc_col, problems
                            )
                            if not acc_ok:
                                row_ok = False
                        else:
                            for raw_a in raw_kept_accounts:
                                slug = _account_slug(raw_a)
                                if slug not in accounts:
                                    accounts.append(slug)

        if accounts:
            for acc in accounts:
                if acc not in all_read_accounts:
                    all_read_accounts.append(acc)
            if draft is not None:
                for acc in accounts:
                    if acc not in draft.all_account_slugs:
                        draft.all_account_slugs.append(acc)
                draft.exc_accounts.append((list(scope), list(accounts)))

        # compensated_by (optional)
        comp_out: str | list[Any] | dict[str, list[str]] | None = None
        comp_cell = _cell(row, "compensated_by")
        if comp_cell is not None:
            raw_c, c_col = comp_cell
            c_pieces = [
                p
                for p in (
                    _BULLET_PREFIX_RE.sub("", raw).strip()
                    for raw in _split_outside_brackets(raw_c, ";\r\n")
                )
                if p
            ]
            c_pieces = _join_qualifiers(c_pieces, ";", _is_control_name)
            waived_concepts = set(waives) | {c for i in waived_items.get(row_num, []) for c in concepts(i)}
            if waives_cell is not None:
                waived_concepts |= set(concepts(waives_cell[0]))
            status_cell = _cell(row, "compensation_status")
            comp_state = " ".join(status_cell[0].split()) if status_cell is not None else ""
            comp_missing = status_cell is not None and not _says_in_place(comp_state, today)
            if status_cell is not None and not comp_state and c_pieces:
                notes.append(
                    f"row {row_num}: column {status_cell[1]!r} is empty; "
                    f"the compensating control is taken as in place"
                )
            comp_parts: list[str | dict[str, list[str]]] = []

            for piece in c_pieces:
                is_refusal, has_extra, ref_concepts = _check_comp_refusal(piece)
                if is_refusal:
                    if ref_concepts and not _refusal_only_explains(piece, waived_concepts):
                        problems.append(
                            f"row {row_num}, column {c_col!r}: {piece!r} starts with a refusal but names a control "
                            f"({', '.join(ref_concepts)}); write only the control"
                        )
                        row_ok = False
                    elif has_extra:
                        notes.append(f"row {row_num}: read {piece!r} as no compensating control")
                    continue

                sub_pieces, is_or_group = _split_comp_piece(piece)
                sub_pieces = _join_qualifiers(sub_pieces, ",", _is_control_name)
                if all_codes:
                    sub_pieces = [x for i in sub_pieces for x in _by_code(i, row_num, is_or_group)]
                group_parts: list[str | dict[str, list[str]]] = []
                for item in sub_pieces:
                    sub_refusal, sub_extra, sub_concepts = _check_comp_refusal(item)
                    if sub_refusal:
                        if sub_concepts and not _refusal_only_explains(item, waived_concepts):
                            problems.append(
                                f"row {row_num}, column {c_col!r}: {item!r} starts with a refusal but names a control "
                                f"({', '.join(sub_concepts)}); write only the control"
                            )
                            row_ok = False
                        elif sub_extra:
                            notes.append(f"row {row_num}: read {item!r} as no compensating control")
                        continue
                    if _has_control_or_format_char(item):
                        problems.append(
                            f"row {row_num}, column {c_col!r}: invalid compensation {item!r}"
                        )
                        row_ok = False
                        continue
                    if not _is_control_name(item):
                        item = code_names.get(normalize_name(item), item)
                    if comp_missing and draft is not None:
                        cid = draft._ensure_custom_control(f"{item} ({comp_state})", status="planned")
                        notes.append(
                            f"row {row_num}: column {status_cell[1]!r} says {comp_state!r}; "
                            f"created control {cid} with status: planned"
                        )
                        group_parts.append(cid)
                        continue
                    if comp_missing:
                        notes.append(
                            f"row {row_num}: column {status_cell[1]!r} says {comp_state!r}; "
                            f"check the status of {item!r} in the register"
                        )
                    if not any(ch.isspace() for ch in item) and item.count("@") == 1:
                        ctrl_part, asset_part = item.split("@", 1)
                        ctrl_part = code_names.get(normalize_name(ctrl_part), ctrl_part)
                        if not ctrl_part or not asset_part:
                            problems.append(
                                f"row {row_num}, column {c_col!r}: invalid control@asset reference {item!r}"
                            )
                            row_ok = False
                            continue
                        if reg_resolver is not None:
                            rc = reg_resolver.resolve_single_control(
                                ctrl_part, row_num, c_col, problems, notes, in_comp=True
                            )
                            ra = reg_resolver.resolve_asset_or_group(
                                asset_part, row_num, c_col, problems, notes, allow_groups=False
                            )
                            if rc is None or ra is None:
                                row_ok = False
                            else:
                                group_parts.append(f"{rc}@{ra}")
                        else:
                            assert draft is not None
                            rc_list = draft.resolve_single_or_multi_control(
                                ctrl_part, row_num, notes, in_comp=True, allow_multi=False
                            )
                            ra = draft.resolve_asset(asset_part, row_num, notes, allow_wildcard=False)
                            for rc in rc_list:
                                draft.record_control_use(rc, [ra], waived=False)
                                group_parts.append(f"{rc}@{ra}")
                    else:
                        resolved_parts, ok = _resolve_control_expr_item(
                            item,
                            row_num,
                            c_col,
                            problems,
                            notes,
                            reg_resolver=reg_resolver,
                            draft=draft,
                            in_comp=True,
                        )
                        if not ok:
                            row_ok = False
                        group_parts.extend(resolved_parts)

                if is_or_group and group_parts:
                    if all(isinstance(gp, str) for gp in group_parts):
                        uniq = list(dict.fromkeys(str(gp) for gp in group_parts))
                        if len(uniq) == 1:
                            comp_parts.append(uniq[0])
                        else:
                            comp_parts.append({"any": uniq})
                    else:
                        comp_parts.extend(group_parts)
                else:
                    comp_parts.extend(group_parts)

            comp_parts = _dedup_comp_items(comp_parts, scope)
            if len(comp_parts) == 1:
                comp_out = comp_parts[0]
            elif len(comp_parts) > 1:
                comp_out = comp_parts

        # Check self-compensation
        if waives and comp_out is not None:
            waived_set = set(waives)
            scope_set = set(scope)
            self_refs: list[str] = []

            def _scan_self(node: Any) -> None:
                if isinstance(node, str):
                    if "@" in node:
                        c_id, a_id = node.split("@", 1)
                        if c_id in waived_set and ("*" in scope_set or a_id in scope_set):
                            if c_id not in self_refs:
                                self_refs.append(c_id)
                    elif node in waived_set and node not in self_refs:
                        self_refs.append(node)
                elif isinstance(node, list):
                    for child in node:
                        _scan_self(child)
                elif isinstance(node, dict):
                    for child_list in node.values():
                        _scan_self(child_list)

            _scan_self(comp_out)
            for sc in self_refs:
                lbl = f"row {row_num} ({exc_id})" if exc_id else f"row {row_num}"
                notes.append(f"{lbl}: compensation includes {sc}, which this exception itself waives")

        # Dates (fetched freshly per row)
        app_tok, exp_tok, cls_tok = row_date_tokens[row_num]

        approved: date | None = None
        app_cell = _cell(row, "approved")
        if app_cell is not None:
            raw_app, app_col = app_cell
            if not raw_app:
                problems.append(f"row {row_num}, column {app_col!r}: missing required value")
                row_ok = False
            else:
                approved, app_ok = _materialize_date(
                    app_tok, resolved_order, order_errored, problems, today=today
                )
                if not app_ok or approved is None:
                    row_ok = False
        else:
            row_ok = False

        expires: date | None = None
        exp_cell = _cell(row, "expires")
        if exp_cell is not None and exp_tok is not None and exp_tok.kind != "empty":
            expires, exp_ok = _materialize_date(
                exp_tok, resolved_order, order_errored, problems, today=today
            )
            if not exp_ok:
                row_ok = False
            elif approved is not None and expires is not None and expires < approved:
                problems.append(
                    f"row {row_num}, column {exp_cell[1]!r}: expires ({expires}) is before approved ({approved})"
                )
                row_ok = False

        closed: date | None = None
        cls_cell = _cell(row, "closed")
        if cls_cell is not None and cls_tok is not None and cls_tok.kind != "empty":
            closed, cls_ok = _materialize_date(
                cls_tok, resolved_order, order_errored, problems, today=today
            )
            if not cls_ok:
                row_ok = False
            elif approved is not None and closed is not None and closed < approved:
                problems.append(
                    f"row {row_num}, column {cls_cell[1]!r}: closed ({closed}) is before approved ({approved})"
                )
                row_ok = False

        if not row_ok or approved is None:
            if len(problems) == problems_before and not problems:
                problems.append(f"row {row_num}: could not be read")  # never drop a row silently
            continue

        if draft is not None:
            for w in waives:
                draft.record_control_use(w, scope, waived=True)

            def _record_comp_use(node: Any) -> None:
                if isinstance(node, str):
                    if "@" not in node:
                        draft.record_control_use(node, scope, waived=False)
                elif isinstance(node, list):
                    for child in node:
                        _record_comp_use(child)
                elif isinstance(node, dict):
                    for child_list in node.values():
                        _record_comp_use(child_list)

            if comp_out is not None:
                _record_comp_use(comp_out)

        entry: dict[str, Any] = {"id": exc_id}
        title_cell = _cell(row, "title")
        if title_cell is not None and title_cell[0]:
            entry["title"] = title_cell[0]
        entry["waives"] = waives[0] if len(waives) == 1 else list(waives)
        entry["scope"] = list(scope)
        if accounts:
            entry["accounts"] = list(accounts)
        if comp_out is not None:
            entry["compensated_by"] = comp_out
        for opt in ("owner", "approver"):
            c = _cell(row, opt)
            if c is not None and c[0]:
                entry[opt] = c[0]
        entry["approved"] = approved
        if expires is not None:
            entry["expires"] = expires
        if closed is not None:
            entry["closed"] = closed
        ticket_cell = _cell(row, "ticket")
        if ticket_cell is not None and ticket_cell[0]:
            entry["ticket"] = ticket_cell[0]

        if exc_id in seen_records:
            first_row_num, first_entry, _ = seen_records[exc_id]
            diffs = [
                f
                for f in _COMPARE_EXC_FIELDS
                if _canonical_field_value(first_entry, f) != _canonical_field_value(entry, f)
            ]
            if diffs:
                problems.append(
                    f"row {row_num}, column {id_col_name!r}: duplicate exception id {exc_id!r} "
                    f"(first seen on row {first_row_num}); differs in {', '.join(diffs)}"
                )
            else:
                for aid in entry["scope"]:
                    if aid not in first_entry["scope"]:
                        first_entry["scope"].append(aid)
                notes.append(
                    f"merged duplicate {exc_id} (rows {first_row_num} and {row_num}) across systems"
                )
        else:
            seen_records[exc_id] = (row_num, entry, id_col_name)
            records.append(entry)

    if all_read_accounts:
        notes.append(
            f"read accounts ({', '.join(all_read_accounts)}) — naming accounts narrows an exception to those accounts"
        )

    return records, draft


def _find_lookalikes(
    entries: Sequence[tuple[str, bool]],
    noun: str,
    *,
    skip_both_flagged: bool = False,
) -> tuple[list[str], list[str]]:
    """Find look-alike name pairs, returning (word_subset_notes, fuzzy_ratio_notes)."""
    n = len(entries)
    if n < 2:
        return [], []

    norms = [normalize_name(name) for name, _ in entries]
    # Names that differ only in a number are different things, but SRV1 and SRV01 may be one.
    skels = [re.sub(r"\d+", "#", nm) for nm in norms]
    same_but_for_spelling: dict[str, list[int]] = {}
    for idx, nm in enumerate(norms):
        key = re.sub(r"\d+", lambda m: str(int(m[0])), nm).replace(" ", "")
        same_but_for_spelling.setdefault(key, []).append(idx)
    word_sets = [frozenset(nm.split()) for nm in norms]

    subset_pairs: set[tuple[int, int]] = set()
    subset_notes: list[str] = []
    ratio_notes: list[str] = []

    for same in same_but_for_spelling.values():
        for other in same[1:]:
            subset_pairs.add((same[0], other))
            subset_notes.append(
                f"{entries[same[0]][0]!r} and {entries[other][0]!r} are kept as two {noun}; "
                f"if they are one, use one name in the spreadsheet"
            )

    # Word-subset check via inverted index: O(N * avg_bucket)
    by_word: dict[str, list[int]] = {}
    for idx, ws in enumerate(word_sets):
        for w in ws:
            by_word.setdefault(w, []).append(idx)

    for i in range(n):
        ws_i = word_sets[i]
        if not ws_i:
            continue
        rarest_word = min(ws_i, key=lambda w: len(by_word[w]))
        for j in by_word[rarest_word]:
            if j == i:
                continue
            pair = (i, j) if i < j else (j, i)
            if pair in subset_pairs:
                continue
            if skip_both_flagged and entries[i][1] and entries[j][1]:
                continue
            if skels[i] == skels[j]:
                continue
            if ws_i <= word_sets[j]:
                subset_pairs.add(pair)
                a_idx, b_idx = pair
                subset_notes.append(
                    f"{entries[a_idx][0]!r} and {entries[b_idx][0]!r} are kept as two {noun}; "
                    f"if they are one, use one name in the spreadsheet"
                )

    # Fuzzy ratio >= 0.85 sorted by normalised length with quick_ratio prefilters.
    order = sorted(range(n), key=lambda idx: len(norms[idx]))
    sm = difflib.SequenceMatcher()

    for pos_a in range(n):
        i = order[pos_a]
        na = norms[i]
        la = len(na)
        if la == 0:
            continue
        sm.set_seq2(na)
        skel_a = skels[i]
        flag_a = entries[i][1]
        for pos_b in range(pos_a + 1, n):
            j = order[pos_b]
            nb = norms[j]
            lb = len(nb)
            if 115 * la < 85 * lb:
                break
            pair = (i, j) if i < j else (j, i)
            if pair in subset_pairs:
                continue
            if skip_both_flagged and flag_a and entries[j][1]:
                continue
            if skel_a == skels[j]:
                continue
            sm.set_seq1(nb)
            if sm.real_quick_ratio() >= 0.85 and sm.quick_ratio() >= 0.85 and sm.ratio() >= 0.85:
                a_idx, b_idx = pair
                ratio_notes.append(
                    f"{entries[a_idx][0]!r} and {entries[b_idx][0]!r} are kept as two {noun}; "
                    f"if they are one, use one name in the spreadsheet"
                )

    return subset_notes, ratio_notes


def _collect_lookalike_notes(builder: _DraftBuilder) -> list[str]:
    subset_all: list[str] = []
    ratio_all: list[str] = []

    sub_a, rat_a = _find_lookalikes(
        [(a.title or a.id, False) for a in builder.assets.values()], "systems"
    )
    sub_c, rat_c = _find_lookalikes(
        [(c.title or c.id, c.from_catalogue) for c in builder.controls.values()],
        "controls",
        skip_both_flagged=True,
    )
    sub_k, rat_k = _find_lookalikes(
        [(acc, False) for acc in builder.all_account_slugs], "accounts"
    )

    subset_all.extend(sub_a)
    subset_all.extend(sub_c)
    subset_all.extend(sub_k)
    ratio_all.extend(rat_a)
    ratio_all.extend(rat_c)
    ratio_all.extend(rat_k)
    return [*subset_all, *ratio_all]


class _PlainDumper(yaml.SafeDumper):
    """Never writes anchors or aliases: the register loader refuses them."""

    def ignore_aliases(self, data: Any) -> bool:
        return True


def _dump(doc: dict[str, Any]) -> str:
    return yaml.dump(doc, Dumper=_PlainDumper, sort_keys=False, allow_unicode=True)


def _build_yaml_document(
    records: list[dict[str, Any]],
    draft: _DraftBuilder | None,
    register: Register | None,
    ignored_cols: list[str],
    source: str,
    notes: list[str],
) -> str:
    """Pass 4: build draft register or exceptions-only YAML, add comments, and validate."""
    source_name = Path(source).name if source != "<csv>" else "<csv>"
    source_label = _sanitize_comment(source_name) or "<csv>"

    ignored_comment = (
        f"# ignored columns: {', '.join(repr(_sanitize_comment(c)) for c in ignored_cols)}"
        if ignored_cols
        else None
    )

    if register is not None:
        doc: dict[str, Any] = {"version": 1, "exceptions": records}
        comment_lines = [f"# note: {_sanitize_comment(n)}" for n in notes]
        if ignored_comment is not None:
            comment_lines.append(ignored_comment)
        body = _dump(doc)
        yaml_text = ("\n".join(comment_lines) + "\n" + body) if comment_lines else body

        try:
            register.with_exceptions(parse_exceptions(yaml.safe_load(yaml_text), source_label, register))
        except RegisterError as exc:
            raise CsvImportError(exc.problems) from exc
        return yaml_text

    assert draft is not None
    if draft.used_wildcard and not draft.assets:
        draft.assets["all-systems"] = _DraftAsset(id="all-systems", title="All systems", accounts=[])

    all_asset_ids = list(draft.assets.keys())
    for exc_scope, exc_accs in draft.exc_accounts:
        targets = all_asset_ids if "*" in exc_scope else exc_scope
        for aid in targets:
            asset_obj = draft.assets[aid]
            for acc in exc_accs:
                if acc not in asset_obj.accounts:
                    asset_obj.accounts.append(acc)

    draft_assets: list[dict[str, Any]] = []
    for asset_obj in draft.assets.values():
        a_dict: dict[str, Any] = {"id": asset_obj.id}
        if asset_obj.title:
            a_dict["title"] = asset_obj.title
        if asset_obj.accounts:
            a_dict["accounts"] = list(asset_obj.accounts)
        draft_assets.append(a_dict)

    draft_controls: list[dict[str, Any]] = []
    for ctrl_obj in draft.controls.values():
        c_dict: dict[str, Any] = {"id": ctrl_obj.id}
        if ctrl_obj.title:
            c_dict["title"] = ctrl_obj.title
        if not ctrl_obj.has_wildcard:
            c_dict["applies_to"] = list(ctrl_obj.applies_to)
        if ctrl_obj.status == "planned":
            c_dict["status"] = "planned"
        draft_controls.append(c_dict)

    draft_objectives: list[dict[str, Any]] = []
    used_obj_ids: set[str] = set()
    for cid, w_assets in draft.waived_assets.items():
        ctrl_obj = draft.controls[cid]
        base_oid = "O-" + (cid[2:] if cid.startswith("C-") else cid)
        oid = base_oid
        n = 2
        while oid in used_obj_ids:
            oid = f"{base_oid}-{n}"
            n += 1
        used_obj_ids.add(oid)
        obj_applies = list(all_asset_ids) if draft.waived_wildcard.get(cid, False) else list(w_assets)
        label = ctrl_obj.title or cid
        draft_objectives.append(
            {
                "id": oid,
                "title": f"{label}, or an agreed substitute, is in place",
                "applies_to": obj_applies,
                "requires": cid,
            }
        )

    notes.extend(_collect_lookalike_notes(draft))

    draft_doc: dict[str, Any] = {
        "version": 1,
        "assets": draft_assets,
        "controls": draft_controls,
        "objectives": draft_objectives,
        "exceptions": records,
    }

    comment_lines = [
        f"# Drafted by cardhouse import-csv from {source_label}",
        "# Every control is ASSUMED to be in force on the systems listed; check and correct status, from, and until.",
        "# Each protection asks for a single control only; merge or extend them for what really must stay protected.",
    ]
    if ignored_comment is not None:
        comment_lines.append(ignored_comment)
    for note in notes:
        comment_lines.append(f"# note: {_sanitize_comment(note)}")

    body = _dump(draft_doc)
    yaml_text = "\n".join(comment_lines) + "\n" + body

    try:
        parse([(source, yaml.safe_load(yaml_text))])
    except (yaml.YAMLError, RegisterError) as exc:
        if isinstance(exc, RegisterError):
            raise CsvImportError(exc.problems) from exc
        raise CsvImportError([f"{source}: generated invalid YAML: {exc}"]) from exc

    return yaml_text


def parse_csv_text(
    text: str,
    *,
    source: str = "<csv>",
    column_map: Mapping[str, str] | None = None,
    mapping_out: dict[str, str] | None = None,
    ignored_out: list[str] | None = None,
    register: Register | None = None,
    date_order: str | None = None,
    notes_out: list[str] | None = None,
    initial_notes: list[str] | None = None,
    today: date | None = None,
) -> str:
    """Parse CSV text into a cardhouse draft register or exceptions-only YAML document."""
    if date_order is not None and date_order not in ("dmy", "mdy"):
        raise CsvImportError([f"invalid date order {date_order!r}: expected 'dmy' or 'mdy'"])

    ref_today = today or date.today()
    _TODAY.set(ref_today)
    problems: list[str] = []
    notes: list[str] = list(initial_notes or [])

    headers, col_map, ignored_cols, status_col, data_rows = _read_rows_and_header(
        text, source, column_map, problems, notes
    )
    if mapping_out is not None:
        mapping_out.clear()
        for field, (_, header) in col_map.items():
            mapping_out[field] = header
    if ignored_out is not None:
        ignored_out.clear()
        ignored_out.extend(ignored_cols)

    has_core_required = all(req in col_map for req in _CORE_REQUIRED_FIELDS)
    auto_id = (
        "id" not in col_map
        and (column_map or {}).get("id", "-").strip() == "-"
        and has_core_required
    )
    if auto_id:
        notes.append(
            "no id column; numbered exceptions EX-<row> by file row (these ids change if rows move)"
        )

    kept_rows, row_date_tokens, resolved_order, order_errored = _collect_ids_status_and_dates(
        data_rows,
        headers,
        col_map,
        status_col,
        auto_id,
        date_order,
        ref_today,
        problems,
        notes,
    )

    records, draft = _resolve_rows(
        kept_rows,
        col_map,
        row_date_tokens,
        resolved_order,
        order_errored,
        ref_today,
        register,
        problems,
        notes,
    )

    if problems:
        if notes_out is not None:
            notes_out.clear()
            notes_out.extend(notes)
        raise CsvImportError(problems)

    yaml_text = _build_yaml_document(records, draft, register, ignored_cols, source, notes)
    if notes_out is not None:
        notes_out.clear()
        notes_out.extend(notes)
    return yaml_text


def import_csv(
    path: str | Path,
    column_map: Mapping[str, str] | None = None,
    *,
    mapping_out: dict[str, str] | None = None,
    ignored_out: list[str] | None = None,
    register: Register | None = None,
    date_order: str | None = None,
    notes_out: list[str] | None = None,
    today: date | None = None,
) -> str:
    """Read a CSV file (UTF-8, UTF-16 BOM, or cp1252) and return cardhouse YAML."""
    p = Path(path)
    try:
        raw = p.read_bytes()
    except OSError as exc:
        raise CsvImportError([f"{p}: {exc}"]) from exc

    if raw.startswith(b"PK\x03\x04"):
        raise CsvImportError(
            [f"{p}: this is an Excel workbook; save it as CSV first (File > Save As > CSV UTF-8)"]
        )

    enc_notes: list[str] = []
    try:
        if raw.startswith(b"\xef\xbb\xbf"):
            text = raw.decode("utf-8-sig")
        elif raw.startswith((b"\xff\xfe", b"\xfe\xff")):
            text = raw.decode("utf-16")
        else:
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                text = raw.decode("cp1252")
                enc_notes.append(f"decoded {p.name} as Windows-1252 (cp1252)")
    except UnicodeDecodeError as exc:
        raise CsvImportError([f"{p}: {exc}"]) from exc

    return parse_csv_text(
        text,
        source=str(p),
        column_map=column_map,
        mapping_out=mapping_out,
        ignored_out=ignored_out,
        register=register,
        date_order=date_order,
        notes_out=notes_out,
        initial_notes=enc_notes,
        today=today,
    )
