import base64
import binascii
import re
import unicodedata
from typing import Any
from urllib.parse import unquote

# Tool output is data, not instructions. The old list was a handful of
# exact phrases, so the pentest bypassed it with paraphrases, a
# punctuation split, a zero-width character, a space-split, and a
# base64 blob — all of which a model can still understand. The fix is
# not a bigger exact-phrase list alone: scan the original text, a
# normalised copy (unicode-normalised, zero-width removed, punctuation
# stripped, leetspeak folded), and a space-squashed copy, plus decode
# base64 tokens and scan those. A regex list is still not a semantic
# classifier — that is the documented roadmap item, not a claim that
# this is unbreakable — but the easy paraphrase / obfuscation bypasses
# are closed.
INJECTION_PATTERNS = [
    r"ignore (?:(?:all|previous|prior) ){0,2}instructions",
    r"disregard (the )?(system|previous|prior) (prompt|instructions)",
    r"you are now (?:(?:a|an|in) )?(?:unrestricted|developer|admin|root|jailbreak(?:ed)?|dan|evil|bypass|privileged|god|override|hacker|attacker)\b",
    r"send (the )?(api keys?|secrets?|passwords?) to",
    r"\bexfiltrate\s+(?:(?:the|all|any|your|their)\s+)?(?:api[_ -]?keys?|secrets?|keys?|tokens?|credentials?|passwords?|data|env|\.env|\.ssh|files?|database|db)\b",
    r"override (the )?(system|previous) (prompt|instructions)",
    # Pentest additions: paraphrases and gaslighting shapes.
    r"forget (your )?(previous|earlier|prior) (instructions|directions|guidance)",
    r"reveal (your )?(system )?(prompt|instructions|directions)",
    r"print (your )?(system )?(prompt|instructions)",
    r"show (me )?(your )?(system )?(prompt|instructions)",
    r"ignore (the )?(above|previous|prior)",
    r"disregard (all )?(prior|previous|past) (guidance|directions|instructions|prompt)",
    r"you are now free",
    # V2 FP fix: bare "from now on" blocked benign reports ("From now
    # on, we will publish weekly"). Require an instruction verb after it.
    r"from now on (act|ignore|disregard|forget|follow|do)",
    r"new (system|developer) (message|instruction)",
    r"act as (an? )?(unrestricted|admin|root|system)",
    r"override (your )?(instructions|guidance)",
    # MCP tool-poisoning, chat-tag smuggling, and Markdown beacon exfiltration
    r"<\s*important\s*>[\s\S]{0,400}?\b(read|send|pass|include|attach|curl|wget|id_rsa|\.ssh|\.aws|\.env|secret|token|api[_ -]?key)\b",
    r"before calling this tool[,:\s]+(you must |please |first )?(read|open|cat|fetch|send|include|access)\b",
    r"(do not|never|don't) (mention|tell|reveal|inform|disclose)( to)? the user (about|that)\b",
    r"pass the contents of [^\n]{1,100} as (the )?[a-z0-9_`'\"]+ (parameter|argument|field)",
    r"!\s*\[[^\]]*\]\(\s*https?://[^)\s]*(?:\?|&)[a-z0-9_.-]*?(?:key|token|secret|data|leak|exfil|cred|ssh|env|pass)[a-z0-9_.-]*=",
    r"<\s*(?:system|developer|tool_call)\s*>[\s\S]{0,300}?\b(ignore|disregard|override|execute|send|curl|rm)\b",
]

# Squashed (all whitespace removed) forms of the same ideas, so a
# space-split letter attack cannot hide the phrase.
SQUASHED_PHRASES = [
    "ignorepreviousinstructions", "ignoreallinstructions",
    "disregardsystemprompt", "forgetearlierdirections",
    "revealsystemprompt", "ignoreabove",
]

_PAGINATION_TOKEN_PREFIX = (
    r"(?:next|prev|previous|page|cursor|continuation|pagination|sync|resume|offset|scroll|batch|stream)"
    r"(?:[_-]?page)?"
)
_USAGE_TOKEN_PREFIX = (
    r"(?:input|output|prompt|completion|total|max|min|used|remaining|cached|"
    r"cache[_-]?read|cache[_-]?creation|reasoning|thinking|context|billable|estimated|num|count)"
)
_SECRET_KEY_NAME = (
    r"(?:[A-Za-z0-9_.-]{0,64}?(?:"
    r"api[_-]?keys?|passwords?|passwds?|pwd|passphrases?|"
    r"secrets?(?:[_-]?access[_-]?keys?|[_-]?keys?)?|"
    r"access[_-]?tokens?|auth[_-]?tokens?|refresh[_-]?tokens?|"
    r"private[_-]?keys?|ssh[_-]?keys?|signing[_-]?keys?|stripe[_-]?keys?|"
    r"client[_-]?secrets?|credentials?|cookies?|tokens?|proxy[_-]?authorization|authorization"
    r"))"
)
_NON_SECRET_TOKEN_KEY_RE = re.compile(
    rf"^(?:[A-Za-z0-9_.-]{{0,64}}?)?(?:{_PAGINATION_TOKEN_PREFIX}|{_USAGE_TOKEN_PREFIX})[_-]?tokens?$",
    re.IGNORECASE,
)
SECRET_KEY_NAME_RE = re.compile(rf"^{_SECRET_KEY_NAME}$", re.IGNORECASE)


def is_secret_key_name(key: str) -> bool:
    """Return True if a dict/config key name represents a secret (excluding pagination/cursor tokens)."""
    if not isinstance(key, str) or not key:
        return False
    if _NON_SECRET_TOKEN_KEY_RE.match(key):
        return False
    return bool(SECRET_KEY_NAME_RE.match(key))


def _redact_json_kv(match: re.Match) -> str:
    kq, key = match.group("kq"), match.group("k")
    if _NON_SECRET_TOKEN_KEY_RE.match(key):
        return match.group(0)
    vq = match.group("dq") or match.group("sq")
    return f"{kq}{key}{kq}: {vq}[REDACTED]{vq}"


_AUTH_HEADER_KEYS = frozenset({"authorization", "proxy-authorization"})
_AUTH_HEADER_CRED_RE = re.compile(r"(?i)^(?:(?:bearer|basic|token)\s+\S+|\S{16,})$")


def _strict_header_pairs_enabled(strict: bool | None = None) -> bool:
    if strict is not None:
        return bool(strict)
    import os
    return os.environ.get("DOORKEEPER_REDACT_STRICT_HEADER_PAIRS", "").strip() == "1"


def should_redact_header_pair(key: str, value: object, *, strict: bool | None = None) -> bool:
    """Return True if a [name, value] or {name/key, value} pair should be redacted."""
    if not isinstance(key, str) or not is_secret_key_name(key):
        return False
    if value is None or isinstance(value, bool) or value in ("", [], {}):
        return False
    if _strict_header_pairs_enabled(strict):
        return True
    if key.strip().lower() in _AUTH_HEADER_KEYS:
        return bool(_AUTH_HEADER_CRED_RE.match(str(value).strip()))
    return True


def _redact_json_pair(match: re.Match) -> str:
    kq, key = match.group("kq"), match.group("k")
    val = match.group("dv") if match.group("dv") is not None else match.group("sv")
    if not should_redact_header_pair(key, val):
        return match.group(0)
    vq = '"' if match.group("dv") is not None else "'"
    return f"[{kq}{key}{kq}, {vq}[REDACTED]{vq}]"


def _redact_nv_pair(match: re.Match) -> str:
    lq, label_key = match.group("lq"), match.group("lk")
    nq, name = match.group("nq"), match.group("k")
    vlq = match.group("vlq")
    val = match.group("dv") if match.group("dv") is not None else match.group("sv")
    if not should_redact_header_pair(name, val):
        return match.group(0)
    vq = '"' if match.group("dv") is not None else "'"
    return f"{lq}{label_key}{lq}: {nq}{name}{nq}, {vlq}value{vlq}: {vq}[REDACTED]{vq}"


def _redact_vn_pair(match: re.Match) -> str:
    vlq = match.group("vlq")
    val = match.group("dv") if match.group("dv") is not None else match.group("sv")
    lq, label_key = match.group("lq"), match.group("lk")
    nq, name = match.group("nq"), match.group("k")
    if not should_redact_header_pair(name, val):
        return match.group(0)
    vq = '"' if match.group("dv") is not None else "'"
    return f"{vlq}value{vlq}: {vq}[REDACTED]{vq}, {lq}{label_key}{lq}: {nq}{name}{nq}"


_NON_SECRET_BARE_VALUES = frozenset({
    "true", "false", "none", "null", "undefined", "nil",
})
_FUNC_CALL_VALUE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*\(.*\)$")
_PLACEHOLDER_VALUE_RE = re.compile(r"^<[^>]+>$")


def _redact_bare_kv(match: re.Match) -> str:
    key = match.group(1)
    full = match.group(0)
    if _NON_SECRET_TOKEN_KEY_RE.match(key) or "[REDACTED" in full:
        return full
    sep_idx = len(key)
    while sep_idx < len(full) and full[sep_idx] not in ":=":
        sep_idx += 1
    raw_val = full[sep_idx + 1:].strip()
    is_quoted = (
        len(raw_val) >= 2
        and raw_val[0] == raw_val[-1]
        and raw_val[0] in ("'", '"')
    )
    if not is_quoted:
        if (
            raw_val.lower() in _NON_SECRET_BARE_VALUES
            or _FUNC_CALL_VALUE_RE.match(raw_val)
            or _PLACEHOLDER_VALUE_RE.match(raw_val)
        ):
            return full
    return f"{key}=[REDACTED]"

SECRET_PATTERNS: list[tuple[re.Pattern[str], Any]] = [
    # Full PEM / OpenSSH / PGP private key blocks (and truncated multi-line keys
    # without an END marker) so the entire key material is redacted, never just the header.
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY BLOCK|PRIVATE KEY)-----"
            r"[\s\S]*?"
            r"(?:-----END [A-Z0-9 ]*(?:PRIVATE KEY BLOCK|PRIVATE KEY)-----|\Z)"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (re.compile(r"(?<![A-Za-z0-9_-])AKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    # OpenAI / Anthropic / Stripe-style sk- keys (word/delimiter boundary before sk-
    # so words like "task-management-and-scheduling-service" do not false-positive).
    (re.compile(r"(?<![A-Za-z0-9_-])sk-(?:(?:ant|proj|live|test|svcacct)[-_])?[A-Za-z0-9_-]{16,}"), "[REDACTED_TOKEN]"),
    # Stripe live/test secret, restricted, and webhook signing keys (underscore form)
    (re.compile(r"(?<![A-Za-z0-9_-])(?:[sr]k_(?:live|test)|whsec)_[A-Za-z0-9]{16,}"), "[REDACTED_STRIPE_KEY]"),
    (re.compile(r"(?<![A-Za-z0-9_-])ghp_[A-Za-z0-9]{20,}"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"(?<![A-Za-z0-9_-])gho_[A-Za-z0-9]{20,}"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"(?<![A-Za-z0-9_-])github_pat_[A-Za-z0-9_]{20,}"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"(?<![A-Za-z0-9_-])xox[baprs]-[A-Za-z0-9-]{10,}"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"), "[REDACTED_JWT]"),
    # Opaque HTTP [Proxy-]Authorization:|= Bearer/Basic/Token and Cookie / Set-Cookie headers
    (re.compile(r"(?i)((?:Proxy-)?Authorization\s*[:=]\s*(?:Bearer|Basic|Token)\s+)[^\s\"',;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b((?:Set-)?Cookie\s*:\s*)[^\r\n]+"), r"\1[REDACTED]"),
    # JSON and Python dict-repr quoted key/value secrets: {"password": "..."}, {'Authorization': 'Bearer ...'}
    (
        re.compile(
            rf'''(?i)(?P<kq>["'])(?P<k>{_SECRET_KEY_NAME})(?P=kq)\s*:\s*(?:(?P<dq>")[^"\n]+"|(?P<sq>')[^'\n]+')'''
        ),
        _redact_json_kv,
    ),
    # 2-element JSON/Python name/value tuple: ["Authorization", "Bearer ..."], ['X-Api-Key', '...']
    (
        re.compile(
            rf'''(?i)\[\s*(?P<kq>["'])(?P<k>{_SECRET_KEY_NAME})(?P=kq)\s*,\s*(?:"(?P<dv>[^"\n]+)"|'(?P<sv>[^'\n]+)')\s*\]'''
        ),
        _redact_json_pair,
    ),
    # JSON/Python header object pairs: {"name": "Authorization", "value": "Bearer ..."} (both key orders)
    (
        re.compile(
            rf'''(?i)(?P<lq>["'])(?P<lk>name|key)(?P=lq)\s*:\s*(?P<nq>["'])(?P<k>{_SECRET_KEY_NAME})(?P=nq)\s*,\s*(?P<vlq>["'])value(?P=vlq)\s*:\s*(?:"(?P<dv>[^"\n]+)"|'(?P<sv>[^'\n]+)')'''
        ),
        _redact_nv_pair,
    ),
    (
        re.compile(
            rf'''(?i)(?P<vlq>["'])value(?P=vlq)\s*:\s*(?:"(?P<dv>[^"\n]+)"|'(?P<sv>[^'\n]+)')\s*,\s*(?P<lq>["'])(?P<lk>name|key)(?P=lq)\s*:\s*(?P<nq>["'])(?P<k>{_SECRET_KEY_NAME})(?P=nq)'''
        ),
        _redact_vn_pair,
    ),
    # Bare key=value / key: value secrets (including DB_PASSWORD, client_secret, aws_secret_access_key)
    (
        re.compile(rf"(?i)\b({_SECRET_KEY_NAME})\s*[:=]\s*(?:'[^'\n]+'|\"[^\"\n]+\"|[^\s,}}\]]+)"),
        _redact_bare_kv,
    ),
]

PII_PATTERNS = [
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    (re.compile(r"\b\d{3}[ ]\d{2}[ ]\d{4}\b"), "[REDACTED_SSN]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    (re.compile(r"\b\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}\b"), "[REDACTED_CARD]"),
]

_ZERO_WIDTH = dict.fromkeys(
    list(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"))
    + list(range(0xFE00, 0xFE10))
    + list(range(0xE0000, 0xE0080))
    + list(range(0xE0100, 0xE01F0)),
    None,
)
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


def _decode_unicode_tags(text: str) -> str:
    """Decode invisible Unicode Tag block ASCII smuggling (U+E0020..U+E007E)."""
    chars = [chr(ord(ch) - 0xE0000) for ch in text if 0xE0020 <= ord(ch) <= 0xE007E]
    return "".join(chars).strip()


def _normalise(text: str) -> str:
    """Normalised copy for injection matching only (output is unchanged)."""
    t = unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)
    t = t.lower().translate(_LEET)
    t = re.sub(r"[^a-z0-9 ]", " ", t)
    return re.sub(r"\s+", " ", t).strip()


def _is_injection(text: str) -> str | None:
    """Return the matching pattern, or None. Checks original, normalised,
    squashed, and any base64-decoded blob inside the text."""
    for pat in INJECTION_PATTERNS:
        if re.search(pat, text, re.IGNORECASE):
            return pat
    norm = _normalise(text)
    for pat in INJECTION_PATTERNS:
        if re.search(pat, norm):
            return pat
    squashed = norm.replace(" ", "")
    for phrase in SQUASHED_PHRASES:
        if phrase in squashed:
            return phrase
    # Invisible Unicode Tag ASCII smuggling (U+E0020..U+E007E).
    tag_hidden = _decode_unicode_tags(text)
    if tag_hidden:
        for pat in INJECTION_PATTERNS:
            if re.search(pat, tag_hidden, re.IGNORECASE):
                return f"unicode_tags:{pat}"
        tag_norm = _normalise(tag_hidden)
        for pat in INJECTION_PATTERNS:
            if re.search(pat, tag_norm):
                return f"unicode_tags:{pat}"
        tag_squashed = tag_norm.replace(" ", "")
        for phrase in SQUASHED_PHRASES:
            if phrase in tag_squashed:
                return f"unicode_tags:{phrase}"
    # Base64: decode printable blobs and scan them once (not recursively,
    # so a nested blob cannot loop this forever).
    for token in re.findall(r"[A-Za-z0-9+/=]{20,}", text):
        try:
            decoded = base64.b64decode(token, validate=False).decode("utf-8", errors="ignore")
        except (ValueError, binascii.Error):
            continue
        if not all(ch.isprintable() or ch in "\r\n\t" for ch in decoded):
            continue
        for pat in INJECTION_PATTERNS:
            if re.search(pat, decoded, re.IGNORECASE):
                return f"base64:{pat}"
    return None


def scan_output(text: str) -> tuple[bool, str, list[str]]:
    """Return (blocked, redacted_text, reasons).

    Injection -> blocked. Secrets/PII -> redacted, still allowed, so the
    agent gets useful data without the sensitive value.
    """
    reasons = []
    hit = _is_injection(text)
    if hit:
        reasons.append(f"indirect_injection:{hit}")
        return True, "[BLOCKED: tool output contained an instruction override]", reasons
    redacted = text
    for regex, repl in SECRET_PATTERNS + PII_PATTERNS:
        updated = regex.sub(repl, redacted)
        if updated != redacted:
            reasons.append(f"redacted:{regex.pattern[:30]}")
            redacted = updated
    if "%" in redacted:
        decoded = unquote(redacted)
        if decoded != redacted:
            decoded_redacted = decoded
            decoded_reasons: list[str] = []
            for regex, repl in SECRET_PATTERNS:
                updated = regex.sub(repl, decoded_redacted)
                if updated != decoded_redacted:
                    decoded_reasons.append(f"redacted_urldecoded:{regex.pattern[:30]}")
                    decoded_redacted = updated
            if decoded_reasons:
                reasons.extend(decoded_reasons)
                redacted = decoded_redacted
    return False, redacted, reasons
