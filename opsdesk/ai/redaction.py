"""Redaction for everything that leaves the server for an AI provider.

One place, with tests that feed real helper outputs: private and preshared keys, public keys,
tokens, passwords, invite links, full command lines and WireGuard Endpoint secrets are removed
before tool results become model input.
"""

import ipaddress
import json
import re

REDACTED = "[redacted]"

# Exact lower-case key names whose value is never sent (token_budget and key_last4 are safe).
SECRET_KEYS = frozenset(
    {
        "privatekey",
        "private_key",
        "presharedkey",
        "preshared_key",
        "psk",
        "publickey",
        "public_key",
        "pubkey",
        "password",
        "passwd",
        "token",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "secret",
        "authorization",
        "cloudflare_dns_api_token",
        "endpoint",
        "endpoints",
        "endpoint_host",
        "command",
        "command_line",
        "cmdline",
        "cmd",
        "argv",
        "args",
        "exec",
        "exec_start",
        "execstart",
    }
)
SECRET_SUFFIXES = ("_password", "_token", "_secret", "_api_key", "_private_key", "_preshared_key")

_KV_LINE = re.compile(
    r"(?im)^(\s*(?:privatekey|private_key|presharedkey|preshared_key|publickey|public_key|"
    r"password|passwd|token|secret|api[_-]?key|access_token|refresh_token|authorization|"
    r"cloudflare_dns_api_token|endpoint|command|cmdline|command_line|argv|execstart|exec_start)"
    r"\s*[=:]\s*)(.*)$"
)
_KV_JSON = re.compile(
    r'(?i)("(?:privatekey|private_key|presharedkey|preshared_key|publickey|public_key|pubkey|'
    r"password|passwd|token|api_key|apikey|access_token|refresh_token|secret|authorization|"
    r'cloudflare_dns_api_token|endpoint|endpoints|command|command_line|cmdline|argv|args)"'
    r"\s*:\s*)(\"(?:[^\"\\]|\\.)*\"|[^,}\s]+)"
)
# A bare WireGuard key (32 bytes, base64, 44 chars) wherever it appears, e.g. in `wg show` text
# ("private key: ...", "peer: ...") where no key name precedes it.
_WG_KEY = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])")
_BEARER = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+")
_INVITE = re.compile(r"(/(?:i|act|enrol|join)/)([A-Za-z0-9_-]{6,})")
_URL_CREDS = re.compile(r"(?i)(https?://)([^/\s:@]+):([^/\s@]+)@")


# Log lines hold whatever a program wrote: a secret can be anywhere in one, under many names.
_ASSIGNED = re.compile(
    r"(?i)([\w.-]*(?:passw(?:or)?d|passphrase|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|"
    r"authorization|cookie|session[_-]?id|credential)[\w.-]*[\"']?\s*[:=]\s*[\"']?)(?:(?:Bearer|Basic)\s+)?"
    r"[^\s\"'&,;}]+"
)
_COOKIE = re.compile(r"(?i)(\b(?:set-)?cookie[\"']?\s*[:=]\s*).+")
_QUERY = re.compile(r"(?i)([?&](?:key|sig|signature|code|auth|state)=)[^&\s\"']+")
_ANY_CREDS = re.compile(r"(\b[a-z][a-z0-9+.-]*://)[^/\s@]*@", re.I)
_JWT = re.compile(r"\beyJ[\w-]{8,}\.[\w-]{8,}(?:\.[\w-]*)?")
_KNOWN_KEYS = re.compile(
    r"\b(?:sk|pk|rk|ghp|gho|ghs|glpat|dckr_pat|xox[abprs]|AKIA|AIza|hf|tskey|odk)[-_A-Za-z0-9]{14,}"
)
_LONG_HEX = re.compile(r"\b[0-9a-fA-F]{40,}\b")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")

# A private key in PEM form (RSA, OpenSSH, PGP ...): the whole block, or all that follows when it is cut off.
_PEM_BEGIN = r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
_PEM_END = r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
_PEM = re.compile(_PEM_BEGIN + r".*?(?:" + _PEM_END + r"|\Z)", re.S)
# A long line of base64 on its own: the body of a key whose first line is not in sight.
_BASE64_LINE = re.compile(
    r"(?<![^\s\"'])(?=[A-Za-z0-9+/]*[A-Z])(?=[A-Za-z0-9+/]*[a-z])(?=[A-Za-z0-9+/]*\d)"
    r"[A-Za-z0-9+/]{60,}={0,2}(?![^\s\"'\\])"
)
_KEY_LINES = 120  # longer than any private key


def redact_lines(lines):
    """Text that comes line by line: every line of a private-key block is hidden, not only its first."""
    out: list[str] = []
    left = 0
    for line in lines:
        if re.search(_PEM_BEGIN, line):
            left = _KEY_LINES
        elif re.search(_PEM_END, line) and not left:
            # The log starts inside a key: go back over its body (the last line of it may be short).
            i, least = len(out) - 1, 4
            while i >= 0 and re.search(r"(?:^|\s)[A-Za-z0-9+/]{%d,}={0,2}\s*$" % least, out[i]):
                out[i], i, least = REDACTED, i - 1, 40
            left = 1
        out.append(REDACTED if left else line)
        left = 0 if re.search(_PEM_END, line) else max(0, left - 1)
    return out


def _public_address(match):
    try:
        return "[public address]" if ipaddress.ip_address(match.group()).is_global else match.group()
    except ValueError:
        return match.group()


def redact_log(text):
    """One log line, or what someone typed: secrets, email addresses and visitors' addresses removed."""
    text = _BASE64_LINE.sub(REDACTED, _PEM.sub(REDACTED, str(text)))  # before a rule cuts the marker
    text = _ANY_CREDS.sub(lambda m: m.group(1) + REDACTED + "@", text)
    text = _ASSIGNED.sub(lambda m: m.group(1) + REDACTED, text)
    text = _COOKIE.sub(lambda m: m.group(1) + REDACTED, text)
    text = _QUERY.sub(lambda m: m.group(1) + REDACTED, text)
    for secret in (_JWT, _KNOWN_KEYS, _LONG_HEX):
        text = secret.sub(REDACTED, text)
    text = _IPV4.sub(_public_address, _EMAIL.sub("[email]", text))
    return redact_text(text)


def redact_text(text):
    """Redact secrets and host-identifying connection details from one string."""
    if not isinstance(text, str):
        text = str(text)
    text = _PEM.sub(REDACTED, text)  # before the key-name rules cut its first line off
    text = _KV_LINE.sub(lambda m: m.group(1) + REDACTED, text)
    text = _KV_JSON.sub(lambda m: m.group(1) + '"' + REDACTED + '"', text)
    text = _WG_KEY.sub(REDACTED, text)
    text = _BEARER.sub(lambda m: m.group(1) + " " + REDACTED, text)
    text = _INVITE.sub(lambda m: m.group(1) + REDACTED, text)
    text = _URL_CREDS.sub(lambda m: m.group(1) + REDACTED + "@", text)
    return text


def _is_secret_key(key):
    low = str(key).lower()
    return low in SECRET_KEYS or low.endswith(SECRET_SUFFIXES)


def redact_obj(value):
    """Recursively redact a JSON-like value; returns a new object."""
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if _is_secret_key(key):
                out[key] = REDACTED
            else:
                out[key] = redact_obj(item)
        return out
    if isinstance(value, (list, tuple)):
        if all(isinstance(v, str) for v in value):
            value = redact_lines(value)
        return [redact_obj(v) for v in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def encode_result(obj, limit=8192):
    """Redact, serialise compactly and cap one tool result at about `limit` bytes."""
    safe = redact_obj(obj)
    text = json.dumps(safe, separators=(",", ":"), ensure_ascii=False, sort_keys=True)
    raw = text.encode("utf-8")
    if len(raw) <= limit:
        return text
    # Keep the result valid JSON: hand the model a truncated, already-redacted prefix.
    keep = max(0, limit - 80)
    while keep > 0:
        candidate = json.dumps(
            {"truncated": True, "partial": text[:keep]},
            separators=(",", ":"),
            ensure_ascii=False,
            sort_keys=True,
        )
        if len(candidate.encode("utf-8")) <= limit:
            return candidate
        keep = int(keep * 0.85)
    return '{"truncated":true}'
