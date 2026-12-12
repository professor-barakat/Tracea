"""Text hygiene shared by every provider."""

import re

BIDI = re.compile("[‎‏‪-‮⁦-⁩؜]")
# Secrets typed on command lines (PsExec -p, net use /user: pass, password=...).
SECRET_ARGS = [
    re.compile(r"(?i)(\s-p\s+)(\"[^\"]*\"|\S+)"),
    re.compile(r"(?i)((?:password|passwd|pwd|secret|token)\s*[=:]\s*)(\"[^\"]*\"|\S+)"),
    re.compile(r"(?i)(/p(?:assword)?:)(\"[^\"]*\"|\S+)"),
]


def strip_bidi(s: str) -> str:
    """Show direction controls as visible tags; a model must never see or emit them raw."""
    return BIDI.sub(lambda m: f"[U+{ord(m.group(0)):04X}]", s)


def scrub_secrets(s: str) -> str:
    for rx in SECRET_ARGS:
        s = rx.sub(lambda m: m.group(1) + "[REDACTED]", s)
    return s


def clean(s: str) -> str:
    return scrub_secrets(strip_bidi(s))
