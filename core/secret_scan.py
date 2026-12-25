"""python -m core.secret_scan: fail if tracked files hold secrets or personal data.

Patterns are generic. Matched text is never printed. Only the current tree is
scanned, not git history.
"""

import re
import subprocess
import sys
from pathlib import Path, PurePosixPath

SECRET_PATTERNS = tuple((name, re.compile(pattern)) for name, pattern in (
    ("private-key", r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----"),
    ("aws-access-key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("github-token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})"),
    ("google-api-key", r"\bAIza[0-9A-Za-z_-]{35}"),
    ("google-oauth", r"\b(?:GOCSPX-[0-9A-Za-z_-]{20,}|ya29\.[0-9A-Za-z_-]{20,})|(?<![\w/])1//[0-9A-Za-z_-]{30,}"),
    ("slack-token", r"\bxox[abprs]-[0-9A-Za-z-]{10,}"),
    ("llm-api-key", r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}"),
    ("pypi-token", r"\bpypi-[A-Za-z0-9_-]{40,}"),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    ("url-password", r"\b[a-z][a-z0-9+.-]*://[^\s/:@'\"{}]+:[^\s/@'\"{}$<]+@"),
    ("assigned-secret",
     r"(?i)(?:password|passwd|secret|token|api_?key)[\"']?\s*[:=]\s*[\"'][^\"'\s{}$<]{8,}[\"']"),
))
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})")
RESERVED_DOMAINS = re.compile(
    r"(?i)(?:^|\.)(?:example\.(?:com|org|net)|example|test|invalid|localhost|users\.noreply\.github\.com)$"
)
PHONE = re.compile(r"(?<![\w+])\+[1-9]\d{0,2}(?:[ ().-]{0,2}\d){7,12}(?![\d:])")
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b")
FORBIDDEN_FILES = (
    "*.db", "*.sqlite", "*.sqlite3", "*.pem", "*.key", "*.p12", "*.pfx", "*.age", "*.personal.json",
    ".env", ".env.*", "client_secret*.json", "credentials.json", "token.json",
)


def _valid_iban(value: str) -> bool:
    compact = value.replace(" ", "")
    if not 15 <= len(compact) <= 34:
        return False
    return int("".join(str(int(c, 36)) for c in compact[4:] + compact[:4])) % 97 == 1


def scan_text(text: str) -> list[tuple[int, str]]:
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        found.extend((number, name) for name, pattern in SECRET_PATTERNS if pattern.search(line))
        if any(not RESERVED_DOMAINS.search(m[1]) for m in EMAIL.finditer(line)):
            found.append((number, "email-address"))
        if PHONE.search(line):
            found.append((number, "phone-number"))
        if any(_valid_iban(m[0]) for m in IBAN.finditer(line)):
            found.append((number, "iban"))
    return found


def forbidden_name(name: str) -> bool:
    path = PurePosixPath(name)
    return path.name != ".env.example" and any(path.match(pattern) for pattern in FORBIDDEN_FILES)


def scan_tree(root) -> list[str]:
    root = Path(root)
    listing = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True).stdout
    findings = []
    names = filter(None, listing.decode("utf-8", "surrogateescape").split("\0"))
    for index, name in enumerate(names, 1):
        in_name = [rule for _, rule in scan_text(name)]
        # A name that matches is itself sensitive, so report its position in `git ls-files` instead.
        label = f"<tracked file #{index}>" if in_name else name
        findings.extend(f"{label}:0: {rule}" for rule in in_name)
        if forbidden_name(name):
            findings.append(f"{label}: forbidden-file")
        path = root / name
        if path.is_symlink():
            text = str(path.readlink())
        elif path.is_file():
            data = path.read_bytes()
            encoding = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8"
            text = data.decode(encoding, "replace")
        else:
            continue
        findings.extend(f"{label}:{line}: {rule}" for line, rule in scan_text(text))
    return findings


def main() -> int:
    findings = scan_tree(Path(__file__).resolve().parents[1])
    for finding in findings:
        print(f"FAIL {finding}")
    print(f"secret scan: {len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
