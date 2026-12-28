#!/usr/bin/env python3
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEXT_SUFFIXES = {".kt", ".java", ".kts", ".xml", ".yaml", ".yml", ".properties", ".gradle", ".sh"}
PRIVATE_FILE_SUFFIXES = {".p12", ".pfx", ".jks", ".key", ".pem"}
PRIVATE_KEY_BLOCK = re.compile(
    r"(?m)^\s*-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
)
HARDCODED_CREDENTIAL = re.compile(
    r"""(?im)\b[A-Za-z0-9_.-]*(?:password|passwd|passphrase|access[_-]?token|api[_-]?key|secret)\b\s*[:=]\s*"""
    r"""(?:"(?!\$)[^"]{4,}"|'(?!\$)[^']{4,}'|"""
    r"""(?!\$)(?![A-Za-z_][A-Za-z0-9_.()]*\b)[^\s,}#"'`]{8,})"""
)
SENSITIVE_LOGGING = re.compile(
    r"(?is)(?:logger|log|Log)\.(?:info|warn|error|debug|trace|d|i|w|e)\s*"
    r"\([^)]*(?:password|passwd|passphrase|token|private.?key|certificate|p12)"
)
HOSTNAME_BYPASS = re.compile(
    r"(?is)(?:hostnameVerifier|hostname_verifier)\s*(?:=|\()\s*"
    r"(?:HostnameVerifier\s*)?\{[^}]*->\s*true"
)
RULES = (
    ("hardcoded-credential", HARDCODED_CREDENTIAL),
    ("private-key-material", PRIVATE_KEY_BLOCK),
    ("trust-all", re.compile(r"(?i)\btrust.?all\b|ALLOW_ALL_HOSTNAME_VERIFIER")),
    ("hostname-verification-bypass", HOSTNAME_BYPASS),
    ("ssl-body-logging", re.compile(r"(?i)HttpLoggingInterceptor\.Level\.BODY")),
    ("sensitive-value-logging", SENSITIVE_LOGGING),
)


def scan_text(path: str, content: str) -> list[str]:
    findings = [rule for rule, pattern in RULES if pattern.search(content)]
    for line in content.splitlines():
        if "http://" in line.lower() and "http://schemas.android.com" not in line.lower():
            findings.append("cleartext-http")
            break
    return sorted(set(findings))


def tracked_paths() -> tuple[list[Path], bool]:
    result = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if result.returncode == 0:
        return [Path(path.decode()) for path in result.stdout.split(b"\0") if path], True

    ignored_parts = {".gradle", ".idea", ".kotlin", "build", "target", ".secrets"}
    paths = []
    for path in ROOT.rglob("*"):
        relative = path.relative_to(ROOT)
        if path.is_file() and not ignored_parts.intersection(relative.parts):
            paths.append(relative)
    return paths, False


def should_scan_source(path: Path) -> bool:
    if path.suffix.lower() not in TEXT_SUFFIXES:
        return False
    parts = path.parts
    if "src" in parts and "main" in parts:
        return True
    if parts[:1] == ("scripts",) and path.name not in {"security_scan.py"}:
        return True
    if parts[:2] == (".github", "workflows"):
        return True
    return path.as_posix() in {"docker-compose.yml"} or path.name.endswith(".gradle.kts")


def scan_repository() -> tuple[list[tuple[str, str]], int]:
    paths, is_git_checkout = tracked_paths()
    findings: list[tuple[str, str]] = []
    scan_count = 0

    if is_git_checkout:
        for path in paths:
            normalized = path.as_posix().lower()
            if path.name == ".env" or (
                path.name.startswith(".env.") and path.name != ".env.example"
            ):
                findings.append((path.as_posix(), "tracked-local-env"))
            if ".secrets/" in normalized or path.suffix.lower() in PRIVATE_FILE_SUFFIXES:
                findings.append((path.as_posix(), "tracked-private-material"))

    for relative in paths:
        if not should_scan_source(relative):
            continue
        try:
            content = (ROOT / relative).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        scan_count += 1
        findings.extend((relative.as_posix(), rule) for rule in scan_text(relative.as_posix(), content))

    return findings, scan_count


def main() -> int:
    findings, scan_count = scan_repository()
    if findings:
        for path, rule in sorted(set(findings)):
            print(f"{path}: {rule}")
        print(f"Security scan failed with {len(set(findings))} finding(s).")
        return 1
    print(f"Security scan passed ({scan_count} source/config files scanned).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
