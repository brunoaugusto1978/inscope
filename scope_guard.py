#!/usr/bin/env python3
"""
scope_guard.py — validação local de escopo antes de execução ativa.

Usa roots/{handle}.roots.txt gerado pelo h1_scope_watch.py.
Não toca rede.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import sys
import urllib.parse
from dataclasses import dataclass


DEFAULT_ROOTS_DIR = pathlib.Path(os.getenv("H1_ROOTS_DIR", "roots"))


class ScopeValidationError(Exception):
    pass


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    handle: str
    domain: str
    normalized_domain: str
    roots_file: str
    matched_root: str | None
    reason: str

    def to_dict(self) -> dict:
        return {
            "allowed": self.allowed,
            "handle": self.handle,
            "domain": self.domain,
            "normalized_domain": self.normalized_domain,
            "roots_file": self.roots_file,
            "matched_root": self.matched_root,
            "reason": self.reason,
        }


def safe_handle(handle: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]", "", handle or "")
    if not cleaned:
        raise ScopeValidationError("invalid_empty_handle")
    return cleaned


def normalize_domain(value: str) -> str:
    raw = (value or "").strip().lower()
    if not raw:
        return ""

    if "://" in raw:
        parsed = urllib.parse.urlparse(raw)
        host = parsed.hostname or ""
    else:
        host = raw.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]

    host = host.strip().strip(".")
    if host.startswith("*."):
        host = host[2:]

    if ":" in host and not host.startswith("["):
        host = host.split(":", 1)[0]

    return host


def load_roots(handle: str, roots_dir: pathlib.Path = DEFAULT_ROOTS_DIR) -> tuple[list[str], pathlib.Path]:
    h = safe_handle(handle)
    roots_file = roots_dir / f"{h}.roots.txt"

    if not roots_file.exists():
        return [], roots_file

    roots: list[str] = []
    for line in roots_file.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        if line.startswith("="):
            root = normalize_domain(line[1:])
            if root:
                roots.append("=" + root)
            continue

        if line.startswith("*."):
            root = normalize_domain(line[2:])
            if root:
                roots.append("*." + root)
            continue

        root = normalize_domain(line)
        if root:
            roots.append(root)

    return sorted(set(roots)), roots_file


def domain_matches_root(domain: str, root: str) -> bool:
    """
    Match a hostname against an authoritative scope entry.

    Scope syntax:

      =example.com
          Exact hostname only.

      *.example.com
          Descendants only; apex is not implied.

      example.com
          Legacy compatibility: apex and descendants.

    Exact/wildcard forms should be preferred for new
    structured-scope configurations.
    """
    d = normalize_domain(domain)
    raw = str(root or "").strip().lower()

    if not d or not raw:
        return False

    if raw.startswith("="):
        r = normalize_domain(raw[1:])
        return bool(r) and d == r

    if raw.startswith("*."):
        r = normalize_domain(raw[2:])

        return bool(r) and (
            d != r
            and d.endswith("." + r)
        )

    r = normalize_domain(raw)

    if not r:
        return False

    # Legacy compatibility.
    return d == r or d.endswith("." + r)



def validate_scope(
    handle: str,
    domain: str,
    roots_dir: pathlib.Path = DEFAULT_ROOTS_DIR,
) -> ScopeDecision:
    normalized = normalize_domain(domain)
    roots, roots_file = load_roots(handle, roots_dir)

    if not normalized:
        return ScopeDecision(
            allowed=False,
            handle=handle,
            domain=domain,
            normalized_domain=normalized,
            roots_file=str(roots_file),
            matched_root=None,
            reason="invalid_empty_domain",
        )

    if not roots:
        return ScopeDecision(
            allowed=False,
            handle=handle,
            domain=domain,
            normalized_domain=normalized,
            roots_file=str(roots_file),
            matched_root=None,
            reason="scope_roots_file_missing_or_empty",
        )

    for root in roots:
        if domain_matches_root(normalized, root):
            return ScopeDecision(
                allowed=True,
                handle=handle,
                domain=domain,
                normalized_domain=normalized,
                roots_file=str(roots_file),
                matched_root=root,
                reason="domain_matches_scope_root",
            )

    return ScopeDecision(
        allowed=False,
        handle=handle,
        domain=domain,
        normalized_domain=normalized,
        roots_file=str(roots_file),
        matched_root=None,
        reason="domain_not_in_scope_roots",
    )


def assert_in_scope(
    handle: str,
    domain: str,
    roots_dir: pathlib.Path = DEFAULT_ROOTS_DIR,
) -> dict:
    decision = validate_scope(handle, domain, roots_dir)

    if not decision.allowed:
        raise ScopeValidationError(json.dumps(decision.to_dict(), ensure_ascii=False))

    return decision.to_dict()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--handle", required=True)
    ap.add_argument("--domain", required=True)
    ap.add_argument("--roots-dir", default=str(DEFAULT_ROOTS_DIR))
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    decision = validate_scope(
        args.handle,
        args.domain,
        pathlib.Path(args.roots_dir),
    )

    if args.json:
        print(json.dumps(decision.to_dict(), indent=2, ensure_ascii=False))
    else:
        if decision.allowed:
            print(f"[+] ScopeGuard OK: {decision.normalized_domain} matches {decision.matched_root}")
            print(f"[+] Roots file: {decision.roots_file}")
        else:
            print(f"[!] ScopeGuard BLOCKED: {decision.reason}")
            print(f"[!] Domain: {decision.normalized_domain}")
            print(f"[!] Roots file: {decision.roots_file}")

    return 0 if decision.allowed else 2


if __name__ == "__main__":
    raise SystemExit(main())
