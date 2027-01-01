#!/usr/bin/env python3
"""Read-only checker for `path::symbol` references in docs/INVARIANTS.md.

Only backticked repo paths (zloader/, tools/, module/, docs/, .github/) with a
`::` separator are treated as references. For each reference the checker verifies
that the file exists and that the literal symbol text can be found in it.
Errors report the original INVARIANTS.md line number and cause a non-zero exit.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

REPO_PREFIXES = ("zloader/", "tools/", "module/", "docs/", ".github/")
BACKTICK_RE = re.compile(r"`([^`\n]+)`")


def is_repo_ref(token: str) -> bool:
    return "::" in token and token.startswith(REPO_PREFIXES)


def check_refs(doc_path: Path, root: Path) -> tuple[int, list[str]]:
    """Return (checked_count, error_messages). Never writes to disk."""
    text = doc_path.read_text(encoding="utf-8")
    checked = 0
    errors: list[str] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for token in BACKTICK_RE.findall(line):
            token = token.strip()
            if not is_repo_ref(token):
                continue
            rel, symbol = token.split("::", 1)
            checked += 1
            target = root / rel
            if not target.is_file():
                errors.append(
                    f"{doc_path}:{lineno}: missing path '{rel}' for reference `{token}`"
                )
                continue
            if symbol and symbol not in target.read_text(encoding="utf-8", errors="ignore"):
                errors.append(
                    f"{doc_path}:{lineno}: symbol '{symbol}' not found in '{rel}' for reference `{token}`"
                )
    return checked, errors


def main(argv: list[str] | None = None) -> int:
    here = Path(__file__).resolve().parent
    repo = here.parent
    ap = argparse.ArgumentParser(description="check INVARIANTS.md path::symbol references (read-only)")
    ap.add_argument("--doc", default=str(repo / "docs/INVARIANTS.md"))
    ap.add_argument("--root", default=str(repo))
    args = ap.parse_args(argv)
    doc = Path(args.doc)
    root = Path(args.root)
    if not doc.is_file():
        print(f"ERROR: invariants doc not found: {doc}", file=sys.stderr)
        return 2
    checked, errors = check_refs(doc, root)
    if errors:
        for e in errors:
            print(e, file=sys.stderr)
        print(f"FAIL: {len(errors)} bad reference(s) among {checked} checked", file=sys.stderr)
        return 1
    print(f"OK: {checked} reference(s) verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
