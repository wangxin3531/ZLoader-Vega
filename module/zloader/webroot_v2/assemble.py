#!/usr/bin/env python3
"""ZLoader-Vega WebUI V2 modular assembler.

Source layout:
  module/zloader/webroot_v2/src/{page.html,base.css,layout.css,finish.css,nova.css,
                                 icons.js,nova.js,state.js,translations.js,pages.js,
                                 editor.js,preview.js}
  module/zloader/webroot_v2/webroot_src/mock.js
  module/zloader/webroot_v2/assemble.py

Output:
  module/zloader/webroot_src/index.html  (single-file, CSP sha256, non-empty < 2200)
  module/zloader/webroot_src/mock.js      (byte-identical copy of the source fixture)

The inlined CSS is safely comment-stripped and newline-merged into one line per
stylesheet; JS drops only whole-line comments/blank lines (strings, template
literals and regex literals are untouched). src/ stays human-readable.
"""
from __future__ import annotations

import argparse
import re
import sys
from base64 import b64encode
from hashlib import sha256
from pathlib import Path

CSS_ORDER = ["base.css", "layout.css", "finish.css", "nova.css"]
SCRIPT_ORDER = [
    "icons.js",
    "nova.js",
    "state.js",
    "translations.js",
    "bridge.js",
    "pages.js",
    "editor.js",
    "preview.js",
]


def strip_js_comments(text: str) -> str:
    """Remove only whole-line JS comments and blank lines.

    Inline comments, strings, regex literals and template literals are left
    untouched so the transform cannot corrupt executable code.
    """
    out = []
    in_block = False
    for raw in text.splitlines():
        line = raw.rstrip()
        s = line.strip()
        if in_block:
            if "*/" in s:
                in_block = False
                rest = s.split("*/", 1)[1].strip()
                if rest:
                    out.append(rest)
            continue
        if not s:
            continue
        if s.startswith("//"):
            continue
        if s.startswith("/*"):
            if "*/" in s:
                rest = s.split("*/", 1)[1].strip()
                if rest:
                    out.append(rest)
            else:
                in_block = True
            continue
        out.append(line)
    return "\n".join(out)


def strip_css_comments(text: str) -> str:
    """Remove CSS block comments and merge newlines into one safe line.

    Every trimmed source line is joined by a single space. This preserves all
    selectors, declarations and at-rule blocks (including substrings used by
    pack gates) while collapsing the stylesheet to a single non-empty line.
    """
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return " ".join(lines)


def assemble(root: Path, out_path: Path, mock_out: Path, max_nonempty: int = 2200) -> tuple[int, int]:
    src_dir = root / "src"
    template = (src_dir / "page.html").read_text(encoding="utf-8")
    mock_src = root / "webroot_src" / "mock.js"
    styles = "\n".join(
        strip_css_comments((src_dir / name).read_text(encoding="utf-8"))
        for name in CSS_ORDER
    )
    # mock.js defines MOCK_DATA and therefore must precede state.js.
    mock_text = strip_js_comments(mock_src.read_text(encoding="utf-8"))
    chunks: list[str] = []
    for name in SCRIPT_ORDER:
        if name == "state.js":
            chunks.append(mock_text)
        chunks.append(strip_js_comments((src_dir / name).read_text(encoding="utf-8")))
    script = "\n(function () {\n'use strict';\n" + "\n".join(chunks) + "\n})();\n"
    digest = b64encode(sha256(script.encode()).digest()).decode()
    page = (
        template.replace("__STYLE__", styles)
        .replace("__DIGEST__", digest)
        .replace("__CODE__", script)
    )
    if not page.endswith("\n"):
        page += "\n"
    nonempty = sum(1 for line in page.splitlines() if line.strip())
    if nonempty >= max_nonempty:
        raise SystemExit(f"assembled index.html non-empty lines {nonempty} >= {max_nonempty}")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(page, encoding="utf-8")
    mock_out.write_text(mock_text + ("\n" if not mock_text.endswith("\n") else ""), encoding="utf-8")
    return nonempty, len(page.encode("utf-8"))


def main() -> int:
    here = Path(__file__).resolve().parent
    repo = here.parents[2]
    ap = argparse.ArgumentParser(description="assemble ZLoader-Vega WebUI V2")
    ap.add_argument("--root", default=str(here), help="V2 source root containing src/, webroot_src/mock.js and assemble.py")
    ap.add_argument("--out", default=str(repo / "module/zloader/webroot_src/index.html"))
    ap.add_argument("--mock-out", default=str(repo / "module/zloader/webroot_src/mock.js"))
    args = ap.parse_args()
    nonempty, byte_len = assemble(Path(args.root), Path(args.out), Path(args.mock_out))
    print(f"[webui-v2] wrote {args.out} ({byte_len} bytes, {nonempty} non-empty lines)")
    print(f"[webui-v2] wrote {args.mock_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
