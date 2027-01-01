#!/usr/bin/env python3
"""Unit tests for tools/check_invariants_refs.py (stdlib unittest only)."""
from __future__ import annotations

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))
import check_invariants_refs as checker  # noqa: E402


class CheckInvariantsRefsTest(unittest.TestCase):
    def _run(self, doc_text: str, files: dict[str, str]) -> tuple[int, str, str, int]:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for rel, content in files.items():
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")
            doc = root / "docs/INVARIANTS.md"
            doc.parent.mkdir(parents=True, exist_ok=True)
            doc.write_text(doc_text, encoding="utf-8")
            before = {p: p.stat().st_mtime_ns for p in root.rglob("*") if p.is_file()}
            out = io.StringIO()
            err = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = checker.main(["--doc", str(doc), "--root", str(root)])
            after = {p: p.stat().st_mtime_ns for p in root.rglob("*") if p.is_file()}
            self.assertEqual(before, after, "checker must be read-only")
            checked, _ = checker.check_refs(doc, root)
            return rc, out.getvalue(), err.getvalue(), checked

    def test_valid_references_pass(self):
        doc = (
            "# inv\n"
            "- `zloader/a.rs::fn_ok`\n"
            "- `tools/check.sh::校验通过`\n"
            "- ignored math token `i32::MIN`\n"
        )
        rc, out, err, checked = self._run(
            doc,
            {
                "zloader/a.rs": "pub fn fn_ok() {}\n",
                "tools/check.sh": 'label "校验通过"\n',
            },
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(checked, 2)
        self.assertIn("OK: 2 reference(s) verified", out)
        self.assertEqual(err, "")

    def test_missing_path_reports_original_line_number(self):
        doc = "# inv\n\n- `tools/not_there.py::anything`\n"
        rc, _out, err, checked = self._run(doc, {})
        self.assertEqual(rc, 1)
        self.assertEqual(checked, 1)
        self.assertIn(":3:", err)
        self.assertIn("missing path 'tools/not_there.py'", err)

    def test_missing_symbol_reports_original_line_number(self):
        doc = "# inv\nline2\nline3\nline4\n- `module/zloader/x.sh::missing_symbol`\n"
        rc, _out, err, checked = self._run(
            doc, {"module/zloader/x.sh": "present_symbol_only\n"}
        )
        self.assertEqual(rc, 1)
        self.assertEqual(checked, 1)
        self.assertIn(":5:", err)
        self.assertIn("symbol 'missing_symbol' not found", err)


if __name__ == "__main__":
    unittest.main()
